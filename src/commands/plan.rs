//! `kekkai plan`: diff + checks before apply (design document §5).
//!
//! Pattern lint beyond E008/E009/E011 and boundary subset analysis (E013)
//! arrive in later PRs; this module already runs every implemented rule and
//! records a successful plan for `apply` to consume.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::backend::{self, Actual, Backend};
use crate::capability::{Capability, CapabilityDiff, CapabilitySet, enumerate};
use crate::commands::validate::{Finding, Place};
use crate::diagnostic::Diagnostic;
use crate::diagnostic::Severity;
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::manifest::ParsedManifest;
use crate::manifest::error::SchemaError;
use crate::manifest::hash::ManifestHash;
use crate::manifest::model::{Draft, Manifest};
use crate::manifest::path::FieldPath;
use crate::names;
use crate::state::{self, DriftStatus, State, StateError};
use crate::{discover, manifest};

/// Kind of a planned change (§5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChangeKind {
    /// Something new appears.
    Create,
    /// An existing thing changes without a pure permission shift.
    Update,
    /// Something goes away.
    Destroy,
    /// Reachable effects grow.
    PermissionIncrease,
    /// Reachable effects shrink.
    PermissionDecrease,
    /// The tool binary's version or digest changed. Not a permission change.
    ToolIdentity,
}

/// One line in the change list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Change {
    /// How the change is classified.
    pub kind: ChangeKind,
    /// Human description.
    pub summary: String,
}

/// Boundary check status for JSON (§2.5). Not configured until PR 6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoundaryStatus {
    /// No `boundary.ref`.
    NotConfigured,
    /// Checked and inside the boundary (PR 6).
    Pass,
    /// Exceeded the boundary (PR 6).
    Fail,
}

/// Result of the boundary subset check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoundaryCheck {
    /// Pass / fail / not-configured.
    pub status: BoundaryStatus,
    /// Path of the boundary file when configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boundary_ref: Option<String>,
    /// Counterexamples when status is fail.
    pub counterexamples: Vec<String>,
}

/// What planning found after the schema accepted the manifest.
#[derive(Debug)]
pub struct PlanBody {
    /// Findings from every implemented rule.
    pub findings: Vec<Finding>,
    /// Rules that ran.
    pub rules: &'static [crate::diagnostic::RuleId],
    /// Capabilities of the declared manifest.
    pub declared_capabilities: CapabilitySet,
    /// Capabilities of the last applied release (empty if none).
    pub previous_capabilities: CapabilitySet,
    /// Diff between previous and declared.
    pub capability_diff: CapabilityDiff,
    /// Classified changes for human output.
    pub changes: Vec<Change>,
    /// Boundary subset result (stub until PR 6).
    pub boundary_check: BoundaryCheck,
    /// Drift notes from the backend.
    pub drift: Vec<String>,
    /// Current applied version, if any.
    pub current_version: Option<u32>,
    /// Planned next version number.
    pub next_version: u32,
    /// Whether a successful plan record was written under `.harness/logs/`.
    pub logged: bool,
}

/// Outcome of one `kekkai plan`.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // PlanBody is the success path; boxing it would touch every match.
pub enum Outcome {
    /// Schema and rules ran.
    Planned(PlanBody),
    /// Structural schema violation.
    Invalid(SchemaError),
    /// Manifest could not be read.
    Unloadable(LoadError),
    /// State file exists but is unreadable.
    BadState(StateError),
}

/// The result of one `kekkai plan`.
#[derive(Debug)]
pub struct Report {
    /// Manifest path as shown to the user.
    pub file: Option<PathBuf>,
    /// Hash of the bytes read.
    pub hash: Option<ManifestHash>,
    /// Directory that holds `.harness/`, when known.
    pub manifest_dir: Option<PathBuf>,
    /// What was found.
    pub outcome: Outcome,
    /// Whether `--detailed-exitcode` was set.
    pub detailed_exitcode: bool,
}

impl Report {
    /// Number of error findings.
    #[must_use]
    pub fn errors(&self) -> usize {
        self.count(Severity::Error)
    }

    /// Number of warning findings.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.count(Severity::Warning)
    }

    fn count(&self, severity: Severity) -> usize {
        match &self.outcome {
            Outcome::Planned(body) => body
                .findings
                .iter()
                .filter(|f| f.diagnostic.severity == severity)
                .count(),
            Outcome::Invalid(_) | Outcome::Unloadable(_) | Outcome::BadState(_) => 0,
        }
    }

    /// Permission increases in the capability diff.
    #[must_use]
    pub fn permission_increases(&self) -> usize {
        match &self.outcome {
            Outcome::Planned(body) => body.capability_diff.added.len(),
            _ => 0,
        }
    }

    /// Exit code: 1 for check errors, 2 for usage/schema/`--detailed-exitcode` with changes.
    #[must_use]
    pub fn exit(&self) -> Exit {
        match &self.outcome {
            Outcome::Planned(body) if self.errors() > 0 => Exit::Failure,
            Outcome::Planned(body) if self.detailed_exitcode && has_changes(body) => Exit::Usage,
            Outcome::Planned(_) => Exit::Success,
            Outcome::Invalid(_) | Outcome::Unloadable(_) | Outcome::BadState(_) => Exit::Usage,
        }
    }
}

fn has_changes(body: &PlanBody) -> bool {
    !body.changes.is_empty()
        || !body.capability_diff.added.is_empty()
        || !body.capability_diff.removed.is_empty()
}

/// Options for one plan run.
#[derive(Debug, Clone)]
pub struct Options {
    /// `--file`.
    pub file: Option<PathBuf>,
    /// `--out`: write the plan JSON here.
    pub out: Option<PathBuf>,
    /// `--detailed-exitcode`.
    pub detailed_exitcode: bool,
}

/// Plans using the unapplied backend stub.
#[must_use]
pub fn run(options: &Options, cwd: &io::Result<PathBuf>) -> Report {
    run_with_backend(options, cwd, &backend::Unapplied)
}

/// Plans with an injected backend (tests).
#[must_use]
#[allow(clippy::too_many_lines)] // Load, parse, diff, log, and out are one pipeline.
pub fn run_with_backend(
    options: &Options,
    cwd: &io::Result<PathBuf>,
    backend: &dyn Backend,
) -> Report {
    let (path, bytes) = match load::locate(options.file.as_deref(), cwd)
        .and_then(|path| load::read(&path).map(|bytes| (path, bytes)))
    {
        Ok(pair) => pair,
        Err(err) => return unloadable(options, err),
    };
    let shown = match (options.file.as_deref(), cwd) {
        (Some(file), _) => file.to_path_buf(),
        (None, Ok(cwd)) => discover::relative_to(cwd, &path),
        (None, Err(_)) => path.clone(),
    };
    let manifest_dir = path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let hash = ManifestHash::of(&bytes);

    let parsed = match manifest::parse_manifest_bytes(&bytes) {
        Ok(parsed) => parsed,
        Err(err) => return invalid(options, shown, hash, manifest_dir, err),
    };
    let state = match state::load(&manifest_dir) {
        Ok(state) => state,
        Err(err) => {
            return Report {
                file: Some(shown),
                hash: Some(hash),
                manifest_dir: Some(manifest_dir),
                outcome: Outcome::BadState(err),
                detailed_exitcode: options.detailed_exitcode,
            };
        }
    };

    let previous = state
        .as_ref()
        .map(State::current_capabilities)
        .unwrap_or_default();
    let declared = enumerate(&parsed.manifest);
    let mut capability_diff = CapabilityDiff::between(&previous, &declared);
    let previous_manifest = state::previous_manifest(&manifest_dir, state.as_ref());
    if let Some(prev) = &previous_manifest {
        capability_diff.tool_identity =
            crate::capability::tool_identity_changes(prev, &parsed.manifest);
        capability_diff.model_identity =
            crate::capability::model_identity_change(prev, &parsed.manifest);
    }
    let dns_filter_changes = previous_manifest
        .as_ref()
        .map(|prev| dns_filter_changes(prev, &parsed.manifest))
        .unwrap_or_default();
    let current_version = state.as_ref().map(|s| s.current_version);
    let next_version = current_version.unwrap_or(0).saturating_add(1);

    let today = crate::rules::today_utc();
    let checked =
        crate::rules::check_plan_in(&parsed.manifest, &capability_diff, today, &manifest_dir);
    let mut findings: Vec<Finding> = checked
        .findings
        .into_iter()
        .map(|diagnostic| locate_finding(&parsed, diagnostic))
        .collect();
    let rules = checked.rules;

    let changes = classify_changes(
        &parsed.manifest,
        &capability_diff,
        state.is_some(),
        dns_filter_changes,
    );
    let (boundary_check, boundary_findings) = run_boundary_check(&manifest_dir, &parsed, &declared);
    findings.extend(boundary_findings);
    // Backend drift (live environment)
    let mut drift = match backend.status(&manifest_dir) {
        Actual::NotApplied | Actual::FileOnly | Actual::InSync => Vec::new(),
        Actual::Drift { notes } => notes,
    };
    // FIX-007: Add artifact file drift detection
    if let Some(current) = state.as_ref().and_then(State::current) {
        match state::check_drift(&manifest_dir, current) {
            DriftStatus::ReleaseMissing { version } => {
                drift.push(format!(
                    "リリースディレクトリ .harness/releases/v{version} が見つかりません"
                ));
            }
            DriftStatus::Drifted { notes } => {
                drift.extend(notes);
            }
            DriftStatus::InSync | DriftStatus::Unknown => {}
        }
    }
    let errors = findings
        .iter()
        .filter(|f| f.diagnostic.severity == Severity::Error)
        .count();
    let logged =
        errors == 0 && write_plan_log(&manifest_dir, &hash, &declared, &capability_diff).is_ok();
    maybe_write_out(
        options,
        &hash,
        &changes,
        &capability_diff,
        &boundary_check,
        &findings,
        errors,
    );

    Report {
        file: Some(shown),
        hash: Some(hash),
        manifest_dir: Some(manifest_dir),
        outcome: Outcome::Planned(PlanBody {
            findings,
            rules,
            declared_capabilities: declared,
            previous_capabilities: previous,
            capability_diff,
            changes,
            boundary_check,
            drift,
            current_version,
            next_version,
            logged,
        }),
        detailed_exitcode: options.detailed_exitcode,
    }
}

fn unloadable(options: &Options, err: LoadError) -> Report {
    Report {
        file: options.file.clone(),
        hash: None,
        manifest_dir: None,
        outcome: Outcome::Unloadable(err),
        detailed_exitcode: options.detailed_exitcode,
    }
}

fn invalid(
    options: &Options,
    shown: PathBuf,
    hash: ManifestHash,
    manifest_dir: PathBuf,
    err: SchemaError,
) -> Report {
    Report {
        file: Some(shown),
        hash: Some(hash),
        manifest_dir: Some(manifest_dir),
        outcome: Outcome::Invalid(err),
        detailed_exitcode: options.detailed_exitcode,
    }
}

fn maybe_write_out(
    options: &Options,
    hash: &ManifestHash,
    changes: &[Change],
    capability_diff: &CapabilityDiff,
    boundary_check: &BoundaryCheck,
    findings: &[Finding],
    errors: usize,
) {
    let Some(out) = &options.out else {
        return;
    };
    let _ = write_out_file(
        out,
        &PlanOut {
            schema_version: 1,
            command: "plan",
            manifest_hash: *hash,
            changes,
            capability_diff: CapabilityDiffOut {
                added: caps_to_strings(&capability_diff.added),
                removed: caps_to_strings(&capability_diff.removed),
                tool_identity: identity_out(capability_diff),
                model_identity: model_identity_out(capability_diff),
            },
            boundary_check,
            checks: findings
                .iter()
                .map(|f| CheckOut {
                    rule: f.diagnostic.rule.to_string(),
                    severity: f.diagnostic.severity.as_str(),
                    path: f.place.path.to_string(),
                    message: f.diagnostic.message.clone(),
                    fix: f.diagnostic.fix.clone(),
                })
                .collect(),
            summary: SummaryOut {
                errors,
                warnings: findings
                    .iter()
                    .filter(|f| f.diagnostic.severity == Severity::Warning)
                    .count(),
                permission_increases: capability_diff.added.len(),
            },
        },
    );
}

fn caps_to_strings(caps: &[Capability]) -> Vec<String> {
    caps.iter()
        .map(Capability::as_str)
        .map(str::to_owned)
        .collect()
}

fn run_boundary_check(
    manifest_dir: &Path,
    parsed: &ParsedManifest,
    declared: &CapabilitySet,
) -> (BoundaryCheck, Vec<Finding>) {
    let Some(boundary_ref) = parsed.manifest.boundary.as_ref() else {
        return (
            BoundaryCheck {
                status: BoundaryStatus::NotConfigured,
                boundary_ref: None,
                counterexamples: Vec::new(),
            },
            Vec::new(),
        );
    };
    let reference = boundary_ref.reference.as_str().to_owned();
    match load_boundary(manifest_dir, &reference) {
        Ok(boundary) => evaluate_boundary(parsed, declared, reference, &boundary),
        Err((counterexample, message, fix)) => {
            boundary_load_failure(parsed, reference, counterexample, message, fix)
        }
    }
}

fn load_boundary(
    manifest_dir: &Path,
    reference: &str,
) -> Result<crate::boundary::Boundary, (String, String, String)> {
    let path = manifest_dir.join(reference);
    let bytes = fs::read(&path).map_err(|err| {
        (
            format!("unloadable:{err}"),
            format!(
                "boundary.ref \"{reference}\" を読めません（{err}）。subset 解析を実行できません。"
            ),
            "boundary.yaml のパスを確認するか、ファイルを配置してください。解析不能は合格扱いしません。"
                .to_owned(),
        )
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|err| {
        (
            "not-utf8".to_owned(),
            format!("boundary.ref \"{reference}\" が UTF-8 ではありません（{err}）。"),
            "boundary.yaml を UTF-8 で保存してください。".to_owned(),
        )
    })?;
    crate::boundary::parse(text).map_err(|err| {
        (
            format!("schema:{}", err.reason),
            format!(
                "boundary.ref \"{reference}\" のスキーマ違反: {}",
                err.reason
            ),
            err.fix,
        )
    })
}

fn boundary_load_failure(
    parsed: &ParsedManifest,
    reference: String,
    counterexample: String,
    message: String,
    fix: String,
) -> (BoundaryCheck, Vec<Finding>) {
    let diagnostic = Diagnostic::new(
        crate::diagnostic::RuleId::BoundaryExceeded,
        FieldPath::root().field("boundary").field("ref"),
        message,
        fix,
    );
    (
        BoundaryCheck {
            status: BoundaryStatus::Fail,
            boundary_ref: Some(reference),
            counterexamples: vec![counterexample],
        },
        vec![locate_finding(parsed, diagnostic)],
    )
}

fn evaluate_boundary(
    parsed: &ParsedManifest,
    declared: &CapabilitySet,
    reference: String,
    boundary: &crate::boundary::Boundary,
) -> (BoundaryCheck, Vec<Finding>) {
    let outcome = crate::boundary::check(&parsed.manifest, declared, boundary);
    if outcome.counterexamples.is_empty() {
        return (
            BoundaryCheck {
                status: BoundaryStatus::Pass,
                boundary_ref: Some(reference),
                counterexamples: Vec::new(),
            },
            Vec::new(),
        );
    }
    let counterexamples: Vec<String> = outcome
        .counterexamples
        .iter()
        .map(|c| format!("{}:{}", c.kind, c.detail))
        .collect();
    let findings = outcome
        .counterexamples
        .into_iter()
        .map(|cx| {
            let path =
                FieldPath::parse(&cx.path).unwrap_or_else(|_| FieldPath::root().field("boundary"));
            locate_finding(
                parsed,
                Diagnostic::new(
                    crate::diagnostic::RuleId::BoundaryExceeded,
                    path,
                    format!(
                        "boundary（{}）超過: {}。{}",
                        boundary.name, cx.detail, cx.fix
                    ),
                    cx.fix,
                ),
            )
        })
        .collect();
    (
        BoundaryCheck {
            status: BoundaryStatus::Fail,
            boundary_ref: Some(reference),
            counterexamples,
        },
        findings,
    )
}

fn locate_finding(parsed: &ParsedManifest, diagnostic: Diagnostic) -> Finding {
    let place = |path: &FieldPath| Place {
        path: path.clone(),
        label: path.to_named_string(|section, index| match section {
            "tools" => parsed.manifest.tools.get(index).map(|t| t.name.to_string()),
            "credentials" => parsed
                .manifest
                .credentials
                .get(index)
                .map(|c| c.name.to_string()),
            _ => None,
        }),
        location: parsed.source_map.locate(path),
    };
    Finding {
        place: place(&diagnostic.path),
        related: diagnostic.related.iter().map(place).collect(),
        diagnostic,
    }
}

fn dns_filter_changes(previous: &Manifest<Draft>, next: &Manifest<Draft>) -> Vec<String> {
    let mut changes = Vec::new();
    let from = dns_filter_label(&previous.runtime.network.dns_filter);
    let to = dns_filter_label(&next.runtime.network.dns_filter);
    if from != to {
        changes.push(format!(
            "dns-filter の Unbound 版が {from} から {to} に変わる"
        ));
    }
    let from_net = dns_filter_network_label(&previous.runtime.network.dns_filter);
    let to_net = dns_filter_network_label(&next.runtime.network.dns_filter);
    if from_net != to_net {
        changes.push(format!(
            "dns-filter の内部アドレスが {from_net} から {to_net} に変わる"
        ));
    }
    changes
}

fn dns_filter_label(filter: &crate::manifest::model::DnsFilter) -> String {
    if filter.enabled {
        filter.unbound_package.clone()
    } else {
        format!("無効 ({})", filter.unbound_package)
    }
}

fn dns_filter_network_label(filter: &crate::manifest::model::DnsFilter) -> String {
    format!(
        "{} unbound {} proxy {}",
        filter.subnet, filter.unbound_address, filter.proxy_address
    )
}

fn classify_changes(
    manifest: &Manifest<Draft>,
    diff: &CapabilityDiff,
    had_previous: bool,
    dns_filter_changes: Vec<String>,
) -> Vec<Change> {
    let mut changes = Vec::new();

    if had_previous {
        for cap in &diff.added {
            push_create_from_cap(&mut changes, cap);
        }
        for cap in &diff.removed {
            push_destroy_from_cap(&mut changes, cap);
        }
    } else {
        for tool in &manifest.tools {
            changes.push(Change {
                kind: ChangeKind::Create,
                summary: format!("tool {} を追加", tool.name),
            });
        }
        for egress in &manifest.runtime.network.egress {
            changes.push(Change {
                kind: ChangeKind::Create,
                summary: format!(
                    "egress {}:{} を追加（目的: {}）",
                    egress.host.text(),
                    egress.port,
                    egress.purpose
                ),
            });
        }
        for credential in &manifest.credentials {
            changes.push(Change {
                kind: ChangeKind::Create,
                summary: format!("credential {} を追加", credential.name),
            });
        }
        if changes.is_empty() && !diff.added.is_empty() {
            changes.push(Change {
                kind: ChangeKind::Create,
                summary: "初期適用（default-deny の環境）".into(),
            });
        }
    }

    for cap in &diff.added {
        changes.push(Change {
            kind: ChangeKind::PermissionIncrease,
            summary: format!("+ {cap}"),
        });
    }
    for cap in &diff.removed {
        changes.push(Change {
            kind: ChangeKind::PermissionDecrease,
            summary: format!("- {cap}"),
        });
    }
    for change in &diff.tool_identity {
        changes.push(Change {
            kind: ChangeKind::ToolIdentity,
            summary: format!(
                "tool {} の実体が {} から {} に変わる",
                change.name, change.from, change.to
            ),
        });
    }
    for summary in dns_filter_changes {
        changes.push(Change {
            kind: ChangeKind::Update,
            summary,
        });
    }

    changes
}

fn push_create_from_cap(changes: &mut Vec<Change>, cap: &Capability) {
    if let Some(name) = cap.as_str().strip_prefix("tool:") {
        let tool = name.split(':').next().unwrap_or(name);
        changes.push(Change {
            kind: ChangeKind::Create,
            summary: format!("tool {tool} を追加"),
        });
    } else if let Some(rest) = cap.as_str().strip_prefix("egress:") {
        changes.push(Change {
            kind: ChangeKind::Create,
            summary: format!("egress {rest} を追加"),
        });
    } else if let Some(rest) = cap.as_str().strip_prefix("credential:") {
        let name = rest.split(':').next().unwrap_or(rest);
        changes.push(Change {
            kind: ChangeKind::Create,
            summary: format!("credential {name} を追加"),
        });
    }
}

fn push_destroy_from_cap(changes: &mut Vec<Change>, cap: &Capability) {
    if let Some(name) = cap.as_str().strip_prefix("tool:") {
        let tool = name.split(':').next().unwrap_or(name);
        changes.push(Change {
            kind: ChangeKind::Destroy,
            summary: format!("tool {tool} を削除"),
        });
    } else if let Some(rest) = cap.as_str().strip_prefix("egress:") {
        changes.push(Change {
            kind: ChangeKind::Destroy,
            summary: format!("egress {rest} を削除"),
        });
    } else if let Some(rest) = cap.as_str().strip_prefix("credential:") {
        let name = rest.split(':').next().unwrap_or(rest);
        changes.push(Change {
            kind: ChangeKind::Destroy,
            summary: format!("credential {name} を削除"),
        });
    }
}

fn write_plan_log(
    manifest_dir: &Path,
    hash: &ManifestHash,
    capabilities: &CapabilitySet,
    diff: &CapabilityDiff,
) -> io::Result<()> {
    let logs = manifest_dir.join(names::STATE_DIR).join("logs");
    fs::create_dir_all(&logs)?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let path = logs.join(format!("plan-{stamp}.json"));
    let record = PlanLogRecord {
        schema_version: 1,
        command: "plan",
        status: "success",
        manifest_hash: *hash,
        capabilities: capabilities
            .iter()
            .map(Capability::as_str)
            .map(str::to_owned)
            .collect(),
        capability_diff: CapabilityDiffOut {
            added: diff
                .added
                .iter()
                .map(Capability::as_str)
                .map(str::to_owned)
                .collect(),
            removed: diff
                .removed
                .iter()
                .map(Capability::as_str)
                .map(str::to_owned)
                .collect(),
            tool_identity: identity_out(diff),
            model_identity: model_identity_out(diff),
        },
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(io::Error::other)?;
    fs::write(path, bytes)
}

fn write_out_file(path: &Path, out: &PlanOut<'_>) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let bytes = serde_json::to_vec_pretty(out).map_err(io::Error::other)?;
    fs::write(path, bytes)
}

#[derive(Serialize)]
struct PlanLogRecord {
    schema_version: u32,
    command: &'static str,
    status: &'static str,
    manifest_hash: ManifestHash,
    capabilities: Vec<String>,
    capability_diff: CapabilityDiffOut,
}

#[derive(Serialize)]
struct PlanOut<'a> {
    schema_version: u32,
    command: &'static str,
    manifest_hash: ManifestHash,
    changes: &'a [Change],
    capability_diff: CapabilityDiffOut,
    boundary_check: &'a BoundaryCheck,
    checks: Vec<CheckOut>,
    summary: SummaryOut,
}

#[derive(Serialize)]
struct CapabilityDiffOut {
    added: Vec<String>,
    removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_identity: Vec<ToolIdentityOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_identity: Option<ModelIdentityOut>,
}

#[derive(Serialize)]
struct ToolIdentityOut {
    name: String,
    from: String,
    to: String,
}

#[derive(Serialize)]
struct ModelIdentityOut {
    from: String,
    to: String,
}

fn model_identity_out(diff: &CapabilityDiff) -> Option<ModelIdentityOut> {
    diff.model_identity.as_ref().map(|change| ModelIdentityOut {
        from: change.from.clone(),
        to: change.to.clone(),
    })
}

fn identity_out(diff: &CapabilityDiff) -> Vec<ToolIdentityOut> {
    diff.tool_identity
        .iter()
        .map(|change| ToolIdentityOut {
            name: change.name.clone(),
            from: change.from.clone(),
            to: change.to.clone(),
        })
        .collect()
}

#[derive(Serialize)]
struct CheckOut {
    rule: String,
    severity: &'static str,
    path: String,
    message: String,
    fix: String,
}

#[derive(Serialize)]
struct SummaryOut {
    errors: usize,
    warnings: usize,
    permission_increases: usize,
}

#[cfg(test)]
mod tests {
    use super::{Options, Outcome, run};
    use crate::exit_code::Exit;
    use crate::names;
    use std::path::PathBuf;

    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");
    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");

    fn temp_project(text: &str) -> (PathBuf, PathBuf) {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kekkai-plan-{}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed),
            text.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(names::MANIFEST_FILE);
        std::fs::write(&file, text).unwrap();
        (dir, file)
    }

    #[test]
    fn minimal_first_plan_succeeds_and_logs() {
        let (dir, file) = temp_project(MINIMAL);
        let cwd = Ok(dir.clone());
        let report = run(
            &Options {
                file: Some(file.clone()),
                out: None,
                detailed_exitcode: false,
            },
            &cwd,
        );
        assert_eq!(report.exit(), Exit::Success, "{:?}", report.outcome);
        assert_eq!(report.errors(), 0);
        let Outcome::Planned(body) = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        assert!(body.logged);
        assert!(
            body.capability_diff
                .added
                .iter()
                .any(|c| c.as_str() == "fs:./workspace:read-write")
        );
        assert!(
            dir.join(names::STATE_DIR)
                .join("logs")
                .read_dir()
                .unwrap()
                .next()
                .is_some()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detailed_exitcode_is_two_when_there_are_changes() {
        let (dir, file) = temp_project(MINIMAL);
        let report = run(
            &Options {
                file: Some(file),
                out: None,
                detailed_exitcode: true,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(report.exit(), Exit::Usage);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_writes_json_plan() {
        let (dir, file) = temp_project(MINIMAL);
        let out = dir.join("plan.json");
        let report = run(
            &Options {
                file: Some(file),
                out: Some(out.clone()),
                detailed_exitcode: false,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(report.exit(), Exit::Success);
        let text = std::fs::read_to_string(&out).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(doc["command"], "plan");
        assert_eq!(doc["schema_version"], 1);
        assert!(
            doc["manifest_hash"]
                .as_str()
                .unwrap()
                .starts_with("sha256:")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_example_plans_with_permission_increases() {
        let (dir, file) = temp_project(SAFE);
        std::fs::write(
            dir.join("boundary.yaml"),
            include_str!("../../tests/fixtures/boundary.yaml"),
        )
        .unwrap();
        let report = run(
            &Options {
                file: Some(file),
                out: None,
                detailed_exitcode: false,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(report.exit(), Exit::Success);
        assert!(report.permission_increases() > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_errors_beat_detailed_exitcode() {
        let broken = include_str!("../../tests/fixtures/broken.yaml");
        let (dir, file) = temp_project(broken);
        let report = run(
            &Options {
                file: Some(file),
                out: None,
                detailed_exitcode: true,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(report.exit(), Exit::Failure);
        assert!(report.errors() >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
