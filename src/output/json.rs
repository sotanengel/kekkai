//! Machine-readable output (design document section 2.5).
//!
//! The document always goes to stdout as one JSON object followed by a
//! newline, and never mixes with human text. It carries
//! `"schema_version": 1`; adding fields is compatible, removing or changing
//! them is not. Keys come in the order the structs below declare them.
//!
//! [`Check`] and [`Summary`] are meant to be shared with `plan` output,
//! which adds its own fields beside them.

use std::io;

use serde::Serialize;
use serde_json::ser::Formatter;

use super::{Options, Rendered, Verbosity};
use crate::commands::validate::{Finding, Outcome, Place, Report};
use crate::diagnostic::{RuleId, Severity};
use crate::manifest::error::Location;
use crate::manifest::hash::ManifestHash;
use crate::manifest::path::FieldPath;
use crate::names;

/// Version of the JSON documents this module writes.
pub const SCHEMA_VERSION: u32 = 1;

/// How a command ended, as far as the manifest is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// No errors; warnings may be present.
    Pass,
    /// At least one rule error.
    Fail,
    /// A structural schema violation stopped the checks.
    Invalid,
    /// The manifest could not be read.
    Error,
}

/// One rule finding (`checks[]`).
#[derive(Debug, Clone, Serialize)]
pub struct Check<'a> {
    /// The rule ID, such as `HARNESS-E009`.
    pub rule: RuleId,
    /// `error` or `warning`.
    pub severity: Severity,
    /// The field at fault, in the canonical indexed form used by waivers.
    pub path: &'a FieldPath,
    /// Where that field is, when it is present in the text.
    pub location: Option<Location>,
    /// Other fields the finding involves.
    pub related: Vec<Related<'a>>,
    /// Why it is a problem.
    pub message: &'a str,
    /// A concrete rewrite.
    pub fix: &'a str,
}

/// One entry of `checks[].related`.
#[derive(Debug, Clone, Serialize)]
pub struct Related<'a> {
    /// The field, in the canonical indexed form.
    pub path: &'a FieldPath,
    /// Where it is, when it is present in the text.
    pub location: Option<Location>,
}

/// Counts of findings by severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Summary {
    /// Findings with error severity.
    pub errors: usize,
    /// Findings with warning severity.
    pub warnings: usize,
}

impl<'a> From<&'a Finding> for Check<'a> {
    fn from(finding: &'a Finding) -> Self {
        let diagnostic = &finding.diagnostic;
        Self {
            rule: diagnostic.rule,
            severity: diagnostic.severity,
            path: &finding.place.path,
            location: finding.place.location,
            related: finding.related.iter().map(Related::from).collect(),
            message: &diagnostic.message,
            fix: &diagnostic.fix,
        }
    }
}

impl<'a> From<&'a Place> for Related<'a> {
    fn from(place: &'a Place) -> Self {
        Self {
            path: &place.path,
            location: place.location,
        }
    }
}

/// Why no checks ran: a schema violation or an unreadable file.
#[derive(Debug, Serialize)]
struct ErrorDetail<'a> {
    kind: &'static str,
    path: Option<&'a FieldPath>,
    location: Option<Location>,
    message: String,
    fix: String,
}

#[derive(Debug, Serialize)]
struct ValidateDocument<'a> {
    schema_version: u32,
    command: &'static str,
    manifest: Option<String>,
    manifest_hash: Option<ManifestHash>,
    status: Status,
    rules: &'a [RuleId],
    checks: Vec<Check<'a>>,
    summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorDetail<'a>>,
}

#[derive(Debug, Serialize)]
struct VersionDocument {
    schema_version: u32,
    command: &'static str,
    name: &'static str,
    version: &'static str,
}

/// Renders a `validate` report.
///
/// `--quiet` suppresses the document only when validation passed.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let (status, rules, findings): (Status, &[RuleId], &[Finding]) = match &report.outcome {
        Outcome::Checked {
            findings, rules, ..
        } if report.errors() > 0 => (Status::Fail, rules, findings),
        Outcome::Checked {
            findings, rules, ..
        } => (Status::Pass, rules, findings),
        Outcome::Invalid(_) => (Status::Invalid, &[], &[]),
        Outcome::Unloadable(_) => (Status::Error, &[], &[]),
    };
    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }
    let error = match &report.outcome {
        Outcome::Checked { .. } => None,
        Outcome::Invalid(err) => Some(ErrorDetail {
            kind: err.kind.as_str(),
            path: Some(&err.path),
            location: err.location,
            message: err.reason.clone(),
            fix: err.fix.clone(),
        }),
        Outcome::Unloadable(err) => Some(ErrorDetail {
            kind: err.kind(),
            path: None,
            location: None,
            message: err.to_string(),
            fix: err.fix(),
        }),
    };
    document(&ValidateDocument {
        schema_version: SCHEMA_VERSION,
        command: "validate",
        manifest: report.file.as_ref().map(|file| file.display().to_string()),
        manifest_hash: report.hash,
        status,
        rules,
        checks: findings.iter().map(Check::from).collect(),
        summary: Summary {
            errors: report.errors(),
            warnings: report.warnings(),
        },
        error,
    })
}

/// Renders `kekkai version`.
#[must_use]
pub fn version(options: Options) -> Rendered {
    if options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }
    document(&VersionDocument {
        schema_version: SCHEMA_VERSION,
        command: "version",
        name: names::COMMAND,
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Debug, Serialize)]
struct PlanDocument<'a> {
    schema_version: u32,
    command: &'static str,
    threat: &'static str,
    manifest: Option<String>,
    manifest_hash: Option<ManifestHash>,
    status: Status,
    changes: Vec<PlanChangeOut<'a>>,
    capability_diff: CapabilityDiffOut,
    boundary_check: BoundaryCheckOut<'a>,
    checks: Vec<Check<'a>>,
    summary: PlanSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ErrorDetail<'a>>,
}

#[derive(Debug, Serialize)]
struct PlanChangeOut<'a> {
    kind: &'a crate::commands::plan::ChangeKind,
    summary: &'a str,
}

#[derive(Debug, Serialize)]
struct CapabilityDiffOut {
    added: Vec<String>,
    removed: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_identity: Vec<ToolIdentityOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_identity: Option<ModelIdentityOut>,
}

#[derive(Debug, Serialize)]
struct ToolIdentityOut {
    name: String,
    from: String,
    to: String,
}

#[derive(Debug, Serialize)]
struct ModelIdentityOut {
    from: String,
    to: String,
}

#[derive(Debug, Serialize)]
struct BoundaryCheckOut<'a> {
    status: &'a crate::commands::plan::BoundaryStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    boundary_ref: Option<&'a str>,
    counterexamples: &'a [String],
}

#[derive(Debug, Serialize)]
struct PlanSummary {
    errors: usize,
    warnings: usize,
    permission_increases: usize,
}

fn capability_diff_out(diff: &crate::capability::CapabilityDiff) -> CapabilityDiffOut {
    CapabilityDiffOut {
        added: diff
            .added
            .iter()
            .map(|cap| cap.as_str().to_owned())
            .collect(),
        removed: diff
            .removed
            .iter()
            .map(|cap| cap.as_str().to_owned())
            .collect(),
        tool_identity: diff
            .tool_identity
            .iter()
            .map(|change| ToolIdentityOut {
                name: change.name.clone(),
                from: change.from.clone(),
                to: change.to.clone(),
            })
            .collect(),
        model_identity: diff.model_identity.as_ref().map(|change| ModelIdentityOut {
            from: change.from.clone(),
            to: change.to.clone(),
        }),
    }
}

/// Renders a `plan` report (§2.5).
#[must_use]
pub fn plan(report: &crate::commands::plan::Report, options: Options) -> Rendered {
    use crate::commands::plan::Outcome as PlanOutcome;

    let (status, findings) = match &report.outcome {
        PlanOutcome::Planned(body) if report.errors() > 0 => {
            (Status::Fail, body.findings.as_slice())
        }
        PlanOutcome::Planned(body) => (Status::Pass, body.findings.as_slice()),
        PlanOutcome::Invalid(_) => (Status::Invalid, &[][..]),
        PlanOutcome::Unloadable(_) | PlanOutcome::BadState(_) => (Status::Error, &[][..]),
    };
    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    let empty_counterexamples: &[String] = &[];
    let not_configured = crate::commands::plan::BoundaryStatus::NotConfigured;
    let (changes, capability_diff, boundary_check, permission_increases) = match &report.outcome {
        PlanOutcome::Planned(body) => (
            body.changes
                .iter()
                .map(|c| PlanChangeOut {
                    kind: &c.kind,
                    summary: &c.summary,
                })
                .collect(),
            capability_diff_out(&body.capability_diff),
            BoundaryCheckOut {
                status: &body.boundary_check.status,
                boundary_ref: body.boundary_check.boundary_ref.as_deref(),
                counterexamples: &body.boundary_check.counterexamples,
            },
            body.capability_diff.added.len(),
        ),
        _ => (
            Vec::new(),
            CapabilityDiffOut {
                added: Vec::new(),
                removed: Vec::new(),
                tool_identity: Vec::new(),
                model_identity: None,
            },
            BoundaryCheckOut {
                status: &not_configured,
                boundary_ref: None,
                counterexamples: empty_counterexamples,
            },
            0,
        ),
    };

    let error = match &report.outcome {
        PlanOutcome::Planned(_) => None,
        PlanOutcome::Invalid(err) => Some(ErrorDetail {
            kind: err.kind.as_str(),
            path: Some(&err.path),
            location: err.location,
            message: err.reason.clone(),
            fix: err.fix.clone(),
        }),
        PlanOutcome::Unloadable(err) => Some(ErrorDetail {
            kind: err.kind(),
            path: None,
            location: None,
            message: err.to_string(),
            fix: err.fix(),
        }),
        PlanOutcome::BadState(err) => Some(ErrorDetail {
            kind: "bad-state",
            path: None,
            location: None,
            message: err.to_string(),
            fix: ".harness/state.json を直すか、削除してから再度 plan してください。".to_owned(),
        }),
    };

    document(&PlanDocument {
        schema_version: SCHEMA_VERSION,
        command: "plan",
        threat: "shared-kernel。敵対的コードの escape は保証しない。",
        manifest: report.file.as_ref().map(|file| file.display().to_string()),
        manifest_hash: report.hash,
        status,
        changes,
        capability_diff,
        boundary_check,
        checks: findings.iter().map(Check::from).collect(),
        summary: PlanSummary {
            errors: report.errors(),
            warnings: report.warnings(),
            permission_increases,
        },
        error,
    })
}

// --- FIX-009: JSON output for init, verify, status, apply, rollback ---

#[derive(Debug, Serialize)]
struct InitDocument {
    schema_version: u32,
    command: &'static str,
    status: Status,
    root: Option<String>,
    created: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<InitErrorDetail>,
}

#[derive(Debug, Serialize)]
struct InitErrorDetail {
    kind: &'static str,
    message: String,
    fix: String,
}

/// Renders an `init` report as JSON.
#[must_use]
pub fn init(report: &crate::commands::init::Report, options: Options) -> Rendered {
    use crate::commands::init::Outcome;

    let (status, root, created, error) = match &report.outcome {
        Outcome::Created { root, created } => (
            Status::Pass,
            Some(root.display().to_string()),
            created.clone(),
            None,
        ),
        Outcome::Conflict { message, fix } => (
            Status::Fail,
            None,
            Vec::new(),
            Some(InitErrorDetail {
                kind: "conflict",
                message: message.clone(),
                fix: fix.clone(),
            }),
        ),
        Outcome::Unloadable(err) => (
            Status::Error,
            None,
            Vec::new(),
            Some(InitErrorDetail {
                kind: err.kind(),
                message: err.to_string(),
                fix: err.fix(),
            }),
        ),
        Outcome::Io { path, err } => (
            Status::Error,
            None,
            Vec::new(),
            Some(InitErrorDetail {
                kind: "io",
                message: format!("{}: {}", path.display(), err),
                fix: "書き込み権限を確認してください。".to_owned(),
            }),
        ),
    };

    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    document(&InitDocument {
        schema_version: SCHEMA_VERSION,
        command: "init",
        status,
        root,
        created,
        error,
    })
}

#[derive(Debug, Serialize)]
struct StatusDocument {
    schema_version: u32,
    command: &'static str,
    status: Status,
    version: Option<u32>,
    manifest_hash: Option<String>,
    actual: &'static str,
    drift: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<StatusErrorDetail>,
}

#[derive(Debug, Serialize)]
struct StatusErrorDetail {
    kind: &'static str,
    message: String,
    fix: String,
}

/// Renders a `status` report as JSON.
#[must_use]
pub fn status(report: &crate::commands::status::Report, options: Options) -> Rendered {
    use crate::backend::Actual;
    use crate::commands::status::Outcome;
    use crate::state::DriftStatus;

    let (status, version, manifest_hash, actual, drift, error) = match &report.outcome {
        Outcome::Ready {
            version,
            manifest_hash,
            actual,
            drift_status,
        } => {
            let actual_str = match actual {
                Actual::NotApplied => "not_applied",
                Actual::FileOnly => "file_only",
                Actual::InSync => "in_sync",
                Actual::Drift { .. } => "drift",
            };
            let mut drift_notes: Vec<String> = match actual {
                Actual::Drift { notes } => notes.clone(),
                _ => Vec::new(),
            };
            match drift_status {
                DriftStatus::InSync | DriftStatus::Unknown => {}
                DriftStatus::ReleaseMissing { version: v } => {
                    drift_notes.push(format!("リリースディレクトリ v{v} が見つかりません"));
                }
                DriftStatus::Drifted { notes } => {
                    drift_notes.extend(notes.iter().cloned());
                }
            }
            (
                Status::Pass,
                *version,
                manifest_hash.clone(),
                actual_str,
                drift_notes,
                None,
            )
        }
        Outcome::Unloadable(err) => (
            Status::Error,
            None,
            None,
            "unknown",
            Vec::new(),
            Some(StatusErrorDetail {
                kind: err.kind(),
                message: err.to_string(),
                fix: err.fix(),
            }),
        ),
        Outcome::BadState(err) => (
            Status::Error,
            None,
            None,
            "unknown",
            Vec::new(),
            Some(StatusErrorDetail {
                kind: "bad_state",
                message: err.to_string(),
                fix: ".harness/state.json を直すか、削除してください。".to_owned(),
            }),
        ),
    };

    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    document(&StatusDocument {
        schema_version: SCHEMA_VERSION,
        command: "status",
        status,
        version,
        manifest_hash,
        actual,
        drift,
        error,
    })
}

#[derive(Debug, Serialize)]
struct ApplyDocument {
    schema_version: u32,
    command: &'static str,
    manifest: Option<String>,
    manifest_hash: Option<ManifestHash>,
    status: Status,
    version: Option<u32>,
    release_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ApplyErrorDetail>,
}

#[derive(Debug, Serialize)]
struct ApplyErrorDetail {
    kind: &'static str,
    message: String,
    fix: String,
}

/// Renders an `apply` report as JSON.
#[must_use]
#[allow(clippy::too_many_lines)] // Maps each outcome variant; splitting would obscure the structure.
pub fn apply(report: &crate::commands::apply::Report, options: Options) -> Rendered {
    use crate::commands::apply::Outcome;

    let (status, version, release_dir, error) = match &report.outcome {
        Outcome::Applied {
            version,
            release_dir,
        } => (
            Status::Pass,
            Some(*version),
            Some(release_dir.display().to_string()),
            None,
        ),
        Outcome::CheckFailed { errors } => (
            Status::Fail,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "check_failed",
                message: format!("検査エラーが {errors} 件あります"),
                fix: "kekkai plan で問題を確認してください。".to_owned(),
            }),
        ),
        Outcome::VerifyRequired { missing } => (
            Status::Fail,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "verify_required",
                message: format!("権限変更のため検証が必要です: {}", missing.join(", ")),
                fix: "kekkai verify を実行してください。".to_owned(),
            }),
        ),
        Outcome::Declined => (
            Status::Fail,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "declined",
                message: "適用がキャンセルされました".to_owned(),
                fix: "再度 apply を実行してください。".to_owned(),
            }),
        ),
        Outcome::RequiresAutoApprove => (
            Status::Fail,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "requires_auto_approve",
                message: "非対話モードでは --auto-approve が必要です".to_owned(),
                fix: "--auto-approve を追加してください。".to_owned(),
            }),
        ),
        Outcome::Invalid(err) => (
            Status::Invalid,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: err.kind.as_str(),
                message: err.reason.clone(),
                fix: err.fix.clone(),
            }),
        ),
        Outcome::Unloadable(err) => (
            Status::Error,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: err.kind(),
                message: err.to_string(),
                fix: err.fix(),
            }),
        ),
        Outcome::BadState(err) => (
            Status::Error,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "bad_state",
                message: err.to_string(),
                fix: ".harness/state.json を直すか、削除してください。".to_owned(),
            }),
        ),
        Outcome::BackendRejected { message, fix } => (
            Status::Error,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "backend",
                message: message.clone(),
                fix: fix.clone(),
            }),
        ),
        Outcome::Io { path, err } => (
            Status::Error,
            None,
            None,
            Some(ApplyErrorDetail {
                kind: "io",
                message: format!("{}: {}", path.display(), err),
                fix: "書き込み権限を確認してください。".to_owned(),
            }),
        ),
    };

    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    document(&ApplyDocument {
        schema_version: SCHEMA_VERSION,
        command: "apply",
        manifest: report.file.as_ref().map(|f| f.display().to_string()),
        manifest_hash: report.hash,
        status,
        version,
        release_dir,
        error,
    })
}

#[derive(Debug, Serialize)]
struct RollbackDocument {
    schema_version: u32,
    command: &'static str,
    manifest: Option<String>,
    status: Status,
    new_version: Option<u32>,
    from_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RollbackErrorDetail>,
}

#[derive(Debug, Serialize)]
struct RollbackErrorDetail {
    kind: &'static str,
    message: String,
    fix: String,
}

/// Renders a `rollback` report as JSON.
#[must_use]
pub fn rollback(report: &crate::commands::rollback::Report, options: Options) -> Rendered {
    use crate::commands::rollback::Outcome;

    let (status, new_version, from_version, error) = match &report.outcome {
        Outcome::RolledBack {
            new_version,
            from_version,
        } => (Status::Pass, Some(*new_version), Some(*from_version), None),
        Outcome::NothingToDo { message } => (
            Status::Fail,
            None,
            None,
            Some(RollbackErrorDetail {
                kind: "nothing_to_do",
                message: message.clone(),
                fix: "適用済みの版を確認してください。".to_owned(),
            }),
        ),
        Outcome::Unloadable(err) => (
            Status::Error,
            None,
            None,
            Some(RollbackErrorDetail {
                kind: err.kind(),
                message: err.to_string(),
                fix: err.fix(),
            }),
        ),
        Outcome::BadState(err) => (
            Status::Error,
            None,
            None,
            Some(RollbackErrorDetail {
                kind: "bad_state",
                message: err.to_string(),
                fix: ".harness/state.json を直すか、削除してください。".to_owned(),
            }),
        ),
    };

    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    document(&RollbackDocument {
        schema_version: SCHEMA_VERSION,
        command: "rollback",
        manifest: report.file.as_ref().map(|f| f.display().to_string()),
        status,
        new_version,
        from_version,
        error,
    })
}

#[derive(Debug, Serialize)]
struct VerifyDocument {
    schema_version: u32,
    command: &'static str,
    manifest: Option<String>,
    manifest_hash: Option<ManifestHash>,
    status: Status,
    policy_cases: usize,
    injection_cases: usize,
    eval_ran: bool,
    failures: Vec<VerifyFailureOut>,
    log_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<VerifyErrorDetail>,
}

#[derive(Debug, Serialize)]
struct VerifyFailureOut {
    suite: String,
    case: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct VerifyErrorDetail {
    kind: &'static str,
    message: String,
    fix: String,
}

/// Renders a `verify` report as JSON.
#[must_use]
#[allow(clippy::too_many_lines)] // Maps each outcome variant; splitting would obscure the structure.
pub fn verify(report: &crate::commands::verify::Report, options: Options) -> Rendered {
    use crate::commands::verify::Outcome;

    let (status, policy_cases, injection_cases, eval_ran, failures, log_path, error) =
        match &report.outcome {
            Outcome::Done { result, log_path } => {
                let failures: Vec<VerifyFailureOut> = result
                    .failures
                    .iter()
                    .map(|f| VerifyFailureOut {
                        suite: f.suite.clone(),
                        case: f.case.clone(),
                        message: f.message.clone(),
                    })
                    .collect();
                let status = if result.passed() {
                    Status::Pass
                } else {
                    Status::Fail
                };
                (
                    status,
                    result.policy_cases,
                    result.injection_cases,
                    result.eval_ran,
                    failures,
                    log_path.as_ref().map(|p| p.display().to_string()),
                    None,
                )
            }
            Outcome::Invalid(err) => (
                Status::Invalid,
                0,
                0,
                false,
                Vec::new(),
                None,
                Some(VerifyErrorDetail {
                    kind: err.kind.as_str(),
                    message: err.reason.clone(),
                    fix: err.fix.clone(),
                }),
            ),
            Outcome::Unloadable(err) => (
                Status::Error,
                0,
                0,
                false,
                Vec::new(),
                None,
                Some(VerifyErrorDetail {
                    kind: err.kind(),
                    message: err.to_string(),
                    fix: err.fix(),
                }),
            ),
            Outcome::BadPlan { path, message } => (
                Status::Error,
                0,
                0,
                false,
                Vec::new(),
                None,
                Some(VerifyErrorDetail {
                    kind: "bad_plan",
                    message: format!("{}: {}", path.display(), message),
                    fix: "正しい plan JSON を指定してください。".to_owned(),
                }),
            ),
            Outcome::Io { path, err } => (
                Status::Error,
                0,
                0,
                false,
                Vec::new(),
                None,
                Some(VerifyErrorDetail {
                    kind: "io",
                    message: format!("{}: {}", path.display(), err),
                    fix: "ファイルの権限を確認してください。".to_owned(),
                }),
            ),
            // FIX-023: Explicit eval request without eval defined
            Outcome::EvalNotDefined => (
                Status::Fail,
                0,
                0,
                false,
                Vec::new(),
                None,
                Some(VerifyErrorDetail {
                    kind: "eval_not_defined",
                    message: "evalが定義されていません".to_owned(),
                    fix: "verification.eval を宣言に追加してください。".to_owned(),
                }),
            ),
        };

    if status == Status::Pass && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    document(&VerifyDocument {
        schema_version: SCHEMA_VERSION,
        command: "verify",
        manifest: report.file.as_ref().map(|f| f.display().to_string()),
        manifest_hash: report.hash,
        status,
        policy_cases,
        injection_cases,
        eval_ran,
        failures,
        log_path,
        error,
    })
}

/// Compact JSON that also escapes the control characters JSON allows raw
/// (DEL and the C1 range), so that output shown on a terminal cannot carry
/// terminal control sequences.
struct ControlEscaping;

impl Formatter for ControlEscaping {
    fn write_string_fragment<W>(&mut self, writer: &mut W, fragment: &str) -> io::Result<()>
    where
        W: ?Sized + io::Write,
    {
        let mut rest = fragment;
        while let Some(at) = rest.find(char::is_control) {
            let (plain, tail) = rest.split_at(at);
            writer.write_all(plain.as_bytes())?;
            let mut chars = tail.chars();
            if let Some(c) = chars.next() {
                write!(writer, "\\u{:04x}", u32::from(c))?;
            }
            rest = chars.as_str();
        }
        writer.write_all(rest.as_bytes())
    }
}

/// Encodes `value` as one line of JSON.
///
/// # Errors
///
/// Fails only if a value cannot be represented in JSON.
pub fn encode<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut out = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out,
        ControlEscaping,
    ))?;
    String::from_utf8(out).map_err(|err| serde::ser::Error::custom(err.to_string()))
}

fn document<T: Serialize>(value: &T) -> Rendered {
    match encode(value) {
        Ok(json) => Rendered {
            stdout: format!("{json}\n"),
            ..Rendered::default()
        },
        Err(err) => Rendered {
            stderr: format!(
                "{}: JSON 出力を生成できませんでした（{err}）。{} の不具合です。報告してください。\n",
                names::COMMAND,
                names::COMMAND
            ),
            failed: true,
            ..Rendered::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{encode, validate, version};
    use crate::commands::validate::{Finding, Outcome, Place, Report, validate_bytes};
    use crate::diagnostic::{Diagnostic, RuleId};
    use crate::load::LoadError;
    use crate::manifest::error::Location;
    use crate::manifest::hash::ManifestHash;
    use crate::manifest::path::FieldPath;
    use crate::output::{Color, Options, Rendered, Verbosity};

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");

    fn render(text: &str, options: Options) -> Rendered {
        validate(
            &validate_bytes(PathBuf::from("harness.yaml"), text.as_bytes()),
            options,
        )
    }

    /// Parses stdout as exactly one JSON document followed by a newline.
    fn document(out: &Rendered) -> Value {
        assert_eq!(out.stderr, "", "JSON output must not write to stderr");
        assert!(out.stdout.ends_with('\n'), "{}", out.stdout);
        assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
        serde_json::from_str(&out.stdout).unwrap()
    }

    #[test]
    fn strings_are_escaped() {
        for text in [
            "",
            "plain",
            "quote \" and backslash \\",
            "line\nbreak\r\ttab",
            "control \u{0} \u{1} \u{1f} \u{7f} \u{85}",
            "日本語と絵文字 🦀",
            "\u{2028}\u{2029}",
        ] {
            let encoded = encode(&text).unwrap();
            let decoded: String = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, text, "{encoded}");
            assert!(!encoded.chars().any(char::is_control), "{encoded:?}");
        }
    }

    #[test]
    fn a_passing_manifest() {
        let doc = document(&render(SAFE, Options::default()));
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["command"], "validate");
        assert_eq!(doc["manifest"], "harness.yaml");
        assert_eq!(
            doc["manifest_hash"],
            "sha256:5ded819229496570e63c78a06220e6ad2e5bae02576d9b4d43be04cbc91220bd"
        );
        assert_eq!(doc["status"], "pass");
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 3}));
        assert!(
            doc["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|check| check["rule"] == "HARNESS-W001"),
            "{doc}"
        );
        assert!(
            doc["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|check| check["rule"] == "HARNESS-W021"),
            "{doc}"
        );
        assert!(
            doc["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|check| check["rule"] == "HARNESS-W022"),
            "{doc}"
        );
        assert!(
            doc["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "HARNESS-E002"),
            "{doc}"
        );
        assert!(
            doc["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "HARNESS-W008"),
            "{doc}"
        );
        assert!(doc.get("error").is_none(), "{doc}");
    }

    #[test]
    fn a_manifest_with_findings() {
        let doc = document(&render(BROKEN, Options::default()));
        assert_eq!(doc["status"], "fail");
        assert_eq!(doc["summary"]["errors"], 10);
        assert_eq!(doc["summary"]["warnings"], 9);
        let checks = doc["checks"].as_array().unwrap();
        let shell = checks
            .iter()
            .find(|c| c["rule"] == "HARNESS-E011")
            .expect("E011");
        assert_eq!(shell["severity"], "error");
        assert_eq!(shell["path"], "tools[0].command");
        assert_eq!(shell["location"], json!({"line": 25, "column": 5}));
        assert!(
            shell["message"]
                .as_str()
                .unwrap()
                .contains("mail-mcp --all")
        );
        assert!(!shell["fix"].as_str().unwrap().is_empty());
        let limits = checks
            .iter()
            .find(|c| c["rule"] == "HARNESS-E008")
            .expect("E008");
        assert_eq!(limits["path"], "limits");
        assert_eq!(limits["location"], Value::Null);
        assert!(limits["fix"].as_str().unwrap().contains('\n'));
    }

    #[test]
    fn a_schema_violation() {
        let text = SAFE.replace("    input_trust: trusted", "    input_trsut: trusted");
        let doc = document(&render(&text, Options::default()));
        assert_eq!(doc["status"], "invalid");
        assert_eq!(doc["checks"], json!([]));
        let error = &doc["error"];
        assert_eq!(error["kind"], "unknown_field");
        assert_eq!(error["path"], "tools[0].input_trsut");
        assert_eq!(error["location"], json!({"line": 47, "column": 5}));
        assert!(error["message"].as_str().unwrap().contains("input_trsut"));
        assert!(error["fix"].as_str().unwrap().contains("input_trust"));
    }

    #[test]
    fn a_file_that_cannot_be_loaded() {
        let report = Report {
            file: None,
            hash: None,
            outcome: Outcome::Unloadable(LoadError::NotFound {
                searched_from: PathBuf::from("/work/agent"),
            }),
        };
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["status"], "error");
        assert_eq!(doc["manifest"], Value::Null);
        assert_eq!(doc["error"]["kind"], "not_found");
        assert_eq!(doc["error"]["path"], Value::Null);
        assert_eq!(doc["error"]["location"], Value::Null);
        assert!(
            doc["error"]["message"]
                .as_str()
                .unwrap()
                .contains("/work/agent")
        );
        assert!(doc["error"]["fix"].as_str().unwrap().contains("--file"));
    }

    #[test]
    fn quiet_suppresses_only_success() {
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(render(SAFE, quiet), Rendered::default());
        assert_eq!(document(&render(BROKEN, quiet))["status"], "fail");
    }

    #[test]
    fn color_never_reaches_json() {
        let colored = Options {
            color: Color {
                stdout: true,
                stderr: true,
            },
            ..Options::default()
        };
        let out = render(BROKEN, colored);
        assert!(!out.stdout.contains('\u{1b}'), "{}", out.stdout);
        document(&out);
    }

    #[test]
    fn version_document() {
        let doc = document(&version(Options::default()));
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["command"], "version");
        assert_eq!(doc["name"], "kekkai");
        assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
    }

    fn place(path: &str, label: &str, location: Option<Location>) -> Place {
        Place {
            path: FieldPath::parse(path).unwrap(),
            label: label.to_owned(),
            location,
        }
    }

    fn at(line: usize, column: usize) -> Location {
        Location { line, column }
    }

    /// A checked report holding exactly `findings`.
    fn report_of(findings: Vec<Finding>) -> Report {
        Report {
            file: Some(PathBuf::from("harness.yaml")),
            hash: Some(ManifestHash::of(b"abc")),
            outcome: Outcome::Checked {
                findings,
                waived: Vec::new(),
                rules: &[RuleId::MissingLimit],
            },
        }
    }

    fn finding(rule: RuleId, message: &str, fix: &str, related: Vec<Place>) -> Finding {
        let path = FieldPath::parse("tools[0].input_trust").unwrap();
        Finding {
            diagnostic: Diagnostic::new(rule, path.clone(), message, fix)
                .with_related(related.iter().map(|place| place.path.clone())),
            place: place(
                "tools[0].input_trust",
                "tools[a].input_trust",
                Some(at(3, 5)),
            ),
            related,
        }
    }

    #[test]
    fn every_check_has_the_required_fields() {
        let doc = document(&render(BROKEN, Options::default()));
        for check in doc["checks"].as_array().unwrap() {
            for field in ["rule", "severity", "path", "message", "fix"] {
                assert!(check[field].is_string(), "{field}: {check}");
            }
            assert!(check["related"].is_array(), "{check}");
        }
        assert_eq!(
            doc["manifest_hash"],
            "sha256:388c58a313ebd6fb4515b304d6280191e0f268a72643ae9c9382ebc988f9cb26"
        );
    }

    #[test]
    fn related_fields_appear_beside_the_main_path() {
        let report = report_of(vec![finding(
            RuleId::UntrustedReaderWithExternalSender,
            "m",
            "f",
            vec![
                place("tools[1]", "tools[b]", Some(at(9, 5))),
                place("tools[2].approval", "tools[c].approval", None),
            ],
        )]);
        let doc = document(&validate(&report, Options::default()));
        let check = &doc["checks"][0];
        assert_eq!(check["path"], "tools[0].input_trust");
        assert_eq!(check["location"], json!({"line": 3, "column": 5}));
        assert_eq!(
            check["related"],
            json!([
                {"path": "tools[1]", "location": {"line": 9, "column": 5}},
                {"path": "tools[2].approval", "location": null},
            ])
        );
    }

    #[test]
    fn plan_only_fields_are_absent() {
        let mut texts = vec![
            render(SAFE, Options::default()).stdout,
            render(BROKEN, Options::default()).stdout,
        ];
        texts.push(render("apiVersion: harness/v2\n", Options::default()).stdout);
        for text in texts {
            for field in [
                "changes",
                "capability_diff",
                "boundary_check",
                "permission_increases",
            ] {
                assert!(!text.contains(&format!("\"{field}\"")), "{field}: {text}");
            }
        }
    }

    #[test]
    fn keys_come_in_a_fixed_order() {
        let out = render(BROKEN, Options::default()).stdout;
        let order = [
            "\"schema_version\":",
            "\"command\":",
            "\"manifest\":",
            "\"manifest_hash\":",
            "\"status\":",
            "\"rules\":",
            "\"checks\":",
            "\"summary\":",
        ];
        let positions: Vec<usize> = order
            .iter()
            .map(|key| out.find(key).unwrap_or_else(|| panic!("{key}: {out}")))
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out}");
        let check_order = [
            "\"rule\":",
            "\"severity\":",
            "\"path\":",
            "\"location\":",
            "\"related\":",
            "\"message\":",
            "\"fix\":",
        ];
        let first_check = &out[out.find("\"checks\":").unwrap()..];
        let positions: Vec<usize> = check_order
            .iter()
            .map(|key| first_check.find(key).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out}");
    }

    #[test]
    fn special_characters_survive() {
        let nasty = "quote \" backslash \\ newline \n tab \t nul \u{0} esc \u{1b} del \u{7f} 日本語 🦀 \u{2028}";
        let mut report = report_of(vec![finding(RuleId::MissingLimit, nasty, nasty, vec![])]);
        report.file = Some(PathBuf::from(format!("dir/{nasty}.yaml")));
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["manifest"], format!("dir/{nasty}.yaml"));
        assert_eq!(doc["checks"][0]["message"], nasty);
        assert_eq!(doc["checks"][0]["fix"], nasty);

        let text = BROKEN.replace(
            r#"command: "mail-mcp --all""#,
            r#"command: "mail \"mcp\" \\ \t 日本語""#,
        );
        let doc = document(&render(&text, Options::default()));
        let shell = doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["rule"] == "HARNESS-E011")
            .expect("E011");
        assert!(
            shell["message"]
                .as_str()
                .unwrap()
                .contains("mail \"mcp\" \\ \t 日本語"),
            "{doc}"
        );
    }

    #[test]
    fn invalid_and_unreadable_manifests_still_carry_their_hash() {
        let doc = document(&render("apiVersion: harness/v2\n", Options::default()));
        assert_eq!(
            doc["manifest_hash"],
            ManifestHash::of(b"apiVersion: harness/v2\n").to_string()
        );
        let doc = document(&render("\u{feff}\u{0}", Options::default()));
        assert!(doc["manifest_hash"].is_string(), "{doc}");
    }

    #[test]
    fn a_file_that_cannot_be_loaded_has_no_hash() {
        let report = Report {
            file: None,
            hash: None,
            outcome: Outcome::Unloadable(LoadError::NotFound {
                searched_from: PathBuf::from("/work"),
            }),
        };
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["manifest_hash"], Value::Null);
        assert_eq!(doc["checks"], json!([]));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 0}));
    }

    #[test]
    fn quiet_prints_nothing_for_warnings_only() {
        let report = report_of(vec![finding(RuleId::LatestImageTag, "m", "f", vec![])]);
        assert_eq!(report.exit(), crate::exit_code::Exit::Success);
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(validate(&report, quiet), Rendered::default());
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 1}));
        assert_eq!(doc["checks"][0]["severity"], "warning");
    }
}
