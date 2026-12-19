//! `kekkai apply`: write a release and update last-applied state (§7).
//!
//! Writes compose / Envoy / policy / snapshot under `.harness/releases/vN/`
//! and updates `state.json`. Container start (`docker compose up`) is deferred.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::capability::enumerate;
use crate::exit_code::Exit;
use crate::generate;
use crate::load::{self, LoadError};
use crate::manifest::error::SchemaError;
use crate::manifest::hash::ManifestHash;
use crate::rules;
use crate::state::{self, ArtifactHashes, Release, SCHEMA_VERSION, State, StateError};
use crate::{discover, manifest};

/// Options for `kekkai apply`.
#[derive(Debug, Clone)]
pub struct Options {
    /// Manifest path override.
    pub file: Option<PathBuf>,
    /// Skip interactive approval (CI). Checks still run.
    pub auto_approve: bool,
    /// Use a saved plan instead of computing one.
    pub plan: Option<PathBuf>,
    /// Backend to use (docker only for MVP).
    pub backend: String,
    /// Whether stdin is a terminal.
    pub stdin_is_terminal: bool,
    /// Whether stdout is a terminal.
    pub stdout_is_terminal: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            file: None,
            auto_approve: false,
            plan: None,
            backend: "docker".to_owned(),
            stdin_is_terminal: false,
            stdout_is_terminal: false,
        }
    }
}

/// Outcome of apply.
#[derive(Debug)]
pub enum Outcome {
    /// A new release was written.
    Applied {
        /// Version number written.
        version: u32,
        /// Directory of the release.
        release_dir: PathBuf,
    },
    /// Checks failed; nothing was written.
    CheckFailed {
        /// How many error findings blocked apply.
        errors: usize,
    },
    /// Permission change requires a passing verify for this manifest hash.
    VerifyRequired {
        /// Suites that are still missing.
        missing: Vec<&'static str>,
    },
    /// User declined confirmation prompt.
    Declined,
    /// Non-TTY requires --auto-approve (FIX-019).
    RequiresAutoApprove,
    /// Schema invalid.
    Invalid(SchemaError),
    /// Manifest unreadable.
    Unloadable(LoadError),
    /// State unreadable / unwritable.
    BadState(StateError),
    /// Release files could not be written.
    Io {
        /// Path that failed.
        path: PathBuf,
        /// Cause.
        err: io::Error,
    },
    /// `--backend` is not docker, or it disagrees with the declaration.
    BackendRejected {
        /// What was wrong.
        message: String,
        /// What to pass instead.
        fix: String,
    },
}

/// Report for rendering.
#[derive(Debug)]
pub struct Report {
    /// Manifest path shown to the user.
    pub file: Option<PathBuf>,
    /// Hash when known.
    pub hash: Option<ManifestHash>,
    /// Result.
    pub outcome: Outcome,
}

impl Report {
    /// Exit code.
    #[must_use]
    pub fn exit(&self) -> Exit {
        match &self.outcome {
            Outcome::Applied { .. } => Exit::Success,
            Outcome::CheckFailed { .. }
            | Outcome::VerifyRequired { .. }
            | Outcome::Declined
            | Outcome::RequiresAutoApprove => Exit::Failure,
            Outcome::Invalid(_)
            | Outcome::Unloadable(_)
            | Outcome::BadState(_)
            | Outcome::Io { .. }
            | Outcome::BackendRejected { .. } => Exit::Usage,
        }
    }
}

/// Runs apply.
#[must_use]
pub fn run(options: &Options, cwd: &io::Result<PathBuf>) -> Report {
    if let Err(err) = crate::backend::require_docker_backend(&options.backend) {
        return Report {
            file: options.file.clone(),
            hash: None,
            outcome: Outcome::BackendRejected {
                message: err.message,
                fix: err.fix,
            },
        };
    }
    let loaded = match load_for_apply(options, cwd) {
        Ok(loaded) => loaded,
        Err(report) => return report,
    };
    let declared_backend = loaded.parsed.manifest.runtime.backend.to_string();
    if let Err(err) = crate::backend::require_matching_backend(&options.backend, &declared_backend)
    {
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::BackendRejected {
                message: err.message,
                fix: err.fix,
            },
        };
    }
    let errors = count_blocking_errors(&loaded);
    if errors > 0 {
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::CheckFailed { errors },
        };
    }
    if let Some(missing) = missing_verify_suites(&loaded) {
        // FIX-019: Permission increase gate cannot be bypassed by --auto-approve
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::VerifyRequired { missing },
        };
    }

    // FIX-019: Confirmation prompt logic
    if !options.auto_approve {
        // Non-TTY: require --auto-approve
        if !options.stdin_is_terminal || !options.stdout_is_terminal {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::RequiresAutoApprove,
            };
        }
        // TTY: show confirmation prompt
        if !confirm_apply() {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Declined,
            };
        }
    }

    write_release(loaded)
}

/// Prompts the user for confirmation. Returns true if they confirm.
fn confirm_apply() -> bool {
    use std::io::{BufRead, Write};

    eprint!("適用を実行しますか？ [y/N]: ");
    let _ = io::stderr().flush();

    let stdin = io::stdin();
    let mut line = String::new();
    if stdin.lock().read_line(&mut line).is_err() {
        return false;
    }
    let answer = line.trim().to_lowercase();
    answer == "y" || answer == "yes"
}

fn capability_diff(loaded: &Loaded) -> crate::capability::CapabilityDiff {
    let prev_caps = loaded
        .previous
        .as_ref()
        .map(State::current_capabilities)
        .unwrap_or_default();
    let mut diff = crate::capability::CapabilityDiff::between(&prev_caps, &loaded.declared);
    if let Some(prev) = state::previous_manifest(&loaded.manifest_dir, loaded.previous.as_ref()) {
        diff.tool_identity =
            crate::capability::tool_identity_changes(&prev, &loaded.parsed.manifest);
        diff.model_identity =
            crate::capability::model_identity_change(&prev, &loaded.parsed.manifest);
    }
    diff
}

fn missing_verify_suites(loaded: &Loaded) -> Option<Vec<&'static str>> {
    let diff = capability_diff(loaded);
    let eval_required = loaded
        .parsed
        .manifest
        .verification
        .eval
        .as_ref()
        .is_some_and(|e| e.required_on_permission_increase);
    let required = crate::verify::required_suites(&diff, eval_required);
    if required.is_empty() {
        return None;
    }
    let Some(result) = crate::verify::load_log(&loaded.manifest_dir, loaded.hash) else {
        return Some(required.labels());
    };
    if crate::verify::covers(&result, &required) {
        None
    } else {
        Some(required.labels())
    }
}

struct Loaded {
    shown: PathBuf,
    hash: ManifestHash,
    manifest_dir: PathBuf,
    text: String,
    parsed: crate::manifest::ParsedManifest,
    previous: Option<State>,
    declared: crate::capability::CapabilitySet,
}

#[allow(clippy::result_large_err)]
fn load_for_apply(options: &Options, cwd: &io::Result<PathBuf>) -> Result<Loaded, Report> {
    let path = load::locate(options.file.as_deref(), cwd).map_err(|err| Report {
        file: options.file.clone(),
        hash: None,
        outcome: Outcome::Unloadable(err),
    })?;
    let shown = match (options.file.as_deref(), cwd) {
        (Some(file), _) => file.to_path_buf(),
        (None, Ok(cwd)) => discover::relative_to(cwd, &path),
        (None, Err(_)) => path.clone(),
    };
    let bytes = load::read(&path).map_err(|err| Report {
        file: Some(shown.clone()),
        hash: None,
        outcome: Outcome::Unloadable(err),
    })?;
    let hash = ManifestHash::of(&bytes);
    let manifest_dir = path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let text = std::str::from_utf8(&bytes)
        .map(str::to_owned)
        .map_err(|err| Report {
            file: Some(shown.clone()),
            hash: Some(hash),
            outcome: Outcome::Unloadable(LoadError::Unreadable {
                path: path.clone(),
                source: io::Error::new(io::ErrorKind::InvalidData, err),
            }),
        })?;
    let parsed = manifest::parse_manifest(&text).map_err(|err| Report {
        file: Some(shown.clone()),
        hash: Some(hash),
        outcome: Outcome::Invalid(err),
    })?;
    let previous = state::load(&manifest_dir).map_err(|err| Report {
        file: Some(shown.clone()),
        hash: Some(hash),
        outcome: Outcome::BadState(err),
    })?;
    let declared = enumerate(&parsed.manifest);
    Ok(Loaded {
        shown,
        hash,
        manifest_dir,
        text,
        parsed,
        previous,
        declared,
    })
}

fn count_blocking_errors(loaded: &Loaded) -> usize {
    let diff = capability_diff(loaded);
    let checked = rules::check_plan_in(
        &loaded.parsed.manifest,
        &diff,
        rules::today_utc(),
        &loaded.manifest_dir,
    );
    let mut errors = checked
        .findings
        .iter()
        .filter(|d| d.severity == crate::diagnostic::Severity::Error)
        .count();
    if let Some(boundary_ref) = &loaded.parsed.manifest.boundary {
        let bpath = loaded.manifest_dir.join(boundary_ref.reference.as_str());
        match fs::read_to_string(&bpath).and_then(|t| {
            crate::boundary::parse(&t)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.reason))
        }) {
            Ok(boundary) => {
                let outcome =
                    crate::boundary::check(&loaded.parsed.manifest, &loaded.declared, &boundary);
                if !outcome.counterexamples.is_empty() {
                    errors = errors.saturating_add(outcome.counterexamples.len());
                }
            }
            Err(_) => errors = errors.saturating_add(1),
        }
    }
    errors
}

fn write_unbound(
    loaded: &Loaded,
    release_dir: &Path,
    arts: &generate::Artifacts,
) -> Option<Report> {
    let failure = |path: PathBuf, err: io::Error| Report {
        file: Some(loaded.shown.clone()),
        hash: Some(loaded.hash),
        outcome: Outcome::Io { path, err },
    };
    if let Some(conf) = &arts.unbound_conf {
        let out = release_dir.join("unbound.conf");
        if let Err(err) = fs::write(&out, conf) {
            return Some(failure(out, err));
        }
    }
    if let Some(docker) = &arts.unbound_dockerfile {
        let dir = release_dir.join("dns-filter");
        if let Err(err) = fs::create_dir_all(&dir) {
            return Some(failure(dir.clone(), err));
        }
        let out = dir.join("Dockerfile");
        if let Err(err) = fs::write(&out, docker) {
            return Some(failure(out, err));
        }
    }
    None
}

#[allow(clippy::too_many_lines)]
fn write_release(loaded: Loaded) -> Report {
    let next_version = loaded
        .previous
        .as_ref()
        .map_or(1, |s| s.current_version.saturating_add(1));
    let release_dir = state::release_dir(&loaded.manifest_dir, next_version);
    if let Err(err) = fs::create_dir_all(&release_dir) {
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::Io {
                path: release_dir,
                err,
            },
        };
    }
    let arts = generate::artifacts(
        &loaded.parsed.manifest,
        &loaded.text,
        loaded.hash,
        &loaded.manifest_dir,
    );
    for (name, contents) in [
        ("docker-compose.yaml", arts.docker_compose.as_str()),
        ("egress-proxy.yaml", arts.egress_proxy.as_str()),
        ("policy.json", arts.policy_json.as_str()),
        ("manifest.snapshot.yaml", arts.manifest_snapshot.as_str()),
    ] {
        let out = release_dir.join(name);
        if let Err(err) = fs::write(&out, contents) {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Io { path: out, err },
            };
        }
    }
    if let Some(report) = write_unbound(&loaded, &release_dir, &arts) {
        return report;
    }
    if let Some(config) = &arts.codex_config {
        let dir = release_dir.join("codex-home");
        if let Err(err) = fs::create_dir_all(&dir) {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Io { path: dir, err },
            };
        }
        let out = dir.join("config.toml");
        if let Err(err) = fs::write(&out, config) {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Io { path: out, err },
            };
        }
    }
    let artifact_hashes = ArtifactHashes::compute(
        &arts.docker_compose,
        &arts.egress_proxy,
        &arts.policy_json,
        &arts.manifest_snapshot,
        arts.unbound_conf.as_deref().unwrap_or(""),
        arts.unbound_dockerfile.as_deref().unwrap_or(""),
    );
    let release = Release {
        version: next_version,
        applied_at: now_rfc3339(),
        manifest_hash: loaded.hash,
        backend: "docker".into(),
        capabilities: loaded
            .declared
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect(),
        artifact_hashes: Some(artifact_hashes),
    };
    let mut new_state = loaded.previous.unwrap_or(State {
        schema_version: SCHEMA_VERSION,
        current_version: 0,
        releases: Vec::new(),
    });
    new_state.current_version = next_version;
    new_state.releases.push(release);
    if let Err(err) = state::save(&loaded.manifest_dir, &new_state) {
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::BadState(err),
        };
    }
    let _ = fs::write(
        release_dir.join(".applied"),
        format!("version={next_version}\nhash={}\n", loaded.hash),
    );
    Report {
        file: Some(loaded.shown),
        hash: Some(loaded.hash),
        outcome: Outcome::Applied {
            version: next_version,
            release_dir,
        },
    }
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("{secs}+00:00")
}

#[cfg(test)]
mod tests {
    use super::{Options, Outcome, run};
    use crate::exit_code::Exit;
    use crate::names;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_init() -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kekkai-apply-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let init = crate::commands::init::run(
            &crate::commands::init::Options {
                dir: Some(dir.clone()),
                ..crate::commands::init::Options::default()
            },
            &Ok(dir.clone()),
        );
        assert_eq!(init.exit(), Exit::Success);
        dir
    }

    #[test]
    fn apply_after_init_writes_release_and_state() {
        let dir = temp_init();
        let verify = crate::commands::verify::run(
            &crate::commands::verify::Options {
                file: Some(dir.join(names::MANIFEST_FILE)),
                suite: crate::verify::Suite::All,
                skip_eval: false,
                against_plan: None,
                eval_explicit: false,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(verify.exit(), Exit::Success, "{:?}", verify.outcome);
        let report = run(
            &Options {
                file: Some(dir.join(names::MANIFEST_FILE)),
                auto_approve: true,
                stdin_is_terminal: true,
                stdout_is_terminal: true,
                ..Options::default()
            },
            &Ok(dir.clone()),
        );
        assert_eq!(report.exit(), Exit::Success, "{:?}", report.outcome);
        let Outcome::Applied {
            version,
            release_dir,
        } = &report.outcome
        else {
            panic!("{:?}", report.outcome);
        };
        assert_eq!(*version, 1);
        assert!(release_dir.join("docker-compose.yaml").is_file());
        assert!(release_dir.join("egress-proxy.yaml").is_file());
        assert!(release_dir.join("policy.json").is_file());
        assert!(dir.join(names::STATE_DIR).join("state.json").is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_tty_requires_auto_approve() {
        let dir = temp_init();
        // Need to run verify first to clear the permission gate
        let verify = crate::commands::verify::run(
            &crate::commands::verify::Options {
                file: Some(dir.join(names::MANIFEST_FILE)),
                suite: crate::verify::Suite::All,
                skip_eval: false,
                against_plan: None,
                eval_explicit: false,
            },
            &Ok(dir.clone()),
        );
        assert_eq!(verify.exit(), Exit::Success, "{:?}", verify.outcome);

        let report = run(
            &Options {
                file: Some(dir.join(names::MANIFEST_FILE)),
                auto_approve: false,
                stdin_is_terminal: false,
                stdout_is_terminal: false,
                ..Options::default()
            },
            &Ok(dir.clone()),
        );
        assert!(
            matches!(report.outcome, Outcome::RequiresAutoApprove),
            "Expected RequiresAutoApprove but got {:?}",
            report.outcome
        );
        assert_eq!(report.exit(), Exit::Failure);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
