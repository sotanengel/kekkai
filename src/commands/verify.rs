//! `kekkai verify`: policy unit tests, injection mock, eval hook (§8).

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::exit_code::Exit;
use crate::generate;
use crate::load::{self, LoadError};
use crate::manifest::error::SchemaError;
use crate::manifest::hash::ManifestHash;
use crate::manifest::model::{Draft, Manifest};
use crate::state;
use crate::verify::{self, Suite, VerifyResult};
use crate::{discover, manifest};

/// Options for verify.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Manifest path override.
    pub file: Option<PathBuf>,
    /// Which suites to run.
    pub suite: Suite,
    /// Skip the eval hook even if configured / selected.
    pub skip_eval: bool,
    /// Plan JSON path (`--against-plan`); overrides suite selection when set.
    pub against_plan: Option<PathBuf>,
    /// Whether --suite eval was explicitly requested (not via --against-plan or default).
    pub eval_explicit: bool,
}

/// Outcome of verify.
#[derive(Debug)]
pub enum Outcome {
    /// Verify finished (pass or fail with findings).
    Done {
        /// Structured result.
        result: VerifyResult,
        /// Log path when written.
        log_path: Option<PathBuf>,
    },
    /// Manifest schema violation.
    Invalid(SchemaError),
    /// Manifest could not be located or read.
    Unloadable(LoadError),
    /// `--against-plan` could not be read.
    BadPlan {
        /// Path that failed.
        path: PathBuf,
        /// Why.
        message: String,
    },
    /// I/O while loading policy or writing the log.
    Io {
        /// Path that failed.
        path: PathBuf,
        /// OS error.
        err: io::Error,
    },
    /// FIX-023: --suite eval was explicit but eval is not defined.
    EvalNotDefined,
}

/// Report.
#[derive(Debug)]
pub struct Report {
    /// Manifest path.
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
            Outcome::Done { result, .. } if result.passed() => Exit::Success,
            // FIX-023: Explicit eval request without eval defined is a failure
            Outcome::Done { .. } | Outcome::EvalNotDefined => Exit::Failure,
            Outcome::Invalid(_)
            | Outcome::Unloadable(_)
            | Outcome::BadPlan { .. }
            | Outcome::Io { .. } => Exit::Usage,
        }
    }
}

struct Loaded {
    shown: PathBuf,
    hash: ManifestHash,
    manifest_dir: PathBuf,
    text: String,
    parsed: crate::manifest::ParsedManifest,
}

/// Runs verify.
#[must_use]
pub fn run(options: &Options, cwd: &io::Result<PathBuf>) -> Report {
    let loaded = match load_for_verify(options, cwd) {
        Ok(loaded) => loaded,
        Err(report) => return report,
    };

    // FIX-023: Check if eval is explicitly requested but not defined
    if options.eval_explicit && loaded.parsed.manifest.verification.eval.is_none() {
        return Report {
            file: Some(loaded.shown),
            hash: Some(loaded.hash),
            outcome: Outcome::EvalNotDefined,
        };
    }

    let (suite, skip_eval) = match resolve_suite(options, &loaded) {
        Ok(pair) => pair,
        Err(report) => return report,
    };
    let mut options = options.clone();
    options.suite = suite;
    options.skip_eval = skip_eval;
    let policy_json = match load_policy_json(
        &loaded.manifest_dir,
        &loaded.parsed.manifest,
        &loaded.text,
        loaded.hash,
    ) {
        Ok(text) => text,
        Err((path, err)) => {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Io { path, err },
            };
        }
    };
    let (policy_dir, injection_dir, eval_cmd) = suite_inputs(&loaded.parsed.manifest, &options);
    let result = verify::run(
        &loaded.manifest_dir,
        loaded.hash,
        &policy_json,
        policy_dir.as_deref(),
        injection_dir.as_deref(),
        eval_cmd.as_deref(),
        options.suite,
    );
    let log_path = match verify::write_log(&loaded.manifest_dir, &result) {
        Ok(path) => Some(path),
        Err(err) => {
            return Report {
                file: Some(loaded.shown),
                hash: Some(loaded.hash),
                outcome: Outcome::Io {
                    path: loaded.manifest_dir.join(".harness/logs"),
                    err,
                },
            };
        }
    };
    Report {
        file: Some(loaded.shown),
        hash: Some(loaded.hash),
        outcome: Outcome::Done { result, log_path },
    }
}

#[allow(clippy::result_large_err)]
fn resolve_suite(options: &Options, loaded: &Loaded) -> Result<(Suite, bool), Report> {
    let Some(path) = &options.against_plan else {
        return Ok((options.suite, options.skip_eval));
    };
    let plan = match verify::load_plan_for_verify(path) {
        Ok(plan) => plan,
        Err(message) => {
            return Err(Report {
                file: Some(loaded.shown.clone()),
                hash: Some(loaded.hash),
                outcome: Outcome::BadPlan {
                    path: path.clone(),
                    message,
                },
            });
        }
    };
    let diff = plan.capability_diff();
    let eval_required = loaded
        .parsed
        .manifest
        .verification
        .eval
        .as_ref()
        .is_some_and(|e| e.required_on_permission_increase);
    Ok(verify::suite_for_diff(&diff, eval_required))
}

fn suite_inputs(
    manifest: &Manifest<Draft>,
    options: &Options,
) -> (Option<PathBuf>, Option<PathBuf>, Option<Vec<String>>) {
    let policy_dir = manifest
        .verification
        .policy_tests
        .as_ref()
        .map(|t| PathBuf::from(t.as_str()));
    let injection_dir = manifest
        .verification
        .injection_tests
        .as_ref()
        .map(|t| PathBuf::from(t.as_str()));
    let eval_cmd = if options.skip_eval || !options.suite.includes_eval() {
        None
    } else {
        manifest.verification.eval.as_ref().map(|e| {
            let mut argv = vec![e.command.program.as_str().to_owned()];
            argv.extend(e.command.args.iter().map(|a| a.as_str().to_owned()));
            argv
        })
    };
    (policy_dir, injection_dir, eval_cmd)
}

#[allow(clippy::result_large_err)]
fn load_for_verify(options: &Options, cwd: &io::Result<PathBuf>) -> Result<Loaded, Report> {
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
    Ok(Loaded {
        shown,
        hash,
        manifest_dir,
        text,
        parsed,
    })
}

fn load_policy_json(
    manifest_dir: &Path,
    manifest: &Manifest<Draft>,
    text: &str,
    hash: ManifestHash,
) -> Result<String, (PathBuf, io::Error)> {
    if let Ok(Some(state)) = state::load(manifest_dir)
        && let Some(release) = state.current()
    {
        let path = state::release_dir(manifest_dir, release.version).join("policy.json");
        if path.is_file() {
            return fs::read_to_string(&path).map_err(|err| (path, err));
        }
    }
    Ok(generate::artifacts(manifest, text, hash, manifest_dir).policy_json)
}
