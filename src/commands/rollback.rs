//! `kekkai rollback`: record a new release pointing to a previous version's artifacts (§7.3).
//!
//! FIX-008: Rollback creates a new version entry that copies/references the target
//! release's artifacts, preserving history. Exit code 1 for failure cases.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::discover;
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::state::{self, ArtifactHashes, Release, StateError};

/// Options for rollback.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Manifest path override.
    pub file: Option<PathBuf>,
    /// Version to restore; defaults to the previous release.
    pub to: Option<u32>,
}

/// Outcome.
#[derive(Debug)]
pub enum Outcome {
    /// A new rollback version was recorded.
    RolledBack {
        /// The new version number created by this rollback.
        new_version: u32,
        /// The version we rolled back from.
        from_version: u32,
    },
    /// Nothing to roll back to (FIX-008: exit code 1).
    NothingToDo {
        /// Explanation.
        message: String,
    },
    Unloadable(LoadError),
    BadState(StateError),
}

/// Report.
#[derive(Debug)]
pub struct Report {
    /// Manifest path.
    pub file: Option<PathBuf>,
    /// Result.
    pub outcome: Outcome,
}

impl Report {
    /// Exit code.
    #[must_use]
    pub fn exit(&self) -> Exit {
        match &self.outcome {
            Outcome::RolledBack { .. } => Exit::Success,
            // FIX-008: NothingToDo is a failure (exit code 1)
            Outcome::NothingToDo { .. } => Exit::Failure,
            Outcome::Unloadable(_) | Outcome::BadState(_) => Exit::Usage,
        }
    }
}

/// Runs rollback.
#[must_use]
#[allow(clippy::too_many_lines)] // Load, validate, copy artifacts, and update state are one pipeline.
pub fn run(options: &Options, cwd: &io::Result<PathBuf>) -> Report {
    let path = match load::locate(options.file.as_deref(), cwd) {
        Ok(path) => path,
        Err(err) => {
            return Report {
                file: options.file.clone(),
                outcome: Outcome::Unloadable(err),
            };
        }
    };
    let shown = match (options.file.as_deref(), cwd) {
        (Some(file), _) => file.to_path_buf(),
        (None, Ok(cwd)) => discover::relative_to(cwd, &path),
        (None, Err(_)) => path.clone(),
    };
    let manifest_dir = path
        .parent()
        .map_or_else(|| PathBuf::from("."), std::path::Path::to_path_buf);
    let mut state = match state::load(&manifest_dir) {
        Ok(Some(state)) => state,
        Ok(None) => {
            return Report {
                file: Some(shown),
                outcome: Outcome::NothingToDo {
                    message: "適用済みの版がありません。".into(),
                },
            };
        }
        Err(err) => {
            return Report {
                file: Some(shown),
                outcome: Outcome::BadState(err),
            };
        }
    };

    let target = if let Some(to) = options.to {
        to
    } else {
        let Some(prev) = state
            .releases
            .iter()
            .rev()
            .find(|r| r.version < state.current_version)
            .map(|r| r.version)
        else {
            return Report {
                file: Some(shown),
                outcome: Outcome::NothingToDo {
                    message: format!(
                        "版 {} より前のリリースがありません。",
                        state.current_version
                    ),
                },
            };
        };
        prev
    };

    // Find the target release to copy from
    let Some(target_release) = state.releases.iter().find(|r| r.version == target).cloned() else {
        return Report {
            file: Some(shown),
            outcome: Outcome::NothingToDo {
                message: format!("版 {target} のリリースが見つかりません。"),
            },
        };
    };

    // FIX-008: Create a new version entry that copies the target's artifacts
    let from_version = state.current_version;
    let new_version = state.current_version.saturating_add(1);
    let new_release_dir = state::release_dir(&manifest_dir, new_version);
    let target_release_dir = state::release_dir(&manifest_dir, target);

    // Copy artifact files from target version to new version
    if let Err(err) = fs::create_dir_all(&new_release_dir) {
        return Report {
            file: Some(shown),
            outcome: Outcome::BadState(StateError::Io(err)),
        };
    }

    for name in [
        "docker-compose.yaml",
        "egress-proxy.yaml",
        "policy.json",
        "manifest.snapshot.yaml",
    ] {
        let src = target_release_dir.join(name);
        let dst = new_release_dir.join(name);
        if let Err(err) = fs::copy(&src, &dst) {
            // If source doesn't exist, try to continue (backward compat)
            if err.kind() != io::ErrorKind::NotFound {
                return Report {
                    file: Some(shown),
                    outcome: Outcome::BadState(StateError::Io(err)),
                };
            }
        }
    }
    for name in ["unbound.conf", "dns-filter/Dockerfile"] {
        let src = target_release_dir.join(name);
        if !src.exists() {
            continue;
        }
        let dst = new_release_dir.join(name);
        if let Some(parent) = dst.parent()
            && let Err(err) = fs::create_dir_all(parent)
        {
            return Report {
                file: Some(shown.clone()),
                outcome: Outcome::BadState(StateError::Io(err)),
            };
        }
        if let Err(err) = fs::copy(&src, &dst) {
            return Report {
                file: Some(shown),
                outcome: Outcome::BadState(StateError::Io(err)),
            };
        }
    }

    // Recompute artifact hashes from the new directory
    let artifact_hashes = ArtifactHashes::from_release_dir(&new_release_dir);

    // Create a new release entry
    let new_release = Release {
        version: new_version,
        applied_at: now_rfc3339(),
        manifest_hash: target_release.manifest_hash,
        backend: target_release.backend.clone(),
        capabilities: target_release.capabilities.clone(),
        artifact_hashes,
    };

    state.releases.push(new_release);
    state.current_version = new_version;

    if let Err(err) = state::save(&manifest_dir, &state) {
        return Report {
            file: Some(shown),
            outcome: Outcome::BadState(err),
        };
    }

    // Write .applied marker
    let _ = fs::write(
        new_release_dir.join(".applied"),
        format!("version={new_version}\nrollback_from={from_version}\nrollback_to={target}\n"),
    );

    Report {
        file: Some(shown),
        outcome: Outcome::RolledBack {
            new_version,
            from_version,
        },
    }
}

fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    format!("{secs}+00:00")
}
