//! `kekkai rollback`: point `current_version` at a previous release (§7.3).

use std::io;
use std::path::PathBuf;

use crate::discover;
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::state::{self, StateError};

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
    /// Current version was updated.
    RolledBack {
        /// Version now current.
        version: u32,
    },
    /// Nothing to roll back to.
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
            Outcome::RolledBack { .. } | Outcome::NothingToDo { .. } => Exit::Success,
            Outcome::Unloadable(_) | Outcome::BadState(_) => Exit::Usage,
        }
    }
}

/// Runs rollback.
#[must_use]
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

    if !state.releases.iter().any(|r| r.version == target) {
        return Report {
            file: Some(shown),
            outcome: Outcome::NothingToDo {
                message: format!("版 {target} のリリースが見つかりません。"),
            },
        };
    }
    state.current_version = target;
    if let Err(err) = state::save(&manifest_dir, &state) {
        return Report {
            file: Some(shown),
            outcome: Outcome::BadState(err),
        };
    }
    Report {
        file: Some(shown),
        outcome: Outcome::RolledBack { version: target },
    }
}
