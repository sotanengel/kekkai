//! `kekkai status`: show last-applied version and simple drift notes (§7.4).

use std::io;
use std::path::PathBuf;

use crate::backend::{self, Actual, Backend};
use crate::discover;
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::state::{self, DriftStatus, StateError};

/// Options for status.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Manifest path override.
    pub file: Option<PathBuf>,
}

/// Status outcome.
#[derive(Debug)]
pub enum Outcome {
    /// State and backend were read.
    Ready {
        /// Current applied version, if any.
        version: Option<u32>,
        /// Manifest hash of the current release, if any.
        manifest_hash: Option<String>,
        /// Backend view of the live environment.
        actual: Actual,
        /// Artifact file drift status (FIX-007).
        drift_status: DriftStatus,
    },
    /// Manifest could not be located.
    Unloadable(LoadError),
    /// State file is broken.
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
            Outcome::Ready { .. } => Exit::Success,
            Outcome::Unloadable(_) | Outcome::BadState(_) => Exit::Usage,
        }
    }
}

/// Runs status.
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
    let state = match state::load(&manifest_dir) {
        Ok(state) => state,
        Err(err) => {
            return Report {
                file: Some(shown),
                outcome: Outcome::BadState(err),
            };
        }
    };
    let backend = backend::Unapplied;
    let actual = backend.status(&manifest_dir);
    let (version, manifest_hash, drift_status) =
        match state.as_ref().and_then(state::State::current) {
            Some(release) => (
                Some(release.version),
                Some(release.manifest_hash.to_string()),
                state::check_drift(&manifest_dir, release),
            ),
            None => (None, None, DriftStatus::Unknown),
        };
    Report {
        file: Some(shown),
        outcome: Outcome::Ready {
            version,
            manifest_hash,
            actual,
            drift_status,
        },
    }
}
