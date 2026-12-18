//! Apply backends. MVP ships Docker only; this module is the seam for M3+.

use std::path::Path;

/// What the live environment looks like relative to the last applied release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actual {
    /// Nothing has been applied yet.
    NotApplied,
    /// Files were applied. The live container state is not inspected.
    FileOnly,
    /// The live environment matches the last applied release.
    InSync,
    /// The live environment differs from the last applied release (drift).
    Drift {
        /// Human-readable notes about what drifted.
        notes: Vec<String>,
    },
}

/// Reads the actual environment. M3 will talk to Docker; until then every
/// backend reports [`Actual::NotApplied`].
pub trait Backend {
    /// Inspects the environment rooted at `manifest_dir`.
    fn status(&self, manifest_dir: &Path) -> Actual;
}

/// Why a CLI `--backend` value cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendFlagError {
    /// What was wrong.
    pub message: String,
    /// What to pass instead.
    pub fix: String,
}

/// MVP accepts only `docker`. An empty string is not docker.
///
/// # Errors
///
/// Returns the message and fix when `backend` is not `docker`.
pub fn require_docker_backend(backend: &str) -> Result<(), BackendFlagError> {
    if backend == "docker" {
        Ok(())
    } else {
        Err(BackendFlagError {
            message: format!(
                "--backend \"{backend}\" は使えません。使えるバックエンドは docker だけです。"
            ),
            fix: "--backend docker を指定するか、フラグを省略してください。".to_owned(),
        })
    }
}

/// `flag` must be docker and must equal the declared `runtime.backend`.
///
/// # Errors
///
/// Returns when the flag is not docker, or it disagrees with the declaration.
pub fn require_matching_backend(flag: &str, declared: &str) -> Result<(), BackendFlagError> {
    require_docker_backend(flag)?;
    if flag == declared {
        Ok(())
    } else {
        Err(BackendFlagError {
            message: format!(
                "--backend \"{flag}\" が宣言の runtime.backend \"{declared}\" と一致しません。"
            ),
            fix: "フラグを宣言と同じ docker にするか、宣言を直してください。".to_owned(),
        })
    }
}

/// Stub backend used until Docker apply lands in M3.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unapplied;

impl Backend for Unapplied {
    fn status(&self, _manifest_dir: &Path) -> Actual {
        Actual::NotApplied
    }
}
