//! Apply backends. MVP ships Docker only; this module is the seam for M3+.

use std::path::Path;

/// What the live environment looks like relative to the last applied release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actual {
    /// Nothing has been applied yet, or the backend cannot see a running environment.
    NotApplied,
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

/// Stub backend used until Docker apply lands in M3.
#[derive(Debug, Default, Clone, Copy)]
pub struct Unapplied;

impl Backend for Unapplied {
    fn status(&self, _manifest_dir: &Path) -> Actual {
        Actual::NotApplied
    }
}
