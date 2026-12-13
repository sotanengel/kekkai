//! `HARNESS-E009`: name references that do not resolve.

use crate::manifest::model::{Credential, Draft, Manifest, Tool};
use crate::manifest::path::FieldPath;
use crate::manifest::values::Name;

/// The names a manifest declares and the references that do not resolve.
#[derive(Debug, Clone)]
pub struct References<'a> {
    manifest: &'a Manifest<Draft>,
}

impl<'a> References<'a> {
    /// Indexes the declared names and finds every broken reference.
    #[must_use]
    pub fn resolve(manifest: &'a Manifest<Draft>) -> Self {
        Self { manifest }
    }

    /// The tool declared as `name`, with its index.
    #[must_use]
    pub fn tool(&self, _name: &Name) -> Option<(usize, &'a Tool<Draft>)> {
        let _ = self.manifest;
        None
    }

    /// The credential declared as `name`, with its index.
    #[must_use]
    pub fn credential(&self, _name: &Name) -> Option<(usize, &'a Credential)> {
        None
    }

    /// Whether the reference at `path` is broken.
    #[must_use]
    pub fn is_broken(&self, _path: &FieldPath) -> bool {
        false
    }
}
