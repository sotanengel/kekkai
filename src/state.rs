//! Last-applied state (`.harness/state.json`), design document §4.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::capability::{Capability, CapabilitySet};
use crate::manifest::hash::ManifestHash;
use crate::names;

/// The state file name under [`names::STATE_DIR`].
pub const STATE_FILE: &str = "state.json";

/// Schema version of the state file.
pub const SCHEMA_VERSION: u32 = 1;

/// One applied release recorded in the state file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// Monotonic version number.
    pub version: u32,
    /// When the release was applied (RFC 3339).
    pub applied_at: String,
    /// Hash of the manifest that was applied.
    pub manifest_hash: ManifestHash,
    /// Backend that applied it.
    pub backend: String,
    /// Capabilities granted by that release (§5.3).
    pub capabilities: Vec<String>,
}

/// The contents of `.harness/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Schema version.
    pub schema_version: u32,
    /// The currently applied version.
    pub current_version: u32,
    /// Applied releases, newest last.
    pub releases: Vec<Release>,
}

impl State {
    /// The currently applied release, if any.
    #[must_use]
    pub fn current(&self) -> Option<&Release> {
        self.releases
            .iter()
            .rev()
            .find(|release| release.version == self.current_version)
            .or_else(|| self.releases.last())
    }

    /// Capabilities of the current release.
    #[must_use]
    pub fn current_capabilities(&self) -> CapabilitySet {
        self.current()
            .map(|release| release.capabilities.iter().map(Capability::new).collect())
            .unwrap_or_default()
    }
}

/// Why a state file could not be read.
#[derive(Debug)]
pub enum StateError {
    /// I/O failed.
    Io(io::Error),
    /// The file was not valid JSON for this schema.
    Parse(String),
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "状態ファイルを読めません: {err}"),
            Self::Parse(msg) => write!(f, "状態ファイルの形式が不正です: {msg}"),
        }
    }
}

impl std::error::Error for StateError {}

/// Path of the state file next to the manifest.
#[must_use]
pub fn state_path(manifest_dir: &Path) -> PathBuf {
    manifest_dir.join(names::STATE_DIR).join(STATE_FILE)
}

/// Loads the state file if it exists.
///
/// # Errors
///
/// Returns [`StateError`] when the file exists but cannot be read or parsed.
/// Missing file is `Ok(None)`.
pub fn load(manifest_dir: &Path) -> Result<Option<State>, StateError> {
    let path = state_path(manifest_dir);
    match fs::read(&path) {
        Ok(bytes) => {
            let state: State =
                serde_json::from_slice(&bytes).map_err(|err| StateError::Parse(err.to_string()))?;
            if state.schema_version != SCHEMA_VERSION {
                return Err(StateError::Parse(format!(
                    "schema_version が {} です。この版の {} が読めるのは {SCHEMA_VERSION} だけです。",
                    state.schema_version,
                    names::COMMAND
                )));
            }
            Ok(Some(state))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(StateError::Io(err)),
    }
}

/// Writes `state` atomically (temp file + rename).
///
/// # Errors
///
/// Returns [`StateError::Io`] when the directory or file cannot be written.
pub fn save(manifest_dir: &Path, state: &State) -> Result<(), StateError> {
    let dir = manifest_dir.join(names::STATE_DIR);
    fs::create_dir_all(&dir).map_err(StateError::Io)?;
    let path = state_path(manifest_dir);
    let tmp = dir.join(format!(".{STATE_FILE}.tmp"));
    let bytes = serde_json::to_vec_pretty(state).map_err(|err| {
        StateError::Io(io::Error::new(io::ErrorKind::InvalidData, err.to_string()))
    })?;
    fs::write(&tmp, bytes).map_err(StateError::Io)?;
    fs::rename(&tmp, &path).map_err(StateError::Io)?;
    Ok(())
}

/// Directory for release `version` under `.harness/releases/`.
#[must_use]
pub fn release_dir(manifest_dir: &Path, version: u32) -> PathBuf {
    manifest_dir
        .join(names::STATE_DIR)
        .join("releases")
        .join(format!("v{version}"))
}

#[cfg(test)]
mod tests {
    use super::{SCHEMA_VERSION, State, load, state_path};
    use crate::capability::Capability;
    use crate::manifest::hash::ManifestHash;
    use crate::names;

    #[test]
    fn missing_state_is_none() {
        let dir = std::env::temp_dir().join(format!("kekkai-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(load(&dir).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trips_current_capabilities() {
        let dir = std::env::temp_dir().join(format!("kekkai-state-rt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(names::STATE_DIR)).unwrap();
        let hash = ManifestHash::of(b"abc");
        let state = State {
            schema_version: SCHEMA_VERSION,
            current_version: 1,
            releases: vec![super::Release {
                version: 1,
                applied_at: "2026-12-13T00:00:00+09:00".into(),
                manifest_hash: hash,
                backend: "docker".into(),
                capabilities: vec!["tool:a:read".into(), "egress:h:443".into()],
            }],
        };
        let path = state_path(&dir);
        std::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
        let loaded = load(&dir).unwrap().unwrap();
        assert_eq!(loaded.current_version, 1);
        let caps = loaded.current_capabilities();
        assert!(caps.contains(&Capability::new("tool:a:read")));
        assert!(caps.contains(&Capability::new("egress:h:443")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
