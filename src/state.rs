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
    /// SHA-256 hashes of the generated artifact files (FIX-007).
    /// Missing field in old state files means "unknown/no drift check".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_hashes: Option<ArtifactHashes>,
}

/// SHA-256 hashes of release artifact files for drift detection (FIX-007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactHashes {
    /// Hash of docker-compose.yaml.
    pub docker_compose: String,
    /// Hash of egress-proxy.yaml.
    pub egress_proxy: String,
    /// Hash of policy.json.
    pub policy_json: String,
    /// Hash of manifest.snapshot.yaml.
    pub manifest_snapshot: String,
    /// Hash of unbound.conf. Empty when the filter is off or the release predates it.
    #[serde(default)]
    pub unbound_conf: String,
    /// Hash of dns-filter/Dockerfile. Empty when the filter is off or the release predates it.
    #[serde(default)]
    pub unbound_dockerfile: String,
}

impl ArtifactHashes {
    /// Computes SHA-256 hashes of the given artifact contents.
    #[must_use]
    pub fn compute(
        docker_compose: &str,
        egress_proxy: &str,
        policy_json: &str,
        manifest_snapshot: &str,
        unbound_conf: &str,
        unbound_dockerfile: &str,
    ) -> Self {
        use sha2::{Digest, Sha256};
        let hash = |data: &str| -> String {
            let digest: [u8; 32] = Sha256::digest(data.as_bytes()).into();
            bytes_to_hex(&digest)
        };
        Self {
            docker_compose: hash(docker_compose),
            egress_proxy: hash(egress_proxy),
            policy_json: hash(policy_json),
            manifest_snapshot: hash(manifest_snapshot),
            unbound_conf: hash(unbound_conf),
            unbound_dockerfile: hash(unbound_dockerfile),
        }
    }

    /// Computes hashes from files on disk. Returns None if any file is missing.
    #[must_use]
    pub fn from_release_dir(dir: &Path) -> Option<Self> {
        use sha2::{Digest, Sha256};
        let hash_file = |name: &str| -> Option<String> {
            let path = dir.join(name);
            let data = fs::read(&path).ok()?;
            let digest: [u8; 32] = Sha256::digest(&data).into();
            Some(bytes_to_hex(&digest))
        };
        let hash_optional = |name: &str| -> String {
            let path = dir.join(name);
            let data = fs::read(&path).unwrap_or_default();
            let digest: [u8; 32] = Sha256::digest(&data).into();
            bytes_to_hex(&digest)
        };
        Some(Self {
            docker_compose: hash_file("docker-compose.yaml")?,
            egress_proxy: hash_file("egress-proxy.yaml")?,
            policy_json: hash_file("policy.json")?,
            manifest_snapshot: hash_file("manifest.snapshot.yaml")?,
            unbound_conf: hash_optional("unbound.conf"),
            unbound_dockerfile: hash_optional("dns-filter/Dockerfile"),
        })
    }

    /// Compares self with another set of hashes, returning drift notes.
    #[must_use]
    pub fn diff(&self, actual: &Self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.docker_compose != actual.docker_compose {
            notes.push("docker-compose.yaml が変更されています".to_string());
        }
        if self.egress_proxy != actual.egress_proxy {
            notes.push("egress-proxy.yaml が変更されています".to_string());
        }
        if self.policy_json != actual.policy_json {
            notes.push("policy.json が変更されています".to_string());
        }
        if self.manifest_snapshot != actual.manifest_snapshot {
            notes.push("manifest.snapshot.yaml が変更されています".to_string());
        }
        if self.unbound_conf != actual.unbound_conf {
            notes.push("unbound.conf が変更されています".to_string());
        }
        if self.unbound_dockerfile != actual.unbound_dockerfile {
            notes.push("dns-filter/Dockerfile が変更されています".to_string());
        }
        notes
    }
}

/// The manifest snapshot of the current release, when the file parses.
#[must_use]
pub fn previous_manifest(
    manifest_dir: &Path,
    state: Option<&State>,
) -> Option<crate::manifest::model::Manifest<crate::manifest::model::Draft>> {
    let release = state?.current()?;
    let path = release_dir(manifest_dir, release.version).join("manifest.snapshot.yaml");
    let text = fs::read_to_string(path).ok()?;
    crate::manifest::parse_manifest(&text)
        .ok()
        .map(|parsed| parsed.manifest)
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

/// Converts bytes to lowercase hex string.
fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Result of drift detection for a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriftStatus {
    /// No drift detected; all artifact hashes match.
    InSync,
    /// Release directory is missing entirely.
    ReleaseMissing {
        /// The version that is missing.
        version: u32,
    },
    /// One or more artifact files have been modified.
    Drifted {
        /// Human-readable notes about what changed.
        notes: Vec<String>,
    },
    /// No artifact hashes recorded (old state file); skip drift check.
    Unknown,
}

/// Checks for drift between recorded hashes and actual files on disk.
#[must_use]
pub fn check_drift(manifest_dir: &Path, release: &Release) -> DriftStatus {
    let dir = release_dir(manifest_dir, release.version);
    if !dir.exists() {
        return DriftStatus::ReleaseMissing {
            version: release.version,
        };
    }
    let Some(recorded) = &release.artifact_hashes else {
        // Old state without hashes; skip drift detection
        return DriftStatus::Unknown;
    };
    let Some(actual) = ArtifactHashes::from_release_dir(&dir) else {
        // Some artifact files missing; treat as drift
        return DriftStatus::Drifted {
            notes: vec!["リリースディレクトリに必要なファイルが不足しています".to_string()],
        };
    };
    let notes = recorded.diff(&actual);
    if notes.is_empty() {
        DriftStatus::InSync
    } else {
        DriftStatus::Drifted { notes }
    }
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
                artifact_hashes: None, // Old state without hashes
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
