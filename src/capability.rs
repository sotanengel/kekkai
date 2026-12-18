//! Reachable effects of a manifest (`capability`), design document §5.3.
//!
//! The set is enumerated from the typed model and compared with the last
//! applied set to produce a capability diff.

use std::collections::BTreeSet;
use std::fmt;

use crate::manifest::interpolation::Text;
use crate::manifest::model::{Approval, Draft, FsAccess, Manifest, MountMode, Reversibility, Tool};

/// One reachable effect, written as in §5.3.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability(String);

impl Capability {
    /// Builds a capability from its written form.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The written form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is an irreversible effect without an approval gate.
    #[must_use]
    pub fn is_approval_bypass(&self) -> bool {
        self.0.starts_with("approval-bypass:")
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A sorted set of capabilities.
pub type CapabilitySet = BTreeSet<Capability>;

/// Enumerates the capabilities a draft manifest grants.
#[must_use]
pub fn enumerate(manifest: &Manifest<Draft>) -> CapabilitySet {
    let mut set = CapabilitySet::new();

    for tool in &manifest.tools {
        if let Some(cap) = tool_capability(tool) {
            set.insert(cap);
        }
        if tool.permissions.irreversible == Reversibility::Irreversible
            && tool.approval == Approval::NotRequired
        {
            set.insert(Capability::new(format!("approval-bypass:{}", tool.name)));
        }
    }

    for egress in &manifest.runtime.network.egress {
        set.insert(Capability::new(format!(
            "egress:{}:{}",
            egress.host.text(),
            egress.port
        )));
    }

    let workspace = &manifest.runtime.filesystem.workspace;
    if let Some(mode) = fs_mode_label(workspace.mode) {
        set.insert(Capability::new(format!(
            "fs:{}:{mode}",
            path_text(&workspace.path)
        )));
    }
    for mount in &manifest.runtime.filesystem.mounts {
        let mode = match mount.mode {
            MountMode::ReadOnly => "read-only",
            MountMode::ReadWrite => "read-write",
        };
        set.insert(Capability::new(format!(
            "fs:{}:{mode}",
            path_text(&mount.path)
        )));
    }

    for credential in &manifest.credentials {
        set.insert(Capability::new(format!(
            "credential:{}:{}",
            credential.name, credential.scope
        )));
    }

    set
}

fn tool_capability(tool: &Tool<Draft>) -> Option<Capability> {
    let kind = match tool.permissions.irreversible {
        Reversibility::Irreversible => "irreversible",
        Reversibility::Reversible => match tool.permissions.filesystem {
            FsAccess::ReadWrite => "write",
            FsAccess::ReadOnly => "read",
            FsAccess::NoAccess => return None,
        },
    };
    Some(Capability::new(format!("tool:{}:{kind}", tool.name)))
}

fn fs_mode_label(mode: FsAccess) -> Option<&'static str> {
    match mode {
        FsAccess::NoAccess => None,
        FsAccess::ReadOnly => Some("read-only"),
        FsAccess::ReadWrite => Some("read-write"),
    }
}

fn path_text(path: &Text) -> String {
    // Capability strings use the literal spelling from the manifest; unresolved
    // `${env:NAME}` pieces stay as written so that the set is deterministic.
    path.to_string()
}

/// A tool whose version or digest changed without a permission change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolIdentityChange {
    /// Tool name.
    pub name: String,
    /// Previous version/digest label.
    pub from: String,
    /// Next version/digest label.
    pub to: String,
}

/// The difference between two capability sets, plus tool-identity changes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityDiff {
    /// Present in `next` but not in `previous`.
    pub added: Vec<Capability>,
    /// Present in `previous` but not in `next`.
    pub removed: Vec<Capability>,
    /// Same tool name, different version or digest. Not a permission change.
    pub tool_identity: Vec<ToolIdentityChange>,
    /// Model provider or name changed. Not a permission change.
    pub model_identity: Option<ModelIdentityChange>,
}

/// A model provider/name change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelIdentityChange {
    /// Previous `provider:name`.
    pub from: String,
    /// Next `provider:name`.
    pub to: String,
}

impl CapabilityDiff {
    /// Diffs `previous` into `next`.
    #[must_use]
    pub fn between(previous: &CapabilitySet, next: &CapabilitySet) -> Self {
        Self {
            added: next.difference(previous).cloned().collect(),
            removed: previous.difference(next).cloned().collect(),
            tool_identity: Vec::new(),
            model_identity: None,
        }
    }

    /// Whether tool identity changed and apply must see a policy verify.
    #[must_use]
    pub fn has_tool_identity_change(&self) -> bool {
        !self.tool_identity.is_empty()
    }

    /// Whether a non-permission identity change requires policy verify.
    #[must_use]
    pub fn requires_policy_for_identity(&self) -> bool {
        self.has_tool_identity_change() || self.model_identity.is_some()
    }
}

/// Compares version and digest of tools that exist in both manifests.
#[must_use]
pub fn tool_identity_changes(
    previous: &Manifest<Draft>,
    next: &Manifest<Draft>,
) -> Vec<ToolIdentityChange> {
    let mut out = Vec::new();
    for tool in &next.tools {
        let Some(old) = previous
            .tools
            .iter()
            .find(|candidate| candidate.name == tool.name)
        else {
            continue;
        };
        let from = identity_label(old);
        let to = identity_label(tool);
        if from != to {
            out.push(ToolIdentityChange {
                name: tool.name.to_string(),
                from,
                to,
            });
        }
    }
    out
}

/// Compares `model.provider` and `model.name`.
#[must_use]
pub fn model_identity_change(
    previous: &Manifest<Draft>,
    next: &Manifest<Draft>,
) -> Option<ModelIdentityChange> {
    let from = format!("{}:{}", previous.model.provider, previous.model.name);
    let to = format!("{}:{}", next.model.provider, next.model.name);
    (from != to).then_some(ModelIdentityChange { from, to })
}

fn identity_label(tool: &Tool<Draft>) -> String {
    match (&tool.version, &tool.digest) {
        (Some(version), Some(digest)) => format!("version={version},digest={digest}"),
        (Some(version), None) => format!("version={version}"),
        (None, Some(digest)) => format!("digest={digest}"),
        (None, None) => "unpinned".to_owned(),
    }
}

impl CapabilityDiff {
    /// Whether any capability was added.
    #[must_use]
    pub fn has_permission_increase(&self) -> bool {
        !self.added.is_empty()
    }

    /// Whether any capability was removed and none added.
    #[must_use]
    pub fn is_permission_decrease_only(&self) -> bool {
        self.added.is_empty() && !self.removed.is_empty()
    }

    /// Approval-bypass capabilities among the additions.
    #[must_use]
    pub fn added_approval_bypasses(&self) -> Vec<&Capability> {
        self.added
            .iter()
            .filter(|cap| cap.is_approval_bypass())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{Capability, CapabilityDiff, enumerate};
    use crate::manifest::parse_manifest;

    const SAFE: &str = include_str!("../tests/fixtures/safe.yaml");
    const MINIMAL: &str = include_str!("../tests/fixtures/minimal.yaml");

    #[test]
    fn tool_identity_change_is_not_a_permission_diff() {
        let previous = parse_manifest(
            r#"
apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: pin
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
tools:
  - name: doc-search
    source: mcp
    command: ["doc-search-mcp", "--readonly"]
    version: "1.0.0"
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"#,
        )
        .unwrap();
        let next_text = r#"
apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: pin
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
tools:
  - name: doc-search
    source: mcp
    command: ["doc-search-mcp", "--readonly"]
    version: "1.4.0"
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"#;
        let next = parse_manifest(next_text).unwrap();
        let diff =
            CapabilityDiff::between(&enumerate(&previous.manifest), &enumerate(&next.manifest));
        assert!(diff.added.is_empty(), "{:?}", diff.added);
        assert!(diff.removed.is_empty(), "{:?}", diff.removed);
        let identity = super::tool_identity_changes(&previous.manifest, &next.manifest);
        assert_eq!(identity.len(), 1);
        assert_eq!(identity[0].name, "doc-search");
        assert_eq!(identity[0].from, "version=1.0.0");
        assert_eq!(identity[0].to, "version=1.4.0");
        let mut diff = diff;
        diff.tool_identity = identity;
        assert!(diff.has_tool_identity_change());
        assert!(!diff.has_permission_increase());
    }

    #[test]
    fn minimal_manifest_has_only_the_default_workspace() {
        let parsed = parse_manifest(MINIMAL).unwrap();
        let caps = enumerate(&parsed.manifest);
        assert_eq!(
            caps.iter().map(Capability::as_str).collect::<Vec<_>>(),
            ["fs:./workspace:read-write"]
        );
    }

    #[test]
    fn safe_example_lists_tools_egress_fs_and_credentials() {
        let parsed = parse_manifest(SAFE).unwrap();
        let caps = enumerate(&parsed.manifest);
        let texts: Vec<&str> = caps.iter().map(Capability::as_str).collect();
        assert!(texts.contains(&"tool:doc-search:read"), "{texts:?}");
        assert!(
            texts.contains(&"tool:slack-draft:irreversible"),
            "{texts:?}"
        );
        assert!(texts.contains(&"egress:api.anthropic.com:443"), "{texts:?}");
        assert!(texts.contains(&"egress:slack.com:443"), "{texts:?}");
        assert!(texts.contains(&"fs:./workspace:read-write"), "{texts:?}");
        assert!(texts.contains(&"fs:./docs:read-only"), "{texts:?}");
        assert!(
            texts.contains(&"credential:anthropic-api-key:model-api"),
            "{texts:?}"
        );
        assert!(
            texts.contains(&"credential:slack-bot-token:slack:chat:write:draft-only"),
            "{texts:?}"
        );
        assert!(
            !texts.iter().any(|t| t.starts_with("approval-bypass:")),
            "slack-draft has approval: required; {texts:?}"
        );
    }

    #[test]
    fn irreversible_tool_without_approval_emits_approval_bypass() {
        let text = MINIMAL.to_owned()
            + r#"
tools:
  - name: send
    source: mcp
    command: ["send"]
    permissions:
      irreversible: true
"#;
        let parsed = parse_manifest(&text).unwrap();
        let caps = enumerate(&parsed.manifest);
        let texts: Vec<&str> = caps.iter().map(Capability::as_str).collect();
        assert!(texts.contains(&"tool:send:irreversible"), "{texts:?}");
        assert!(texts.contains(&"approval-bypass:send"), "{texts:?}");
    }

    #[test]
    fn adding_a_capability_is_a_permission_increase() {
        let empty = set([]);
        let next = set(["tool:a:read", "egress:h:443"]);
        let diff = CapabilityDiff::between(&empty, &next);
        assert!(diff.has_permission_increase());
        assert!(!diff.is_permission_decrease_only());
        assert_eq!(
            diff.added
                .iter()
                .map(Capability::as_str)
                .collect::<Vec<_>>(),
            ["egress:h:443", "tool:a:read"]
        );
        assert!(diff.removed.is_empty());
    }

    #[test]
    fn removing_a_capability_is_a_permission_decrease() {
        let previous = set(["tool:a:read", "egress:h:443"]);
        let next = set(["tool:a:read"]);
        let diff = CapabilityDiff::between(&previous, &next);
        assert!(!diff.has_permission_increase());
        assert!(diff.is_permission_decrease_only());
        assert_eq!(
            diff.removed
                .iter()
                .map(Capability::as_str)
                .collect::<Vec<_>>(),
            ["egress:h:443"]
        );
    }

    #[test]
    fn capability_set_grows_monotonically_when_a_tool_is_added() {
        let base = parse_manifest(MINIMAL).unwrap().manifest;
        let mut with_tool = MINIMAL.to_owned();
        with_tool.push_str(
            r#"
tools:
  - name: reader
    source: mcp
    command: ["r"]
    permissions:
      filesystem: read-only
"#,
        );
        let extended = parse_manifest(&with_tool).unwrap().manifest;
        let before = enumerate(&base);
        let after = enumerate(&extended);
        assert!(before.is_subset(&after));
        assert!(after.is_superset(&before));
        assert!(after.contains(&Capability::new("tool:reader:read")));
    }

    fn set<'a>(items: impl IntoIterator<Item = &'a str>) -> super::CapabilitySet {
        items.into_iter().map(Capability::new).collect()
    }
}
