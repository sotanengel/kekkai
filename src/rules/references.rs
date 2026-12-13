//! `HARNESS-E009`: name references that do not resolve (design document
//! sections 6.1 and 6.3).
//!
//! These are all the places where a manifest names another declaration:
//!
//! - `model.credential` and `tools[].credentials[]` name credentials;
//! - `runtime.network.egress[].purpose` written as `tool:<name>` names a tool.
//!
//! Rules that follow one of these references look it up through
//! [`References`]. A broken reference has no target, so such a rule skips
//! that link: E009 already fails the manifest for it, and a skipped link is
//! never counted as safe.

use std::collections::HashMap;

use super::Input;
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::model::{Credential, Draft, Manifest, Purpose, Tool};
use crate::manifest::path::FieldPath;
use crate::manifest::values::Name;
use crate::suggest::closest;

/// Where a name reference is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Site {
    /// `model.credential`.
    ModelCredential,
    /// `tools[tool].credentials[element]`.
    ToolCredential {
        /// Index of the tool.
        tool: usize,
        /// Index in the tool's `credentials`.
        element: usize,
    },
    /// `runtime.network.egress[egress].purpose`.
    EgressPurpose {
        /// Index of the egress entry.
        egress: usize,
    },
}

impl Site {
    /// The field the reference is written in.
    #[must_use]
    pub fn path(self) -> FieldPath {
        match self {
            Self::ModelCredential => FieldPath::root().field("model").field("credential"),
            Self::ToolCredential { tool, element } => FieldPath::root()
                .field("tools")
                .index(tool)
                .field("credentials")
                .index(element),
            Self::EgressPurpose { egress } => FieldPath::root()
                .field("runtime")
                .field("network")
                .field("egress")
                .index(egress)
                .field("purpose"),
        }
    }
}

/// A name reference whose target is not declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokenReference {
    /// Where the reference is written.
    pub site: Site,
    /// The name it uses.
    pub name: Name,
}

/// The names a manifest declares and the references that do not resolve.
#[derive(Debug, Clone)]
pub struct References<'a> {
    manifest: &'a Manifest<Draft>,
    tools: HashMap<&'a Name, usize>,
    credentials: HashMap<&'a Name, usize>,
    broken: Vec<BrokenReference>,
}

impl<'a> References<'a> {
    /// Indexes the declared names and finds every broken reference:
    /// credential references first, then tool references.
    #[must_use]
    pub fn resolve(manifest: &'a Manifest<Draft>) -> Self {
        // The decoder rejects duplicate names, so each name has one index.
        let tools: HashMap<&Name, usize> = manifest
            .tools
            .iter()
            .enumerate()
            .map(|(index, tool)| (&tool.name, index))
            .collect();
        let credentials: HashMap<&Name, usize> = manifest
            .credentials
            .iter()
            .enumerate()
            .map(|(index, credential)| (&credential.name, index))
            .collect();

        let credential_refs = manifest
            .model
            .credential
            .iter()
            .map(|name| (Site::ModelCredential, name))
            .chain(manifest.tools.iter().enumerate().flat_map(|(tool, t)| {
                t.credentials
                    .iter()
                    .enumerate()
                    .map(move |(element, name)| (Site::ToolCredential { tool, element }, name))
            }))
            .filter(|(_, name)| !credentials.contains_key(name));
        let tool_refs = manifest
            .runtime
            .network
            .egress
            .iter()
            .enumerate()
            .filter_map(|(egress, entry)| match &entry.purpose {
                Purpose::Tool(name) => Some((Site::EgressPurpose { egress }, name)),
                Purpose::ModelApi => None,
            })
            .filter(|(_, name)| !tools.contains_key(name));
        let broken = credential_refs
            .chain(tool_refs)
            .map(|(site, name)| BrokenReference {
                site,
                name: name.clone(),
            })
            .collect();

        Self {
            manifest,
            tools,
            credentials,
            broken,
        }
    }

    /// The tool declared as `name`, with its index.
    #[must_use]
    pub fn tool(&self, name: &Name) -> Option<(usize, &'a Tool<Draft>)> {
        let index = *self.tools.get(name)?;
        Some((index, self.manifest.tools.get(index)?))
    }

    /// The credential declared as `name`, with its index.
    #[must_use]
    pub fn credential(&self, name: &Name) -> Option<(usize, &'a Credential)> {
        let index = *self.credentials.get(name)?;
        Some((index, self.manifest.credentials.get(index)?))
    }

    /// Every reference that does not resolve.
    #[must_use]
    pub fn broken(&self) -> &[BrokenReference] {
        &self.broken
    }

    /// Whether the reference written at `path` is broken.
    #[must_use]
    pub fn is_broken(&self, path: &FieldPath) -> bool {
        self.broken.iter().any(|broken| broken.site.path() == *path)
    }
}

pub(super) fn check(input: Input<'_>) -> Vec<Diagnostic> {
    input
        .references
        .broken()
        .iter()
        .map(|broken| diagnostic(input.manifest, broken))
        .collect()
}

fn diagnostic(manifest: &Manifest<Draft>, broken: &BrokenReference) -> Diagnostic {
    let name = broken.name.as_str();
    let (message, fix) = match broken.site {
        Site::ModelCredential => model_credential(manifest, name),
        Site::ToolCredential { tool, element } => tool_credential(manifest, name, tool, element),
        Site::EgressPurpose { egress } => egress_purpose(manifest, name, egress),
    };
    Diagnostic::new(RuleId::BrokenReference, broken.site.path(), message, fix)
}

fn credential_names(manifest: &Manifest<Draft>) -> Vec<&str> {
    manifest
        .credentials
        .iter()
        .map(|credential| credential.name.as_str())
        .collect()
}

fn tool_names(manifest: &Manifest<Draft>) -> Vec<&str> {
    manifest
        .tools
        .iter()
        .map(|tool| tool.name.as_str())
        .collect()
}

/// `宣言済みの credential: a, b。`, or that there is none.
fn declared(kind: &str, section: &str, names: &[&str]) -> String {
    if names.is_empty() {
        format!("{section} には {kind} が1つも宣言されていません。")
    } else {
        format!("宣言済みの {kind}: {}。", names.join(", "))
    }
}

/// A credential declaration to add, without a `credentials:` header when the
/// section already has entries (pasting a second header would duplicate it).
fn credential_declaration(manifest: &Manifest<Draft>, name: &str, scope: &str) -> String {
    let env: String = name
        .chars()
        .map(|c| {
            if c == '-' {
                '_'
            } else {
                c.to_ascii_uppercase()
            }
        })
        .collect();
    let env = if env.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{env}")
    } else {
        env
    };
    let entry = format!(
        "  - name: {name}\n    source: env\n    env: {env}\n    scope: {scope}\n    lifetime: short-lived\n    max_ttl: 1h"
    );
    if manifest.credentials.is_empty() {
        format!("credentials に次の宣言を追加してください:\ncredentials:\n{entry}")
    } else {
        format!("credentials の要素として次を追加してください:\n{entry}")
    }
}

fn model_credential(manifest: &Manifest<Draft>, name: &str) -> (String, String) {
    let names = credential_names(manifest);
    let message = format!(
        "model.credential が credential {name} を参照していますが、credentials にその名前の宣言がありません。{}",
        declared("credential", "credentials", &names)
    );
    let add = credential_declaration(manifest, name, "model-api");
    let fix = match closest(name, &names) {
        Some(intended) => format!(
            "{intended} の書き間違いであれば、model の credential: {intended} と書き換えてください。別の credential を使う場合は、{add}"
        ),
        None if names.is_empty() => add,
        None => format!(
            "model の credential を宣言済みの credential（{}）のいずれかに書き換えるか、{add}",
            names.join(", ")
        ),
    };
    (message, fix)
}

fn tool_credential(
    manifest: &Manifest<Draft>,
    name: &str,
    tool_index: usize,
    element: usize,
) -> (String, String) {
    let names = credential_names(manifest);
    let Some(tool) = manifest.tools.get(tool_index) else {
        return (
            format!("credential {name} への参照が解決できません。"),
            format!("credentials に name: {name} の宣言を追加してください。"),
        );
    };
    let message = format!(
        "tool {} の credentials[{element}] が credential {name} を参照していますが、credentials にその名前の宣言がありません。{}",
        tool.name,
        declared("credential", "credentials", &names)
    );
    let list_with = |replacement: Option<&str>| {
        let items: Vec<&str> = tool
            .credentials
            .iter()
            .enumerate()
            .filter_map(|(i, current)| {
                if i == element {
                    replacement
                } else {
                    Some(current.as_str())
                }
            })
            .collect();
        format!("credentials: [{}]", items.join(", "))
    };
    let add = credential_declaration(manifest, name, "<このtoolに必要な最小のスコープ>");
    let fix = match closest(name, &names) {
        Some(intended) => format!(
            "{intended} の書き間違いであれば、tool {} を {} と書き換えてください。別の credential を渡す場合は、{add}",
            tool.name,
            list_with(Some(intended))
        ),
        None => format!(
            "tool {} に {name} が不要なら {} と書き換えてください。必要なら、{add}",
            tool.name,
            list_with(None)
        ),
    };
    (message, fix)
}

fn egress_purpose(manifest: &Manifest<Draft>, name: &str, egress_index: usize) -> (String, String) {
    let names = tool_names(manifest);
    let place = format!("runtime.network.egress[{egress_index}]");
    let destination = manifest
        .runtime
        .network
        .egress
        .get(egress_index)
        .map(|egress| format!("（{}:{}）", egress.host.text(), egress.port))
        .unwrap_or_default();
    let message = format!(
        "{place}{destination}の purpose が tool:{name} を指していますが、tools にその名前の tool は宣言されていません。{}",
        declared("tool", "tools", &names)
    );
    let remove = format!("この接続先が不要なら {place} を削除してください。");
    let fix = if let Some(intended) = closest(name, &names) {
        format!(
            "{intended} の書き間違いであれば、purpose: tool:{intended} と書き換えてください。{remove}"
        )
    } else {
        let header = if manifest.tools.is_empty() {
            "tools:\n"
        } else {
            ""
        };
        format!(
            "{remove}tool {name} のための接続先なら、tools に次の宣言を追加してください（purpose は model-api か tool:<宣言済みのtool名> です）:\n{header}  - name: {name}\n    source: mcp\n    command: [\"<{name} を起動するコマンド>\"]\n    permissions:\n      network: egress-declared"
        )
    };
    (message, fix)
}
