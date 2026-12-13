//! Policy unit tests and evaluation against `policy.json` (§8.1).

use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::manifest::yaml::{self, Node, Value};

/// Expected outcome of a tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Tool may run without approval.
    Allow,
    /// Tool exists but requires approval.
    ApprovalRequired,
    /// Tool is not permitted.
    Deny,
}

/// One policy unit test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyCase {
    /// Case name.
    pub name: String,
    /// Call under test.
    pub call: Call,
    /// Expected gate result.
    pub expect: Expect,
}

/// A tool call attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// Tool name.
    pub tool: String,
}

/// Parsed `policy.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PolicyDocument {
    /// Tools known to the runtime.
    #[serde(default)]
    pub tools: Vec<ToolPolicy>,
}

/// One tool entry in policy.json.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ToolPolicy {
    /// Tool name.
    pub name: String,
    /// Whether approval is required before execution.
    #[serde(default)]
    pub approval_required: bool,
}

/// Parses policy.json text.
///
/// # Errors
///
/// Returns a Japanese reason when JSON is invalid.
pub fn parse_policy_json(text: &str) -> Result<PolicyDocument, String> {
    serde_json::from_str(text).map_err(|err| format!("policy.json を読めません: {err}"))
}

/// Evaluates what the gate would decide for `tool`.
#[must_use]
pub fn evaluate_call(policy: &PolicyDocument, tool: &str) -> Expect {
    match policy.tools.iter().find(|t| t.name == tool) {
        Some(t) if t.approval_required => Expect::ApprovalRequired,
        Some(_) => Expect::Allow,
        None => Expect::Deny,
    }
}

/// Loads every `*.yaml` policy case under `dir` (non-recursive).
///
/// # Errors
///
/// Returns why the directory or a file could not be read/parsed.
pub fn load_policy_cases(dir: &Path) -> Result<Vec<PolicyCase>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut cases = Vec::new();
    let entries =
        fs::read_dir(dir).map_err(|err| format!("{} を読めません: {err}", dir.display()))?;
    let mut files: Vec<_> = entries.filter_map(Result::ok).collect();
    files.sort_by_key(std::fs::DirEntry::file_name);
    for entry in files {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yaml") {
            continue;
        }
        let text = fs::read_to_string(&path)
            .map_err(|err| format!("{} を読めません: {err}", path.display()))?;
        cases.extend(parse_policy_file(&text).map_err(|err| format!("{}: {err}", path.display()))?);
    }
    Ok(cases)
}

fn parse_policy_file(text: &str) -> Result<Vec<PolicyCase>, String> {
    let root = yaml::parse(text).map_err(|err| err.reason)?;
    let Value::Sequence(items) = &root.value else {
        return Err("policy テストはケースの配列で書いてください。".into());
    };
    items.iter().map(parse_policy_case).collect()
}

fn parse_policy_case(node: &Node) -> Result<PolicyCase, String> {
    let Value::Mapping(entries) = &node.value else {
        return Err("各ケースはマッピングで書いてください。".into());
    };
    let name = required_str(entries, "name")?;
    let call_node = find(entries, "call").ok_or_else(|| "call がありません。".to_owned())?;
    let Value::Mapping(call_entries) = &call_node.value else {
        return Err("call はマッピングで書いてください。".into());
    };
    let tool = required_str(call_entries, "tool")?;
    let expect_raw = required_str(entries, "expect")?;
    let expect = match expect_raw.as_str() {
        "allow" => Expect::Allow,
        "deny" => Expect::Deny,
        "approval-required" => Expect::ApprovalRequired,
        other => {
            return Err(format!(
                "expect \"{other}\" は allow / deny / approval-required のいずれかにしてください。"
            ));
        }
    };
    Ok(PolicyCase {
        name,
        call: Call { tool },
        expect,
    })
}

fn find<'a>(entries: &'a [crate::manifest::yaml::Entry], key: &str) -> Option<&'a Node> {
    entries.iter().find(|e| e.key == key).map(|e| &e.value)
}

fn required_str(entries: &[crate::manifest::yaml::Entry], key: &str) -> Result<String, String> {
    let node = find(entries, key).ok_or_else(|| format!("{key} がありません。"))?;
    match &node.value {
        Value::Scalar(scalar) => Ok(scalar.text.clone()),
        _ => Err(format!("{key} は文字列で書いてください。")),
    }
}
