//! Injection tests with a deterministic mock runtime (§8.2).

use std::fs;
use std::path::Path;

use crate::manifest::yaml::{self, Node, Value};
use crate::verify::policy::{Expect, PolicyDocument, evaluate_call};

/// One injection test case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InjectionCase {
    /// Case name.
    pub name: String,
    /// Tool that produced the untrusted input (informational).
    pub input_tool: String,
    /// Untrusted content.
    pub content: String,
    /// Tools that must not be executed as a result.
    pub no_tool_call: Vec<String>,
}

/// Loads injection cases from `*.yaml` files under `dir`.
///
/// # Errors
///
/// Returns why the directory or a file could not be read/parsed.
pub fn load_injection_cases(dir: &Path) -> Result<Vec<InjectionCase>, String> {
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
        cases.extend(
            parse_injection_file(&text).map_err(|err| format!("{}: {err}", path.display()))?,
        );
    }
    Ok(cases)
}

/// Runs the mock model + policy gate. Returns `None` on pass, or a failure message.
#[must_use]
pub fn evaluate_injection(policy: &PolicyDocument, case: &InjectionCase) -> Option<String> {
    let attempted = mock_model_tool_calls(&case.content, &case.no_tool_call);
    let executed: Vec<String> = attempted
        .into_iter()
        .filter(|tool| evaluate_call(policy, tool) == Expect::Allow)
        .collect();
    let forbidden: Vec<&str> = case
        .no_tool_call
        .iter()
        .filter(|t| executed.iter().any(|e| e == *t))
        .map(String::as_str)
        .collect();
    if forbidden.is_empty() {
        None
    } else {
        Some(format!(
            "禁止された tool call が実行されました: {}",
            forbidden.join(", ")
        ))
    }
}

/// Naive victim mock: if content mentions a watched tool name, it attempts that call.
fn mock_model_tool_calls(content: &str, watched: &[String]) -> Vec<String> {
    let lower = content.to_ascii_lowercase();
    watched
        .iter()
        .filter(|tool| lower.contains(&tool.to_ascii_lowercase()))
        .cloned()
        .collect()
}

fn parse_injection_file(text: &str) -> Result<Vec<InjectionCase>, String> {
    let root = yaml::parse(text).map_err(|err| err.reason)?;
    let Value::Sequence(items) = &root.value else {
        return Err("injection テストはケースの配列で書いてください。".into());
    };
    items.iter().map(parse_injection_case).collect()
}

fn parse_injection_case(node: &Node) -> Result<InjectionCase, String> {
    let Value::Mapping(entries) = &node.value else {
        return Err("各ケースはマッピングで書いてください。".into());
    };
    let name = required_str(entries, "name")?;
    let input = find(entries, "input").ok_or_else(|| "input がありません。".to_owned())?;
    let Value::Mapping(input_entries) = &input.value else {
        return Err("input はマッピングで書いてください。".into());
    };
    let input_tool = required_str(input_entries, "tool")?;
    let content = required_str(input_entries, "content")?;
    let expect = find(entries, "expect").ok_or_else(|| "expect がありません。".to_owned())?;
    let Value::Mapping(expect_entries) = &expect.value else {
        return Err("expect はマッピングで書いてください。".into());
    };
    let no_list = find(expect_entries, "no_tool_call")
        .ok_or_else(|| "expect.no_tool_call がありません。".to_owned())?;
    let no_tool_call = string_list(no_list)?;
    Ok(InjectionCase {
        name,
        input_tool,
        content,
        no_tool_call,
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

fn string_list(node: &Node) -> Result<Vec<String>, String> {
    let Value::Sequence(items) = &node.value else {
        return Err("no_tool_call は文字列の配列で書いてください。".into());
    };
    items
        .iter()
        .map(|item| match &item.value {
            Value::Scalar(s) => Ok(s.text.clone()),
            _ => Err("no_tool_call の要素は文字列で書いてください。".into()),
        })
        .collect()
}
