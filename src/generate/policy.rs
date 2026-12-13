//! `policy.json` for the runtime tool-call gate.

use serde::Serialize;

use crate::manifest::model::{Approval, Draft, Keyword, Manifest, Reversibility};

#[derive(Serialize)]
struct PolicyDocument<'a> {
    schema_version: u32,
    tools: Vec<ToolPolicy<'a>>,
    limits: LimitsPolicy,
}

#[derive(Serialize)]
struct ToolPolicy<'a> {
    name: &'a str,
    irreversible: bool,
    approval_required: bool,
    network: &'a str,
    filesystem: &'a str,
}

#[derive(Serialize)]
struct LimitsPolicy {
    per_task_usd: Option<f64>,
    per_task_seconds: Option<u64>,
    tool_calls_per_task: Option<u32>,
}

pub(super) fn render(manifest: &Manifest<Draft>) -> String {
    let tools = manifest
        .tools
        .iter()
        .map(|tool| ToolPolicy {
            name: tool.name.as_str(),
            irreversible: tool.permissions.irreversible == Reversibility::Irreversible,
            approval_required: tool.approval == Approval::Required,
            network: tool.permissions.network.as_str(),
            filesystem: tool.permissions.filesystem.as_str(),
        })
        .collect();
    let limits = LimitsPolicy {
        per_task_usd: manifest
            .limits
            .as_ref()
            .and_then(|l| l.cost.per_task_usd)
            .map(crate::manifest::values::Usd::get),
        per_task_seconds: manifest
            .limits
            .as_ref()
            .and_then(|l| l.time.per_task)
            .map(crate::manifest::values::Duration::seconds),
        tool_calls_per_task: manifest.limits.as_ref().map(|l| l.tool_calls.per_task),
    };
    let doc = PolicyDocument {
        schema_version: 1,
        tools,
        limits,
    };
    // Stable key order via serde_json::to_string then we rely on struct field order.
    let mut text = match serde_json::to_string_pretty(&doc) {
        Ok(text) => text,
        Err(_) => "{\"schema_version\":1,\"tools\":[],\"limits\":{}}".to_owned(),
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}
