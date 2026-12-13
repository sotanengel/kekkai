//! `policy.json` for the runtime tool-call gate.

use serde::Serialize;

use crate::manifest::model::{
    Approval, ApprovalDefault, Draft, InputTrust, Keyword, Manifest, Reversibility,
};

#[derive(Serialize)]
struct PolicyDocument<'a> {
    schema_version: u32,
    tools: Vec<ToolPolicy<'a>>,
    limits: LimitsPolicy,
    // FIX-018: Additional fields for complete policy enforcement
    egress: Vec<EgressPolicy<'a>>,
    credential_tools: Vec<CredentialToolMapping<'a>>,
    approvals_default: &'a str,
}

#[derive(Serialize)]
struct ToolPolicy<'a> {
    name: &'a str,
    irreversible: bool,
    approval_required: bool,
    network: &'a str,
    filesystem: &'a str,
    // FIX-018: Include input_trust for injection detection
    input_trust: &'a str,
}

#[derive(Serialize)]
struct LimitsPolicy {
    per_task_usd: Option<f64>,
    per_task_seconds: Option<u64>,
    tool_calls_per_task: Option<u32>,
}

/// FIX-018: Egress allow list entry.
#[derive(Serialize)]
struct EgressPolicy<'a> {
    host: &'a str,
    port: u16,
}

/// FIX-018: Credential to tool mapping.
#[derive(Serialize)]
struct CredentialToolMapping<'a> {
    credential: &'a str,
    tools: Vec<&'a str>,
}

pub(super) fn render(manifest: &Manifest<Draft>) -> String {
    let tools: Vec<ToolPolicy<'_>> = manifest
        .tools
        .iter()
        .map(|tool| ToolPolicy {
            name: tool.name.as_str(),
            irreversible: tool.permissions.irreversible == Reversibility::Irreversible,
            approval_required: tool.approval == Approval::Required,
            network: tool.permissions.network.as_str(),
            filesystem: tool.permissions.filesystem.as_str(),
            input_trust: match tool.input_trust {
                InputTrust::Trusted => "trusted",
                InputTrust::Untrusted => "untrusted",
            },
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

    // FIX-018: Egress allow list
    let egress: Vec<EgressPolicy<'_>> = manifest
        .runtime
        .network
        .egress
        .iter()
        .map(|e| EgressPolicy {
            host: e.host.text().as_str(),
            port: e.port.get(),
        })
        .collect();

    // FIX-018: Credential to tool mapping
    let mut credential_tools: Vec<CredentialToolMapping<'_>> = Vec::new();
    for cred in &manifest.credentials {
        let tools_using: Vec<&str> = manifest
            .tools
            .iter()
            .filter(|t| {
                t.credentials
                    .iter()
                    .any(|c| c.as_str() == cred.name.as_str())
            })
            .map(|t| t.name.as_str())
            .collect();
        if !tools_using.is_empty() {
            credential_tools.push(CredentialToolMapping {
                credential: cred.name.as_str(),
                tools: tools_using,
            });
        }
    }

    // FIX-018: Approvals default
    let approvals_default = match manifest.approvals.default {
        ApprovalDefault::RequiredForIrreversible => "required-for-irreversible",
        ApprovalDefault::RequiredForAll => "required-for-all",
        ApprovalDefault::Disabled => "none",
    };

    let doc = PolicyDocument {
        schema_version: 1,
        tools,
        limits,
        egress,
        credential_tools,
        approvals_default,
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
