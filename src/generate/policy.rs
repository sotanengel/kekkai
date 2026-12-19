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
    approvers: Vec<&'a str>,
    approval_timeout: String,
    model_credential: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enforcement_runtime: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observability: Option<ObservabilityPolicy<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<IdentityPolicy<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<ContextPolicy<'a>>,
    approval_record: ApprovalRecordPolicy,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hooks: Vec<HookPolicy>,
}

#[derive(Serialize)]
struct IdentityPolicy<'a> {
    agent: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_behalf_of: Option<&'a str>,
}

#[derive(Serialize)]
struct ContextPolicy<'a> {
    persistence: &'a str,
    untrusted_write: &'a str,
    on_rollback: &'a str,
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
    credentials: Vec<&'a str>,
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

#[derive(Serialize)]
struct ObservabilityPolicy<'a> {
    traces_format: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    traces_host: Option<&'a str>,
    audit_include: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cost_report: Option<&'a str>,
}

/// FIX-018: Credential to tool mapping.
#[derive(Serialize)]
struct CredentialToolMapping<'a> {
    credential: &'a str,
    tools: Vec<&'a str>,
}

#[derive(Serialize)]
struct HookPolicy {
    program: String,
    args_sha256: String,
}

#[derive(Serialize)]
struct ApprovalRecordPolicy {
    effect_binding: EffectBindingPolicy,
    required_fields: &'static [&'static str],
    arguments: &'static str,
    runtime: &'static str,
    deadline: DeadlinePolicy,
    restore: RestorePolicy,
}

#[derive(Serialize)]
struct DeadlinePolicy {
    origin: &'static str,
    applies_to: &'static [&'static str],
    boundary: &'static str,
    expired_unstarted: &'static str,
    in_flight_completion: &'static str,
}

#[derive(Serialize)]
struct RestorePolicy {
    identical: &'static str,
    conflict: &'static str,
    not_detected: &'static str,
}

#[derive(Serialize)]
struct EffectBindingPolicy {
    canonical_json: &'static str,
    hash: &'static str,
    fields: &'static [&'static str],
}

fn approval_record_policy() -> ApprovalRecordPolicy {
    ApprovalRecordPolicy {
        effect_binding: EffectBindingPolicy {
            canonical_json: "object keys are sorted recursively; array order is kept",
            hash: "sha256",
            fields: &["tool", "destination", "args"],
        },
        required_fields: &[
            "approval_id",
            "effect_hash",
            "approver",
            "decision",
            "decided_at",
            "deadline",
            "execution_id",
            "execution_result",
        ],
        arguments: "hash",
        runtime: "kekkai approval_record state machine; an approval is not executable until this machine grants it, and it can be used once",
        deadline: DeadlinePolicy {
            origin: "absolute instant supplied to request",
            applies_to: &["decision", "execution_start"],
            boundary: "an instant at or after the deadline is outside the window",
            expired_unstarted: "expired_unstarted",
            in_flight_completion: "accepted",
        },
        restore: RestorePolicy {
            identical: "copies equal in every field collapse to one record",
            conflict: "any other disagreement fails the whole restore and names the id and fields",
            not_detected: "deletion or a single consistent replacement is not detected",
        },
    }
}

fn hook_policies(manifest: &Manifest<Draft>) -> Vec<HookPolicy> {
    let Some(hooks) = &manifest.hooks else {
        return Vec::new();
    };
    hooks
        .pre_tool_call
        .iter()
        .chain(hooks.post_tool_call.iter())
        .map(|argv| {
            let args = serde_json::Value::Array(
                argv.args
                    .iter()
                    .map(|arg| serde_json::Value::String(arg.as_str().to_owned()))
                    .collect(),
            );
            HookPolicy {
                program: argv.program.as_str().to_owned(),
                args_sha256: crate::approval_record::sha256_hex(
                    crate::approval_record::canonical_json(&args).as_bytes(),
                ),
            }
        })
        .collect()
}

fn observability_policy(obs: &crate::manifest::model::Observability) -> ObservabilityPolicy<'_> {
    ObservabilityPolicy {
        traces_format: obs.traces.format.as_str(),
        traces_host: obs
            .traces
            .host
            .as_ref()
            .map(crate::manifest::interpolation::Text::as_str),
        audit_include: obs
            .audit
            .as_ref()
            .map(|audit| {
                audit
                    .include
                    .iter()
                    .copied()
                    .map(crate::manifest::model::AuditInclude::as_str)
                    .collect()
            })
            .unwrap_or_default(),
        cost_report: obs.cost.as_ref().map(|cost| cost.report.as_str()),
    }
}

#[allow(clippy::too_many_lines)] // Field-by-field projection of the manifest into policy.json.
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
            credentials: tool
                .credentials
                .iter()
                .map(crate::manifest::values::Name::as_str)
                .collect(),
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

    let observability = manifest.observability.as_ref().map(observability_policy);
    let doc = PolicyDocument {
        schema_version: 2,
        tools,
        limits,
        egress,
        credential_tools,
        approvals_default,
        approvers: manifest
            .approvals
            .approvers
            .iter()
            .map(crate::manifest::interpolation::Text::as_str)
            .collect(),
        approval_timeout: manifest.approvals.timeout.to_string(),
        model_credential: manifest
            .model
            .credential
            .as_ref()
            .map(crate::manifest::values::Name::as_str),
        enforcement_runtime: manifest
            .observability
            .as_ref()
            .and_then(|obs| obs.enforcement_runtime.as_ref())
            .map(crate::manifest::interpolation::Text::as_str),
        observability,
        identity: manifest.identity.as_ref().map(|identity| IdentityPolicy {
            agent: identity.agent.as_str(),
            on_behalf_of: identity
                .on_behalf_of
                .as_ref()
                .map(crate::manifest::interpolation::Text::as_str),
        }),
        context: manifest.context.as_ref().map(|context| ContextPolicy {
            persistence: context.memory.persistence.as_str(),
            untrusted_write: context.memory.untrusted_write.as_str(),
            on_rollback: context.session_state.on_rollback.as_str(),
        }),
        approval_record: approval_record_policy(),
        hooks: hook_policies(manifest),
    };
    // Stable key order via serde_json::to_string then we rely on struct field order.
    let mut text = match serde_json::to_string_pretty(&doc) {
        Ok(text) => text,
        Err(_) => "{\"schema_version\":2,\"tools\":[],\"limits\":{}}".to_owned(),
    };
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}
