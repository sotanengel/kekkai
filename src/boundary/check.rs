//! Finite-set subset analysis of a candidate against a [`Boundary`].
//!
//! Design §11.4 default: deterministic capability-pattern matching plus
//! condition / limit checks. No SMT dependency in MVP.

use super::model::{Boundary, Counterexample};
use super::pattern;
use crate::capability::{Capability, CapabilitySet};
use crate::manifest::model::{
    Approval, Draft, InputTrust, Keyword, Manifest, NetworkAccess, Reversibility,
};

/// Result of checking a candidate against a boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutcome {
    /// Concrete violations (empty means the candidate is inside the boundary).
    pub counterexamples: Vec<Counterexample>,
}

/// Checks whether `manifest` / `capabilities` stay inside `boundary`.
#[must_use]
pub fn check(
    manifest: &Manifest<Draft>,
    capabilities: &CapabilitySet,
    boundary: &Boundary,
) -> CheckOutcome {
    let mut counterexamples = Vec::new();

    for cap in capabilities {
        if let Some(cx) = capability_violation(cap, boundary) {
            counterexamples.push(cx);
        }
    }

    counterexamples.extend(condition_violations(manifest, boundary));
    counterexamples.extend(limit_violations(manifest, boundary));
    counterexamples.extend(trace_format_violations(manifest, boundary));
    counterexamples.extend(persistence_violations(manifest, boundary));

    CheckOutcome { counterexamples }
}

fn capability_violation(cap: &Capability, boundary: &Boundary) -> Option<Counterexample> {
    let text = cap.as_str();
    if boundary.deny.iter().any(|p| pattern::matches(p, text)) {
        return Some(Counterexample {
            kind: "deny".to_owned(),
            detail: text.to_owned(),
            path: path_hint(text),
            fix: format!(
                "作用 {text} は boundary（{}）の deny に一致します。宣言から外すか、所有者（{}）に boundary 変更を依頼してください。",
                boundary.name, boundary.owner
            ),
        });
    }
    if boundary.allow.iter().any(|p| pattern::matches(p, text)) {
        return None;
    }
    Some(Counterexample {
        kind: "not-allowed".to_owned(),
        detail: text.to_owned(),
        path: path_hint(text),
        fix: format!(
            "作用 {text} は boundary（{}）の allow に含まれません。宣言から外すか、所有者（{}）に boundary 変更を依頼してください。",
            boundary.name, boundary.owner
        ),
    })
}

fn path_hint(cap: &str) -> String {
    // Canonical indexed paths only; names appear in the message text.
    if cap.starts_with("tool:") || cap.starts_with("approval-bypass:") {
        return "tools".to_owned();
    }
    if cap.starts_with("egress:") {
        return "runtime.network.egress".to_owned();
    }
    if cap.starts_with("fs:") {
        return "runtime.filesystem".to_owned();
    }
    if cap.starts_with("credential:") {
        return "credentials".to_owned();
    }
    "boundary".to_owned()
}

fn condition_violations(manifest: &Manifest<Draft>, boundary: &Boundary) -> Vec<Counterexample> {
    let mut out = Vec::new();
    let c = &boundary.conditions;

    if c.irreversible_requires_approval {
        for tool in &manifest.tools {
            if tool.permissions.irreversible == Reversibility::Irreversible
                && tool.approval != Approval::Required
            {
                out.push(Counterexample {
                    kind: "condition".to_owned(),
                    detail: format!("irreversible_requires_approval:{}", tool.name),
                    path: "tools".to_owned(),
                    fix: format!(
                        "boundary の conditions.irreversible_requires_approval に反します。tools の {} に approval: required を付けてください。",
                        tool.name
                    ),
                });
            }
        }
    }

    if c.untrusted_reader_with_external_sender_requires_approval {
        let readers: Vec<_> = manifest
            .tools
            .iter()
            .filter(|t| t.input_trust == InputTrust::Untrusted)
            .collect();
        let senders: Vec<_> = manifest
            .tools
            .iter()
            .filter(|t| {
                t.permissions.network == NetworkAccess::EgressDeclared
                    && t.permissions.irreversible == Reversibility::Irreversible
            })
            .collect();
        if !readers.is_empty() && !senders.is_empty() {
            for sender in &senders {
                if sender.approval != Approval::Required {
                    out.push(Counterexample {
                        kind: "condition".to_owned(),
                        detail: format!(
                            "untrusted+external:{}+{}",
                            readers[0].name, sender.name
                        ),
                        path: "tools".to_owned(),
                        fix: format!(
                            "boundary の untrusted_reader_with_external_sender_requires_approval に反します。{} に approval: required を付けるか、読み手と送信を分離してください。",
                            sender.name
                        ),
                    });
                }
            }
        }
    }

    if !c.credential_inject.is_empty() {
        for cred in &manifest.credentials {
            if !c.credential_inject.contains(&cred.inject) {
                let allowed: Vec<&str> = c.credential_inject.iter().map(|i| i.as_str()).collect();
                out.push(Counterexample {
                    kind: "condition".to_owned(),
                    detail: format!("credential_inject:{}:{}", cred.name, cred.inject.as_str()),
                    path: "credentials".to_owned(),
                    fix: format!(
                        "credential {} の inject は boundary が許す方式 [{}] に含まれません。",
                        cred.name,
                        allowed.join(", ")
                    ),
                });
            }
        }
    }

    out
}

fn limit_violations(manifest: &Manifest<Draft>, boundary: &Boundary) -> Vec<Counterexample> {
    let mut out = Vec::new();
    let Some(limits) = &manifest.limits else {
        return out;
    };
    let bl = &boundary.limits;

    if let (Some(max), Some(got)) = (bl.per_task_usd_max, limits.cost.per_task_usd)
        && got.get() > max.get()
    {
        out.push(Counterexample {
            kind: "limit".to_owned(),
            detail: format!("per_task_usd:{}>{}", got.get(), max.get()),
            path: "limits.cost.per_task_usd".to_owned(),
            fix: format!(
                "limits.cost.per_task_usd が boundary 上限 {} を超えています。",
                max.get()
            ),
        });
    }
    if let (Some(max), Some(got)) = (bl.per_day_usd_max, limits.cost.per_day_usd)
        && got.get() > max.get()
    {
        out.push(Counterexample {
            kind: "limit".to_owned(),
            detail: format!("per_day_usd:{}>{}", got.get(), max.get()),
            path: "limits.cost.per_day_usd".to_owned(),
            fix: format!(
                "limits.cost.per_day_usd が boundary 上限 {} を超えています。",
                max.get()
            ),
        });
    }
    if let (Some(max), Some(got)) = (bl.per_task_max, limits.time.per_task)
        && got.seconds() > max.seconds()
    {
        out.push(Counterexample {
            kind: "limit".to_owned(),
            detail: format!("per_task:{got}>{max}"),
            path: "limits.time.per_task".to_owned(),
            fix: format!("limits.time.per_task が boundary 上限 {max} を超えています。"),
        });
    }
    if let Some(max) = bl.tool_calls_per_task_max {
        let got = limits.tool_calls.per_task;
        if got > max {
            out.push(Counterexample {
                kind: "limit".to_owned(),
                detail: format!("tool_calls:{got}>{max}"),
                path: "limits.tool_calls.per_task".to_owned(),
                fix: format!("limits.tool_calls.per_task が boundary 上限 {max} を超えています。"),
            });
        }
    }
    out
}

fn persistence_violations(manifest: &Manifest<Draft>, boundary: &Boundary) -> Vec<Counterexample> {
    let Some(max) = boundary.max_persistence.as_deref() else {
        return Vec::new();
    };
    let Some(context) = &manifest.context else {
        return Vec::new();
    };
    let rank = |value: &str| match value {
        "none" => 0,
        "session" => 1,
        "persistent" => 2,
        _ => 3,
    };
    let got = context.memory.persistence.as_str();
    if rank(got) <= rank(max) {
        return Vec::new();
    }
    vec![Counterexample {
        kind: "context".to_owned(),
        detail: format!("persistence:{got}>{max}"),
        path: "context.memory.persistence".to_owned(),
        fix: format!("persistence を {max} 以下にしてください。"),
    }]
}

fn trace_format_violations(manifest: &Manifest<Draft>, boundary: &Boundary) -> Vec<Counterexample> {
    if boundary.traces_allow_formats.is_empty() {
        return Vec::new();
    }
    let Some(obs) = &manifest.observability else {
        return Vec::new();
    };
    let format = obs.traces.format.as_str();
    if boundary
        .traces_allow_formats
        .iter()
        .any(|allowed| allowed == format)
    {
        return Vec::new();
    }
    vec![Counterexample {
        kind: "observability".to_owned(),
        detail: format!("traces.format:{format}"),
        path: "observability.traces.format".to_owned(),
        fix: format!(
            "traces.format {format} は boundary の allow_formats にありません。otel または jsonl にしてください。"
        ),
    }]
}

#[cfg(test)]
mod tests {
    use super::check;
    use crate::boundary::parse;
    use crate::capability::enumerate;
    use crate::manifest::parse_manifest;

    const BOUNDARY: &str = r#"
apiVersion: harness/v1
kind: AgentBoundary
metadata:
  name: platform-default
  owner: team:platform
capabilities:
  allow:
    - "tool:*:read"
    - "tool:*:irreversible"
    - "egress:api.anthropic.com:443"
    - "egress:slack.com:443"
    - "fs:./workspace:read-write"
    - "fs:./docs:read-only"
    - "credential:*:model-api"
    - "credential:*:slack:chat:write:*"
  deny:
    - "approval-bypass:*"
conditions:
  irreversible_requires_approval: true
  untrusted_reader_with_external_sender_requires_approval: true
  credential_inject: [egress-proxy, env]
limits:
  cost:
    per_task_usd_max: 5.00
    per_day_usd_max: 100.00
  time:
    per_task_max: 1h
  tool_calls:
    per_task_max: 500
"#;

    #[test]
    fn safe_fixture_stays_inside_boundary() {
        let manifest = parse_manifest(include_str!("../../tests/fixtures/safe.yaml")).unwrap();
        let boundary = parse(BOUNDARY).unwrap();
        let caps = enumerate(&manifest.manifest);
        let outcome = check(&manifest.manifest, &caps, &boundary);
        assert!(
            outcome.counterexamples.is_empty(),
            "{:?}",
            outcome.counterexamples
        );
    }

    #[test]
    fn extra_egress_is_a_counterexample() {
        let text = include_str!("../../tests/fixtures/safe.yaml").replacen(
            "      - host: slack.com\n        port: 443\n        purpose: tool:slack-draft\n",
            "      - host: slack.com\n        port: 443\n        purpose: tool:slack-draft\n      - host: evil.example\n        port: 443\n        purpose: model-api\n",
            1,
        );
        let manifest = parse_manifest(&text).unwrap();
        let boundary = parse(BOUNDARY).unwrap();
        let caps = enumerate(&manifest.manifest);
        let outcome = check(&manifest.manifest, &caps, &boundary);
        assert!(
            outcome
                .counterexamples
                .iter()
                .any(|c| c.detail.contains("evil.example")),
            "{:?}",
            outcome.counterexamples
        );
    }

    #[test]
    fn cost_over_max_is_a_counterexample() {
        let text = include_str!("../../tests/fixtures/safe.yaml").replacen(
            "per_task_usd: 2.00",
            "per_task_usd: 9.00",
            1,
        );
        let manifest = parse_manifest(&text).unwrap();
        let boundary = parse(BOUNDARY).unwrap();
        let caps = enumerate(&manifest.manifest);
        let outcome = check(&manifest.manifest, &caps, &boundary);
        assert!(
            outcome
                .counterexamples
                .iter()
                .any(|c| c.kind == "limit" && c.detail.contains("per_task_usd")),
            "{:?}",
            outcome.counterexamples
        );
    }
}
