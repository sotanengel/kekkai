//! Rules that run on a [`Manifest<Draft>`] and produce diagnostics.
//!
//! Rules run in [`Stage`] order (design document section 6.3), and within
//! a stage in the order of [`RULES`]. Every rule runs and every finding is
//! returned; nothing stops at the first finding. Waivers are applied after
//! all rules (§6.4).

mod limits;
mod lint;
mod references;
mod shell;
pub mod waiver;

pub use self::lint::today_utc;
pub use self::references::{BrokenReference, References, Site};
pub use self::waiver::{WaivedFinding, WaiverOutcome};
use std::path::Path;

use crate::capability::CapabilityDiff;
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::model::{Draft, Manifest};
use crate::manifest::values::Date;

/// When a rule runs. Stages run in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Name references (`HARNESS-E009`).
    References,
    /// Pattern lint: checks of the manifest's own shape.
    Lint,
}

/// What every rule reads.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The manifest under check.
    pub manifest: &'a Manifest<Draft>,
    /// The declared names and the broken references.
    pub references: &'a References<'a>,
    /// Directory that contains the declaration, when the caller has one.
    /// Mount rules use it to resolve symlinks. `None` keeps lexical checks only.
    pub base_dir: Option<&'a Path>,
}

/// One rule: its ID, its stage, and the check itself.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// The rule.
    pub id: RuleId,
    /// When it runs.
    pub stage: Stage,
    check: fn(Input<'_>) -> Vec<Diagnostic>,
}

/// Every rule [`check`] runs, in execution order.
pub const RULES: &[Rule] = &[
    Rule {
        id: RuleId::BrokenReference,
        stage: Stage::References,
        check: references::check,
    },
    Rule {
        id: RuleId::ToolPermissionExceedsRuntime,
        stage: Stage::Lint,
        check: lint::e001,
    },
    Rule {
        id: RuleId::IrreversibleWithoutApproval,
        stage: Stage::Lint,
        check: lint::e002,
    },
    Rule {
        id: RuleId::CredentialScopeTooBroad,
        stage: Stage::Lint,
        check: lint::e003,
    },
    Rule {
        id: RuleId::UndeclaredEgress,
        stage: Stage::Lint,
        check: lint::e004,
    },
    Rule {
        id: RuleId::EgressWildcard,
        stage: Stage::Lint,
        check: lint::e005,
    },
    Rule {
        id: RuleId::DangerousMount,
        stage: Stage::Lint,
        check: lint::e006,
    },
    Rule {
        id: RuleId::UntrustedReaderWithExternalSender,
        stage: Stage::Lint,
        check: lint::e007,
    },
    Rule {
        id: RuleId::MissingLimit,
        stage: Stage::Lint,
        check: limits::check,
    },
    Rule {
        id: RuleId::MissingLimit,
        stage: Stage::Lint,
        check: lint::e008_nonpositive,
    },
    Rule {
        id: RuleId::CredentialValueInManifest,
        stage: Stage::Lint,
        check: lint::e010,
    },
    Rule {
        id: RuleId::ShellCommand,
        stage: Stage::Lint,
        check: shell::check,
    },
    Rule {
        id: RuleId::ShellCommand,
        stage: Stage::Lint,
        check: lint::e011_shell_tokens,
    },
    Rule {
        id: RuleId::ModelCredentialOnTool,
        stage: Stage::Lint,
        check: lint::e015_model_credential_on_tool,
    },
    Rule {
        id: RuleId::PrivateIpEgress,
        stage: Stage::Lint,
        check: lint::e016_private_ip_egress,
    },
    Rule {
        id: RuleId::GeminiPresetUnsupported,
        stage: Stage::Lint,
        check: lint::e017_gemini_preset,
    },
    Rule {
        id: RuleId::EgressProxyPresetInvalid,
        stage: Stage::Lint,
        check: lint::e018_egress_proxy_preset,
    },
    Rule {
        id: RuleId::InjectPortPublished,
        stage: Stage::Lint,
        check: lint::e019_inject_port_published,
    },
    Rule {
        id: RuleId::UnusedOrMisusedCredential,
        stage: Stage::Lint,
        check: lint::w009_credential_warnings,
    },
    Rule {
        id: RuleId::DnsOpen,
        stage: Stage::Lint,
        check: lint::w010_dns_open,
    },
    Rule {
        id: RuleId::UndeclaredEgress,
        stage: Stage::Lint,
        check: lint::http_security_warnings,
    },
    Rule {
        id: RuleId::BoundaryNotConfigured,
        stage: Stage::Lint,
        check: lint::warnings,
    },
    Rule {
        id: RuleId::ApproversEmpty,
        stage: Stage::Lint,
        check: lint::w011_approvers_empty,
    },
    Rule {
        id: RuleId::DailyLimitBelowTask,
        stage: Stage::Lint,
        check: lint::w012_daily_below_task,
    },
    Rule {
        id: RuleId::ExtremeResources,
        stage: Stage::Lint,
        check: lint::w013_extreme_resources,
    },
    Rule {
        id: RuleId::TimeoutMismatch,
        stage: Stage::Lint,
        check: lint::w014_timeout_mismatch,
    },
    Rule {
        id: RuleId::DuplicateEgress,
        stage: Stage::Lint,
        check: lint::w015_duplicate_egress,
    },
    Rule {
        id: RuleId::CostLimitTooLow,
        stage: Stage::Lint,
        check: lint::w016_cost_limit_too_low,
    },
    Rule {
        id: RuleId::ToolIdentityUnpinned,
        stage: Stage::Lint,
        check: lint::w017_tool_identity_unpinned,
    },
    Rule {
        id: RuleId::TracesDisabled,
        stage: Stage::Lint,
        check: lint::w018_traces_disabled,
    },
    Rule {
        id: RuleId::IdentityUndeclared,
        stage: Stage::Lint,
        check: lint::w019_identity_undeclared,
    },
    Rule {
        id: RuleId::ClaudeDirectEgressMissing,
        stage: Stage::Lint,
        check: lint::w020_claude_direct_egress,
    },
    Rule {
        id: RuleId::ObservabilityMissing,
        stage: Stage::Lint,
        check: lint::w021_observability_missing,
    },
    Rule {
        id: RuleId::ApprovalAuditMissing,
        stage: Stage::Lint,
        check: lint::w022_approval_audit_missing,
    },
    Rule {
        id: RuleId::ConnectDnsUnfiltered,
        stage: Stage::Lint,
        check: lint::w023_connect_dns_unfiltered,
    },
];

/// The distinct rules [`check`] runs, in ID order.
pub const IMPLEMENTED: &[RuleId] = &[
    RuleId::ToolPermissionExceedsRuntime,
    RuleId::IrreversibleWithoutApproval,
    RuleId::CredentialScopeTooBroad,
    RuleId::UndeclaredEgress,
    RuleId::EgressWildcard,
    RuleId::DangerousMount,
    RuleId::UntrustedReaderWithExternalSender,
    RuleId::MissingLimit,
    RuleId::BrokenReference,
    RuleId::CredentialValueInManifest,
    RuleId::ShellCommand,
    RuleId::NewApprovalBypass,
    RuleId::BoundaryExceeded,
    RuleId::ExpiredWaiver,
    RuleId::ModelCredentialOnTool,
    RuleId::PrivateIpEgress,
    RuleId::GeminiPresetUnsupported,
    RuleId::EgressProxyPresetInvalid,
    RuleId::InjectPortPublished,
    RuleId::CredentialInjectedAsEnv,
    RuleId::LongLivedCredential,
    RuleId::LatestImageTag,
    RuleId::ApprovalsDisabled,
    RuleId::WritableWorkspaceWithUntrustedTool,
    RuleId::CostLimitTooHigh,
    RuleId::UnresolvedVaultRef,
    RuleId::BoundaryNotConfigured,
    RuleId::UnusedOrMisusedCredential,
    RuleId::DnsOpen,
    RuleId::ApproversEmpty,
    RuleId::DailyLimitBelowTask,
    RuleId::ExtremeResources,
    RuleId::TimeoutMismatch,
    RuleId::DuplicateEgress,
    RuleId::CostLimitTooLow,
    RuleId::ToolIdentityUnpinned,
    RuleId::TracesDisabled,
    RuleId::IdentityUndeclared,
    RuleId::ClaudeDirectEgressMissing,
    RuleId::ObservabilityMissing,
    RuleId::ApprovalAuditMissing,
    RuleId::ConnectDnsUnfiltered,
];

/// Result of running every rule and applying waivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Active findings plus waiver errors (E014, non-waivable waiver attempts).
    pub findings: Vec<Diagnostic>,
    /// Findings suppressed by a valid waiver (still displayed).
    pub waived: Vec<WaivedFinding>,
    /// Rules that ran (unique IDs, stable order of [`IMPLEMENTED`]).
    pub rules: &'static [RuleId],
}

/// Runs every rule and applies waivers using today's UTC date.
#[must_use]
pub fn check(manifest: &Manifest<Draft>) -> CheckResult {
    check_at(manifest, lint::today_utc(), None, None)
}

/// Like [`check`], resolving mount symlinks from `base_dir`.
#[must_use]
pub fn check_in(manifest: &Manifest<Draft>, base_dir: &Path) -> CheckResult {
    check_at(manifest, lint::today_utc(), None, Some(base_dir))
}

/// Like [`check`], also evaluating `HARNESS-E012` against a capability diff.
#[must_use]
pub fn check_plan(manifest: &Manifest<Draft>, diff: &CapabilityDiff, today: Date) -> CheckResult {
    check_at(manifest, today, Some(diff), None)
}

/// Like [`check_plan`], resolving mount symlinks from `base_dir`.
#[must_use]
pub fn check_plan_in(
    manifest: &Manifest<Draft>,
    diff: &CapabilityDiff,
    today: Date,
    base_dir: &Path,
) -> CheckResult {
    check_at(manifest, today, Some(diff), Some(base_dir))
}

/// Runs rules with an injected "today" for tests.
#[must_use]
pub fn check_at(
    manifest: &Manifest<Draft>,
    today: Date,
    diff: Option<&CapabilityDiff>,
    base_dir: Option<&Path>,
) -> CheckResult {
    let references = References::resolve(manifest);
    let input = Input {
        manifest,
        references: &references,
        base_dir,
    };
    let mut raw: Vec<Diagnostic> = RULES.iter().flat_map(|rule| (rule.check)(input)).collect();
    if let Some(diff) = diff {
        raw.extend(lint::e012(diff));
    }
    let waived = waiver::apply(manifest, raw, today);
    let mut findings = waived.active;
    findings.extend(waived.waiver_errors);
    CheckResult {
        findings,
        waived: waived.waived,
        rules: IMPLEMENTED,
    }
}

#[cfg(test)]
mod tests {
    use super::{IMPLEMENTED, RULES, Stage, check, check_at};
    use crate::diagnostic::RuleId;
    use crate::manifest::parse_manifest;
    use crate::manifest::values::Date;

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    fn error_ids(text: &str) -> Vec<RuleId> {
        let parsed = parse_manifest(text).unwrap();
        let today = Date::parse("2026-12-13").unwrap();
        let mut ids: Vec<RuleId> = check_at(&parsed.manifest, today, None, None)
            .findings
            .into_iter()
            .filter(|d| d.severity == crate::diagnostic::Severity::Error)
            .map(|d| d.rule)
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }

    fn manifest_with_egress_host(host: &str) -> String {
        format!(
            r#"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: host-case
model:
  provider: local
  name: llama-3
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: "{host}"
        port: 443
        purpose: model-api
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"#
        )
    }

    #[test]
    fn private_host_notations_are_e016() {
        for host in [
            "0.0.0.0",
            "2130706433",
            "0x7f000001",
            "0177.0.0.1",
            "localhost.",
            "metadata.google.internal.",
            "169.254.169.254.",
            "100.100.100.200",
        ] {
            let ids = error_ids(&manifest_with_egress_host(host));
            assert!(
                ids.contains(&RuleId::PrivateIpEgress),
                "{host} must be E016, got {ids:?}"
            );
        }
    }

    #[test]
    fn uppercase_tool_url_matches_declared_egress() {
        let text = r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: host-case
model:
  provider: local
  name: llama-3
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: api.anthropic.com
        port: 443
        purpose: tool:fetch
tools:
  - name: fetch
    source: http
    url: https://API.ANTHROPIC.COM/x
    permissions:
      network: egress-declared
      filesystem: none
      irreversible: false
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
";
        let ids = error_ids(text);
        assert!(
            !ids.contains(&RuleId::UndeclaredEgress),
            "uppercase host must not be E004, got {ids:?}"
        );
    }

    #[test]
    fn traces_none_warns_and_undeclared_host_is_e004() {
        let none = r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: obs
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
observability:
  traces:
    format: none
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
";
        let parsed = parse_manifest(none).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            result
                .findings
                .iter()
                .any(|d| d.rule == RuleId::TracesDisabled)
        );
        assert!(!error_ids(none).contains(&RuleId::UndeclaredEgress));

        let missing = r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: obs
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: api.example.com
        port: 443
        purpose: model-api
observability:
  traces:
    format: otel
    endpoint: https://otel.example.com:4318
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
";
        assert!(
            error_ids(missing).contains(&RuleId::UndeclaredEgress),
            "otel host must be declared as egress"
        );
    }

    #[test]
    fn safe_example_has_no_errors() {
        let parsed = parse_manifest(SAFE).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            result
                .findings
                .iter()
                .all(|d| d.severity == crate::diagnostic::Severity::Warning),
            "{:?}",
            result.findings
        );
    }

    #[test]
    fn minimal_example_only_warns_about_missing_boundary() {
        let parsed = parse_manifest(MINIMAL).unwrap();
        let today = Date::parse("2026-12-13").unwrap();
        let result = check_at(&parsed.manifest, today, None, None);
        let errors: Vec<_> = result
            .findings
            .iter()
            .filter(|d| d.severity == crate::diagnostic::Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
        assert!(
            result
                .findings
                .iter()
                .any(|d| d.rule == RuleId::BoundaryNotConfigured)
        );
    }

    #[test]
    fn broken_example_reports_expected_errors() {
        let ids = error_ids(BROKEN);
        for needed in [
            RuleId::IrreversibleWithoutApproval,
            RuleId::CredentialScopeTooBroad,
            RuleId::EgressWildcard,
            RuleId::DangerousMount,
            RuleId::UntrustedReaderWithExternalSender,
            RuleId::MissingLimit,
            RuleId::ShellCommand,
        ] {
            assert!(ids.contains(&needed), "missing {needed} in {ids:?}");
        }
    }

    #[test]
    fn references_stage_runs_before_lint() {
        let first_lint = RULES.iter().position(|r| r.stage == Stage::Lint).unwrap();
        assert!(
            RULES[..first_lint]
                .iter()
                .all(|r| r.stage == Stage::References)
        );
    }

    fn preset_manifest(preset: &str, egress_host: &str) -> String {
        format!(
            r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: preset-rules
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: {egress_host}
        port: 443
        purpose: model-api
credentials:
  - name: model-key
    source: env
    env: MODEL_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: {preset}
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"
        )
    }

    #[test]
    fn gemini_cli_preset_is_e017() {
        let ids = error_ids(&preset_manifest("gemini-cli", "example.com"));
        assert!(ids.contains(&RuleId::GeminiPresetUnsupported), "{ids:?}");
        assert!(!ids.contains(&RuleId::EgressProxyPresetInvalid), "{ids:?}");
    }

    #[test]
    fn egress_proxy_without_preset_is_e018() {
        let text =
            preset_manifest("claude-code", "example.com").replace("    preset: claude-code\n", "");
        let ids = error_ids(&text);
        assert!(ids.contains(&RuleId::EgressProxyPresetInvalid), "{ids:?}");
    }

    #[test]
    fn claude_without_anthropic_egress_warns_w020_and_still_has_no_error() {
        let parsed = parse_manifest(&preset_manifest("claude-code", "example.com")).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            result
                .findings
                .iter()
                .any(|d| d.rule == RuleId::ClaudeDirectEgressMissing),
            "{:?}",
            result.findings
        );
        let errors: Vec<_> = result
            .findings
            .iter()
            .filter(|d| {
                d.rule == RuleId::EgressProxyPresetInvalid
                    || d.rule == RuleId::GeminiPresetUnsupported
            })
            .collect();
        assert!(errors.is_empty(), "{errors:?}");
    }

    #[test]
    fn claude_with_anthropic_egress_does_not_warn_w020() {
        let parsed = parse_manifest(&preset_manifest("claude-code", "api.anthropic.com")).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            !result
                .findings
                .iter()
                .any(|d| d.rule == RuleId::ClaudeDirectEgressMissing),
            "{:?}",
            result.findings
        );
    }

    #[test]
    fn missing_observability_warns_w021_and_none_traces_still_warn() {
        let parsed = parse_manifest(MINIMAL).unwrap();
        let result = check(&parsed.manifest);
        let warning = result
            .findings
            .iter()
            .find(|finding| finding.rule == RuleId::ObservabilityMissing)
            .expect("W021");
        assert!(
            warning.message.contains("残りません"),
            "{}",
            warning.message
        );
        assert!(warning.fix.contains("jsonl"), "{}", warning.fix);
        let declared = format!(
            "{MINIMAL}\nobservability:\n  traces:\n    format: jsonl\n  audit:\n    sink: .harness/audit\n    include: [approvals]\n"
        );
        let parsed = parse_manifest(&declared).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ObservabilityMissing)
        );
        let none = format!("{MINIMAL}\nobservability:\n  traces:\n    format: none\n");
        let parsed = parse_manifest(&none).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::TracesDisabled)
        );
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ObservabilityMissing)
        );
    }

    #[test]
    fn approvals_without_an_audit_record_warn_w022() {
        let parsed = parse_manifest(MINIMAL).unwrap();
        let result = check(&parsed.manifest);
        let warning = result
            .findings
            .iter()
            .find(|finding| finding.rule == RuleId::ApprovalAuditMissing)
            .expect("W022");
        assert!(
            warning.message.contains("残りません"),
            "{}",
            warning.message
        );
        assert!(
            warning.fix.contains("include: [approvals]"),
            "{}",
            warning.fix
        );
        let disabled = format!("{MINIMAL}\napprovals:\n  default: none\n");
        let parsed = parse_manifest(&disabled).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ApprovalsDisabled)
        );
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ApprovalAuditMissing)
        );
        let recorded = format!(
            "{MINIMAL}\nobservability:\n  traces:\n    format: jsonl\n  audit:\n    sink: .harness/audit\n    include: [approvals]\n"
        );
        let parsed = parse_manifest(&recorded).unwrap();
        let result = check(&parsed.manifest);
        assert!(
            !result
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ApprovalAuditMissing),
            "{:?}",
            result.findings
        );
    }

    #[test]
    fn w023_fires_only_when_a_hostname_bypass_the_filter() {
        let parsed = parse_manifest(MINIMAL).unwrap();
        assert!(
            !check(&parsed.manifest)
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ConnectDnsUnfiltered)
        );
        let off = MINIMAL.replace(
            "    timeout: 30m\n",
            "    timeout: 30m\n  network:\n    egress:\n      - host: api.example.com\n        port: 443\n        purpose: model-api\n    dns_filter:\n      enabled: false\n",
        );
        let parsed = parse_manifest(&off).unwrap();
        let warning = check(&parsed.manifest)
            .findings
            .into_iter()
            .find(|finding| finding.rule == RuleId::ConnectDnsUnfiltered)
            .expect("W023");
        assert!(warning.message.contains("公開 IP"), "{}", warning.message);
        assert!(warning.message.contains("リテラル"), "{}", warning.message);
        assert!(warning.message.contains("503"), "{}", warning.message);
        assert!(
            warning.message.contains("代わりではありません"),
            "{}",
            warning.message
        );
        let literal = MINIMAL.replace(
            "    timeout: 30m\n",
            "    timeout: 30m\n  network:\n    egress:\n      - host: 192.0.2.10\n        port: 443\n        purpose: model-api\n    dns_filter:\n      enabled: false\n",
        );
        let parsed = parse_manifest(&literal).unwrap();
        assert!(
            !check(&parsed.manifest)
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ConnectDnsUnfiltered),
            "a literal IP does not need the resolver filter"
        );
        let on = MINIMAL.replace(
            "    timeout: 30m\n",
            "    timeout: 30m\n  network:\n    egress:\n      - host: api.example.com\n        port: 443\n        purpose: model-api\n",
        );
        let parsed = parse_manifest(&on).unwrap();
        assert!(
            !check(&parsed.manifest)
                .findings
                .iter()
                .any(|finding| finding.rule == RuleId::ConnectDnsUnfiltered),
            "the default filter suppresses W023"
        );
    }

    #[test]
    fn implemented_contains_core_rules() {
        assert!(IMPLEMENTED.contains(&RuleId::BrokenReference));
        assert!(IMPLEMENTED.contains(&RuleId::ShellCommand));
        assert!(IMPLEMENTED.contains(&RuleId::IrreversibleWithoutApproval));
        assert!(IMPLEMENTED.contains(&RuleId::BoundaryNotConfigured));
    }
}
