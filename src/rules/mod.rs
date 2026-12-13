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
    check_at(manifest, lint::today_utc(), None)
}

/// Like [`check`], also evaluating `HARNESS-E012` against a capability diff.
#[must_use]
pub fn check_plan(manifest: &Manifest<Draft>, diff: &CapabilityDiff, today: Date) -> CheckResult {
    check_at(manifest, today, Some(diff))
}

/// Runs rules with an injected "today" for tests.
#[must_use]
pub fn check_at(
    manifest: &Manifest<Draft>,
    today: Date,
    diff: Option<&CapabilityDiff>,
) -> CheckResult {
    let references = References::resolve(manifest);
    let input = Input {
        manifest,
        references: &references,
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
        let mut ids: Vec<RuleId> = check_at(&parsed.manifest, today, None)
            .findings
            .into_iter()
            .filter(|d| d.severity == crate::diagnostic::Severity::Error)
            .map(|d| d.rule)
            .collect();
        ids.sort();
        ids.dedup();
        ids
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
        let result = check_at(&parsed.manifest, today, None);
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

    #[test]
    fn implemented_contains_core_rules() {
        assert!(IMPLEMENTED.contains(&RuleId::BrokenReference));
        assert!(IMPLEMENTED.contains(&RuleId::ShellCommand));
        assert!(IMPLEMENTED.contains(&RuleId::IrreversibleWithoutApproval));
        assert!(IMPLEMENTED.contains(&RuleId::BoundaryNotConfigured));
    }
}
