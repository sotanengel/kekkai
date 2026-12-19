//! Rule IDs and diagnostics (design document sections 6.1 and 6.2).
//!
//! Every rule that the design document lists has an ID here, even when its
//! check is not implemented yet, so that IDs stay stable and are never
//! reused.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::manifest::path::FieldPath;
use crate::names;

/// How serious a diagnostic is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// The command fails.
    Error,
    /// Shown, but the command succeeds.
    Warning,
}

impl Severity {
    /// `error` or `warning`, as in JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// A check with a stable ID such as `HARNESS-E008`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleId {
    /// E001: a tool's permissions exceed what the runtime declares.
    ToolPermissionExceedsRuntime,
    /// E002: an irreversible tool has no approval gate.
    IrreversibleWithoutApproval,
    /// E003: a credential scope is too broad.
    CredentialScopeTooBroad,
    /// E004: a destination is not declared as egress.
    UndeclaredEgress,
    /// E005: an egress host is a wildcard.
    EgressWildcard,
    /// E006: a dangerous directory is mounted.
    DangerousMount,
    /// E007: an untrusted reader shares the agent with an external sender.
    UntrustedReaderWithExternalSender,
    /// E008: a required limit is missing or not positive.
    MissingLimit,
    /// E009: a name reference does not resolve.
    BrokenReference,
    /// E010: a credential value is written in the manifest.
    CredentialValueInManifest,
    /// E011: a tool runs through a shell.
    ShellCommand,
    /// E012: a change adds an irreversible effect without approval.
    NewApprovalBypass,
    /// E013: the manifest exceeds its boundary.
    BoundaryExceeded,
    /// E014: a waiver has expired.
    ExpiredWaiver,
    /// W001: a credential is injected as an environment variable.
    CredentialInjectedAsEnv,
    /// W002: a credential is long-lived.
    LongLivedCredential,
    /// W003: the image tag is `latest`.
    LatestImageTag,
    /// W004: `approvals.default` is `none`.
    ApprovalsDisabled,
    /// W005: the workspace is writable and an untrusted tool exists.
    WritableWorkspaceWithUntrustedTool,
    /// W006: the cost limit is extremely high.
    CostLimitTooHigh,
    /// W007: a vault reference cannot be resolved.
    UnresolvedVaultRef,
    /// W008: no boundary is configured.
    BoundaryNotConfigured,
    /// E015: a model credential is passed to a tool.
    ModelCredentialOnTool,
    /// E016: egress targets a private, loopback, or metadata IP.
    PrivateIpEgress,
    /// E017: `gemini-cli` cannot be injected through internal HTTP.
    GeminiPresetUnsupported,
    /// E018: `inject: egress-proxy` has no usable preset.
    EgressProxyPresetInvalid,
    /// E019: the inject listener is published on the host.
    InjectPortPublished,
    /// W009: a credential is unused or misused (network:none tool with API cred).
    UnusedOrMisusedCredential,
    /// W010: DNS resolution is open.
    DnsOpen,
    /// W011: approvals require approvers but none are configured.
    ApproversEmpty,
    /// W012: `per_day_usd` is less than `per_task_usd`.
    DailyLimitBelowTask,
    /// W013: resources are extreme (absurd memory, etc.).
    ExtremeResources,
    /// W014: timeout and `per_task` mismatch.
    TimeoutMismatch,
    /// W015: duplicate egress hosts.
    DuplicateEgress,
    /// W016: cost limit is extremely small.
    CostLimitTooLow,
    /// W017: a tool has neither version nor digest.
    ToolIdentityUnpinned,
    /// W018: traces are explicitly disabled.
    TracesDisabled,
    /// W019: identity is not declared.
    IdentityUndeclared,
    /// W020: Claude Code may call `api.anthropic.com` outside the inject route.
    ClaudeDirectEgressMissing,
    /// W021: `observability` is absent, so traces and audit records are not kept.
    ObservabilityMissing,
    /// W022: approvals are on, but audit records of them are not declared.
    ApprovalAuditMissing,
    /// W023: a hostname CONNECT allow is resolved without the Unbound filter.
    ConnectDnsUnfiltered,
}

impl RuleId {
    /// Every rule, in ID order.
    pub const ALL: &'static [Self] = &[
        Self::ToolPermissionExceedsRuntime,
        Self::IrreversibleWithoutApproval,
        Self::CredentialScopeTooBroad,
        Self::UndeclaredEgress,
        Self::EgressWildcard,
        Self::DangerousMount,
        Self::UntrustedReaderWithExternalSender,
        Self::MissingLimit,
        Self::BrokenReference,
        Self::CredentialValueInManifest,
        Self::ShellCommand,
        Self::NewApprovalBypass,
        Self::BoundaryExceeded,
        Self::ExpiredWaiver,
        Self::ModelCredentialOnTool,
        Self::PrivateIpEgress,
        Self::GeminiPresetUnsupported,
        Self::EgressProxyPresetInvalid,
        Self::InjectPortPublished,
        Self::CredentialInjectedAsEnv,
        Self::LongLivedCredential,
        Self::LatestImageTag,
        Self::ApprovalsDisabled,
        Self::WritableWorkspaceWithUntrustedTool,
        Self::CostLimitTooHigh,
        Self::UnresolvedVaultRef,
        Self::BoundaryNotConfigured,
        Self::UnusedOrMisusedCredential,
        Self::DnsOpen,
        Self::ApproversEmpty,
        Self::DailyLimitBelowTask,
        Self::ExtremeResources,
        Self::TimeoutMismatch,
        Self::DuplicateEgress,
        Self::CostLimitTooLow,
        Self::ToolIdentityUnpinned,
        Self::TracesDisabled,
        Self::IdentityUndeclared,
        Self::ClaudeDirectEgressMissing,
        Self::ObservabilityMissing,
        Self::ApprovalAuditMissing,
        Self::ConnectDnsUnfiltered,
    ];

    /// The ID without the prefix, such as `E008`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ToolPermissionExceedsRuntime => "E001",
            Self::IrreversibleWithoutApproval => "E002",
            Self::CredentialScopeTooBroad => "E003",
            Self::UndeclaredEgress => "E004",
            Self::EgressWildcard => "E005",
            Self::DangerousMount => "E006",
            Self::UntrustedReaderWithExternalSender => "E007",
            Self::MissingLimit => "E008",
            Self::BrokenReference => "E009",
            Self::CredentialValueInManifest => "E010",
            Self::ShellCommand => "E011",
            Self::NewApprovalBypass => "E012",
            Self::BoundaryExceeded => "E013",
            Self::ExpiredWaiver => "E014",
            Self::CredentialInjectedAsEnv => "W001",
            Self::LongLivedCredential => "W002",
            Self::LatestImageTag => "W003",
            Self::ApprovalsDisabled => "W004",
            Self::WritableWorkspaceWithUntrustedTool => "W005",
            Self::CostLimitTooHigh => "W006",
            Self::UnresolvedVaultRef => "W007",
            Self::BoundaryNotConfigured => "W008",
            Self::ModelCredentialOnTool => "E015",
            Self::PrivateIpEgress => "E016",
            Self::GeminiPresetUnsupported => "E017",
            Self::EgressProxyPresetInvalid => "E018",
            Self::InjectPortPublished => "E019",
            Self::UnusedOrMisusedCredential => "W009",
            Self::DnsOpen => "W010",
            Self::ApproversEmpty => "W011",
            Self::DailyLimitBelowTask => "W012",
            Self::ExtremeResources => "W013",
            Self::TimeoutMismatch => "W014",
            Self::DuplicateEgress => "W015",
            Self::CostLimitTooLow => "W016",
            Self::ToolIdentityUnpinned => "W017",
            Self::TracesDisabled => "W018",
            Self::IdentityUndeclared => "W019",
            Self::ClaudeDirectEgressMissing => "W020",
            Self::ObservabilityMissing => "W021",
            Self::ApprovalAuditMissing => "W022",
            Self::ConnectDnsUnfiltered => "W023",
        }
    }

    /// The default severity: `E` rules are errors, `W` rules warnings.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::CredentialInjectedAsEnv
            | Self::LongLivedCredential
            | Self::LatestImageTag
            | Self::ApprovalsDisabled
            | Self::WritableWorkspaceWithUntrustedTool
            | Self::CostLimitTooHigh
            | Self::UnresolvedVaultRef
            | Self::BoundaryNotConfigured
            | Self::UnusedOrMisusedCredential
            | Self::DnsOpen
            | Self::ApproversEmpty
            | Self::DailyLimitBelowTask
            | Self::ExtremeResources
            | Self::TimeoutMismatch
            | Self::DuplicateEgress
            | Self::CostLimitTooLow
            | Self::ToolIdentityUnpinned
            | Self::TracesDisabled
            | Self::IdentityUndeclared
            | Self::ClaudeDirectEgressMissing
            | Self::ObservabilityMissing
            | Self::ApprovalAuditMissing
            | Self::ConnectDnsUnfiltered => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// A one-line Japanese headline.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::ToolPermissionExceedsRuntime => "toolの権限がruntimeの宣言を超えています",
            Self::IrreversibleWithoutApproval => "irreversibleなtoolに承認ゲートがありません",
            Self::CredentialScopeTooBroad => "credentialのスコープが広すぎます",
            Self::UndeclaredEgress => "egressに宣言されていない接続先があります",
            Self::EgressWildcard => "egressのホストがワイルドカードです",
            Self::DangerousMount => "危険なディレクトリをマウントしています",
            Self::UntrustedReaderWithExternalSender => {
                "untrusted入力の読み手と外部送信toolが同居しています"
            }
            Self::MissingLimit => "コストまたは時間の上限が設定されていません",
            Self::BrokenReference => "宣言内の名前参照が解決できません",
            Self::CredentialValueInManifest => "credentialの値が宣言に直接書かれています",
            Self::ShellCommand => "toolがシェル経由で実行されます",
            Self::NewApprovalBypass => "承認なしで実行できる不可逆な作用が追加されます",
            Self::BoundaryExceeded => "宣言がboundaryを超えています",
            Self::ExpiredWaiver => "期限切れのwaiverがあります",
            Self::CredentialInjectedAsEnv => "credentialを環境変数で注入しています",
            Self::LongLivedCredential => "long-livedなcredentialがあります",
            Self::LatestImageTag => "イメージのタグがlatestです",
            Self::ApprovalsDisabled => "承認の既定（approvals.default）がnoneです",
            Self::WritableWorkspaceWithUntrustedTool => {
                "workspaceが書き込み可能でuntrustedなtoolがあります"
            }
            Self::CostLimitTooHigh => "コスト上限が極端に大きい値です",
            Self::UnresolvedVaultRef => "vault-refを解決できません",
            Self::BoundaryNotConfigured => "boundaryが設定されていません",
            Self::ModelCredentialOnTool => "modelのcredentialがtoolに渡されています",
            Self::PrivateIpEgress => {
                "egressがプライベート/ループバック/メタデータIPを参照しています"
            }
            Self::GeminiPresetUnsupported => "gemini-cli は内部HTTPへの注入に対応していません",
            Self::EgressProxyPresetInvalid => "egress-proxy の preset が無い、または使えません",
            Self::InjectPortPublished => "注入用ポートがホストに公開されています",
            Self::UnusedOrMisusedCredential => "credentialが未使用または不適切に使用されています",
            Self::DnsOpen => "DNS解決がopenです",
            Self::ApproversEmpty => "承認が必要ですがapproversが設定されていません",
            Self::DailyLimitBelowTask => "per_day_usdがper_task_usdより小さいです",
            Self::ExtremeResources => "resourcesの値が極端です",
            Self::TimeoutMismatch => "resources.timeoutとlimits.time.per_taskが一致しません",
            Self::DuplicateEgress => "egressに重複したホストがあります",
            Self::CostLimitTooLow => "コスト上限が極端に小さい値です",
            Self::ToolIdentityUnpinned => "toolのversionもdigestもありません",
            Self::TracesDisabled => "トレース出力が無効です",
            Self::IdentityUndeclared => "identityが宣言されていません",
            Self::ClaudeDirectEgressMissing => {
                "Claude Code の直接通信先が egress 許可リストにありません"
            }
            Self::ObservabilityMissing => "observabilityが宣言されていません",
            Self::ApprovalAuditMissing => "承認の記録先が宣言されていません",
            Self::ConnectDnsUnfiltered => "CONNECT の名前解決がフィルタを通りません",
        }
    }

    /// Reads a full ID such as `HARNESS-E005`.
    #[must_use]
    pub fn parse(id: &str) -> Option<Self> {
        let code = id.strip_prefix(names::RULE_ID_PREFIX)?.strip_prefix('-')?;
        Self::ALL.iter().copied().find(|rule| rule.code() == code)
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", names::RULE_ID_PREFIX, self.code())
    }
}

impl Serialize for RuleId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One finding of a rule: ID, severity, place, reason, and fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// The rule.
    pub rule: RuleId,
    /// Error or warning.
    pub severity: Severity,
    /// The field at fault, in the canonical indexed form.
    pub path: FieldPath,
    /// Other fields the finding involves, such as the second tool of a
    /// pair; none for most rules.
    pub related: Vec<FieldPath>,
    /// Why it is a problem, naming the offending value.
    pub message: String,
    /// A concrete rewrite of the manifest.
    pub fix: String,
}

impl Diagnostic {
    /// Creates a diagnostic with the rule's default severity.
    #[must_use]
    pub fn new(
        rule: RuleId,
        path: FieldPath,
        message: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            rule,
            severity: rule.severity(),
            path,
            related: Vec::new(),
            message: message.into(),
            fix: fix.into(),
        }
    }

    /// The same diagnostic, also involving `related` fields.
    #[must_use]
    pub fn with_related(mut self, related: impl IntoIterator<Item = FieldPath>) -> Self {
        self.related.extend(related);
        self
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{Diagnostic, RuleId, Severity};
    use crate::manifest::path::FieldPath;

    #[test]
    fn ids_have_the_harness_prefix() {
        assert_eq!(RuleId::MissingLimit.to_string(), "HARNESS-E008");
        assert_eq!(RuleId::ShellCommand.to_string(), "HARNESS-E011");
        assert_eq!(RuleId::BoundaryNotConfigured.to_string(), "HARNESS-W008");
        assert_eq!(RuleId::ExpiredWaiver.to_string(), "HARNESS-E014");
    }

    #[test]
    fn every_rule_of_the_design_document_has_a_unique_id() {
        let codes: Vec<&str> = RuleId::ALL.iter().map(|rule| rule.code()).collect();
        let expected: Vec<String> = (1..=19)
            .map(|n| format!("E{n:03}"))
            .chain((1..=23).map(|n| format!("W{n:03}")))
            .collect();
        assert_eq!(codes, expected);
        assert_eq!(codes.iter().collect::<HashSet<_>>().len(), codes.len());
    }

    #[test]
    fn severity_follows_the_letter() {
        for rule in RuleId::ALL {
            let expected = if rule.code().starts_with('E') {
                Severity::Error
            } else {
                Severity::Warning
            };
            assert_eq!(rule.severity(), expected, "{rule}");
            assert!(!rule.title().is_empty(), "{rule}");
        }
    }

    #[test]
    fn parse_reads_full_ids_only() {
        for rule in RuleId::ALL {
            assert_eq!(RuleId::parse(&rule.to_string()), Some(*rule));
        }
        for id in [
            "E005",
            "HARNESS-E999",
            "harness-e005",
            "HARNESS-E05",
            "",
            "HARNESS-",
        ] {
            assert_eq!(RuleId::parse(id), None, "{id:?}");
        }
    }

    #[test]
    fn severity_spelling_matches_json_output() {
        assert_eq!(Severity::Error.as_str(), "error");
        assert_eq!(Severity::Warning.as_str(), "warning");
    }

    #[test]
    fn a_diagnostic_can_involve_more_than_one_field() {
        let tools = FieldPath::root().field("tools");
        let plain = Diagnostic::new(
            RuleId::UntrustedReaderWithExternalSender,
            tools.index(0).field("input_trust"),
            "m",
            "f",
        );
        assert!(plain.related.is_empty());
        let paired = plain.with_related([tools.index(1)]);
        assert_eq!(paired.path, tools.index(0).field("input_trust"));
        assert_eq!(paired.related, [tools.index(1)]);
    }
}
