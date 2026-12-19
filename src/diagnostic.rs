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

    /// English meaning of the rule, for generated user docs.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::ToolPermissionExceedsRuntime => {
                "A tool asks for filesystem or network access that the runtime declaration does not grant."
            }
            Self::IrreversibleWithoutApproval => {
                "An irreversible tool can run without a human approval gate."
            }
            Self::CredentialScopeTooBroad => {
                "A credential scope looks administrative, or a tool asks for more scope than it declared it needs."
            }
            Self::UndeclaredEgress => {
                "A model endpoint, tool URL, or other destination is not listed in runtime.network.egress."
            }
            Self::EgressWildcard => {
                "An egress host uses a wildcard. Only an explicit waiver can allow that."
            }
            Self::DangerousMount => {
                "A mount resolves to a dangerous host path such as /, a home directory, .ssh, or a system directory."
            }
            Self::UntrustedReaderWithExternalSender => {
                "An untrusted reader shares the agent with an irreversible network sender that has no approval."
            }
            Self::MissingLimit => "A required cost or time limit is missing or not positive.",
            Self::BrokenReference => {
                "A name in the declaration does not resolve to a declared credential or tool."
            }
            Self::CredentialValueInManifest => {
                "A credential value, not just a reference, is written in the declaration."
            }
            Self::ShellCommand => {
                "A tool command would run through a shell, either as a string or via a shell wrapper."
            }
            Self::NewApprovalBypass => {
                "A plan adds an irreversible effect that can run without approval."
            }
            Self::BoundaryExceeded => {
                "The declaration asks for a capability, condition, or limit outside its boundary."
            }
            Self::ExpiredWaiver => "A waiver is past its expires date.",
            Self::ModelCredentialOnTool => "The model credential is also attached to a tool.",
            Self::PrivateIpEgress => {
                "An egress host is a private, loopback, link-local, or metadata address."
            }
            Self::GeminiPresetUnsupported => {
                "gemini-cli cannot use the internal HTTP inject path in v1."
            }
            Self::EgressProxyPresetInvalid => {
                "inject: egress-proxy is missing a usable preset, or the preset cannot be applied."
            }
            Self::InjectPortPublished => {
                "The generated inject listener would be published on the host."
            }
            Self::CredentialInjectedAsEnv => {
                "A credential is injected as an environment variable, so the agent process can read it."
            }
            Self::LongLivedCredential => "A credential is declared long-lived.",
            Self::LatestImageTag => "The runtime image tag is latest.",
            Self::ApprovalsDisabled => "approvals.default is none, so approval gates are off.",
            Self::WritableWorkspaceWithUntrustedTool => {
                "The workspace is writable and at least one tool is untrusted."
            }
            Self::CostLimitTooHigh => "limits.cost.per_task_usd is above the warning threshold.",
            Self::UnresolvedVaultRef => "A vault-ref credential cannot be resolved at plan time.",
            Self::BoundaryNotConfigured => {
                "No boundary.ref is set, so subset analysis did not run."
            }
            Self::UnusedOrMisusedCredential => {
                "A credential is unused, or attached to a tool that cannot use it."
            }
            Self::DnsOpen => "runtime.network.dns is open.",
            Self::ApproversEmpty => "Approvals are required, but approvals.approvers is empty.",
            Self::DailyLimitBelowTask => {
                "limits.cost.per_day_usd is smaller than limits.cost.per_task_usd."
            }
            Self::ExtremeResources => "CPU, memory, or timeout is far outside a normal range.",
            Self::TimeoutMismatch => "runtime.resources.timeout and limits.time.per_task differ.",
            Self::DuplicateEgress => "The same egress host and port is listed more than once.",
            Self::CostLimitTooLow => {
                "limits.cost.per_task_usd is positive but below the warning floor."
            }
            Self::ToolIdentityUnpinned => "A tool has neither version nor digest.",
            Self::TracesDisabled => "observability.traces.format is none.",
            Self::IdentityUndeclared => "identity is absent.",
            Self::ClaudeDirectEgressMissing => {
                "A claude-code credential is declared, but api.anthropic.com:443 is not in egress."
            }
            Self::ObservabilityMissing => {
                "observability is absent, so traces and audit records are not kept."
            }
            Self::ApprovalAuditMissing => {
                "Approvals are on, but audit records of those approvals are not declared."
            }
            Self::ConnectDnsUnfiltered => {
                "CONNECT name resolution is not going through the Unbound filter."
            }
        }
    }

    /// Common declaration mistakes that trigger the rule.
    #[must_use]
    pub const fn cause(self) -> &'static str {
        match self {
            Self::ToolPermissionExceedsRuntime => {
                "tools[].permissions.filesystem or network is wider than runtime.filesystem or runtime.network.egress."
            }
            Self::IrreversibleWithoutApproval => {
                "permissions.irreversible is true and approval is not required."
            }
            Self::CredentialScopeTooBroad => {
                "scope contains admin, *:*, full-access, or similar, or exceeds tools[].requires_scope."
            }
            Self::UndeclaredEgress => {
                "model.endpoint or tools[].url names a host that is missing from egress, including the port."
            }
            Self::EgressWildcard => "runtime.network.egress[].host is * or starts with *.",
            Self::DangerousMount => {
                "A mount path is /, a home directory, .ssh, .aws, /proc, or a symlink that lands there."
            }
            Self::UntrustedReaderWithExternalSender => {
                "input_trust: untrusted sits next to an irreversible tool with network access and approval: none."
            }
            Self::MissingLimit => {
                "limits, limits.cost.per_task_usd, or limits.time.per_task is omitted, zero, or negative."
            }
            Self::BrokenReference => {
                "model.credential, tools[].credentials[], or egress purpose tool:<name> points at a missing name."
            }
            Self::CredentialValueInManifest => {
                "A known key prefix or a high-entropy secret-like string appears in the YAML."
            }
            Self::ShellCommand => {
                "command is a string, or argv starts with sh -c, bash -c, or a similar wrapper."
            }
            Self::NewApprovalBypass => {
                "The capability diff adds approval-bypass: compared with the last applied state."
            }
            Self::BoundaryExceeded => {
                "A capability is not in boundary allow, is denied, or a condition or limit is broken. A missing or unreadable boundary file also fails here."
            }
            Self::ExpiredWaiver => "waivers[].expires is earlier than today.",
            Self::ModelCredentialOnTool => {
                "tools[].credentials includes the same name as model.credential."
            }
            Self::PrivateIpEgress => {
                "egress[].host is an IP in a special-purpose range, including 169.254.169.254."
            }
            Self::GeminiPresetUnsupported => {
                "A credential uses preset: gemini-cli with inject: egress-proxy."
            }
            Self::EgressProxyPresetInvalid => {
                "preset is omitted, names an unknown preset, or gemini-cli / a custom preset cannot inject."
            }
            Self::InjectPortPublished => "Generated compose publishes the inject port on the host.",
            Self::CredentialInjectedAsEnv => "credentials[].inject is env.",
            Self::LongLivedCredential => "credentials[].lifetime is long-lived.",
            Self::LatestImageTag => "runtime.image ends with :latest or has no pin.",
            Self::ApprovalsDisabled => "approvals.default is none.",
            Self::WritableWorkspaceWithUntrustedTool => {
                "filesystem.workspace.mode is read-write and a tool has input_trust: untrusted."
            }
            Self::CostLimitTooHigh => "per_task_usd is greater than 100.",
            Self::UnresolvedVaultRef => "credentials[].source is vault-ref.",
            Self::BoundaryNotConfigured => "boundary.ref is omitted.",
            Self::UnusedOrMisusedCredential => {
                "A declared credential is never referenced, or a network: none tool holds an API credential."
            }
            Self::DnsOpen => "dns: open is set.",
            Self::ApproversEmpty => {
                "approvals.default is not none and approvers is empty or omitted."
            }
            Self::DailyLimitBelowTask => "per_day_usd is less than per_task_usd.",
            Self::ExtremeResources => {
                "cpu, memory, or timeout is tiny or huge compared with the documented range."
            }
            Self::TimeoutMismatch => "The two duration fields were edited independently.",
            Self::DuplicateEgress => "Two egress entries share host and port.",
            Self::CostLimitTooLow => "per_task_usd is greater than 0 and less than 0.01.",
            Self::ToolIdentityUnpinned => "tools[].version and tools[].digest are both absent.",
            Self::TracesDisabled => "traces.format: none.",
            Self::IdentityUndeclared => "The identity block is omitted.",
            Self::ClaudeDirectEgressMissing => {
                "preset: claude-code is set and egress lacks api.anthropic.com:443."
            }
            Self::ObservabilityMissing => "The observability block is omitted.",
            Self::ApprovalAuditMissing => {
                "Approvals are enabled and observability.audit.include does not contain approvals."
            }
            Self::ConnectDnsUnfiltered => {
                "dns_filter.enabled is false, or CONNECT is not pinned to Unbound."
            }
        }
    }

    /// How to change the declaration so the rule passes.
    #[must_use]
    pub const fn fix(self) -> &'static str {
        match self {
            Self::ToolPermissionExceedsRuntime => {
                "Narrow the tool permissions, or widen the runtime filesystem or egress declaration to match."
            }
            Self::IrreversibleWithoutApproval => "Set approval: required on the irreversible tool.",
            Self::CredentialScopeTooBroad => {
                "Use a narrower scope, and keep tools[].requires_scope within that scope."
            }
            Self::UndeclaredEgress => {
                "Add the host and port to runtime.network.egress with a purpose."
            }
            Self::EgressWildcard => {
                "Replace the wildcard with explicit host names, or add a time-bounded waiver if the organisation allows it."
            }
            Self::DangerousMount => {
                "Mount a project-relative path instead of a host system or credential directory."
            }
            Self::UntrustedReaderWithExternalSender => {
                "Set approval: required on the sender, mark the reader trusted, or split the tools across agents."
            }
            Self::MissingLimit => {
                "Add limits.cost.per_task_usd and limits.time.per_task with positive values."
            }
            Self::BrokenReference => {
                "Declare the missing credential or tool, or correct the spelling."
            }
            Self::CredentialValueInManifest => {
                "Remove the value. Point source at env, file, or vault-ref instead."
            }
            Self::ShellCommand => "Write command as an argv array, and do not wrap it in a shell.",
            Self::NewApprovalBypass => {
                "Require approval on the new irreversible effect, or drop the change."
            }
            Self::BoundaryExceeded => {
                "Narrow the harness so it stays inside the boundary, or ask the boundary owner to change boundary.yaml."
            }
            Self::ExpiredWaiver => {
                "Renew expires, or remove the waiver and fix the underlying finding."
            }
            Self::ModelCredentialOnTool => {
                "Give the tool its own credential. Do not reuse the model key."
            }
            Self::PrivateIpEgress => {
                "Use a public hostname. Do not declare private, loopback, or metadata addresses."
            }
            Self::GeminiPresetUnsupported => "Use inject: env, or drop the gemini-cli preset.",
            Self::EgressProxyPresetInvalid => {
                "Set preset to claude-code, codex, or a proxy_presets name that matches the credential."
            }
            Self::InjectPortPublished => {
                "Keep the inject port on the internal network only. Do not publish it."
            }
            Self::CredentialInjectedAsEnv => {
                "Prefer inject: egress-proxy with a preset when the tool can take a replaced base URL."
            }
            Self::LongLivedCredential => "Use lifetime: session or short-lived with max_ttl.",
            Self::LatestImageTag => "Pin runtime.image to a version tag or digest.",
            Self::ApprovalsDisabled => {
                "Set approvals.default to required-for-irreversible or required-for-all."
            }
            Self::WritableWorkspaceWithUntrustedTool => {
                "Make the workspace read-only, or mark the tool input_trust: trusted if that is accurate."
            }
            Self::CostLimitTooHigh => "Lower limits.cost.per_task_usd to a realistic task budget.",
            Self::UnresolvedVaultRef => {
                "Resolve the secret outside kekkai, or use source: env or file for this version."
            }
            Self::BoundaryNotConfigured => {
                "Add boundary.ref: ./boundary.yaml and keep a boundary file next to the harness."
            }
            Self::UnusedOrMisusedCredential => {
                "Attach the credential to the tool that needs it, or remove the unused declaration."
            }
            Self::DnsOpen => "Set dns: restricted unless the organisation accepts open resolution.",
            Self::ApproversEmpty => "Add at least one entry to approvals.approvers.",
            Self::DailyLimitBelowTask => "Raise per_day_usd so it is at least per_task_usd.",
            Self::ExtremeResources => "Set cpu, memory, and timeout to ordinary task values.",
            Self::TimeoutMismatch => {
                "Set runtime.resources.timeout and limits.time.per_task to the same duration."
            }
            Self::DuplicateEgress => "Keep one egress entry per host and port.",
            Self::CostLimitTooLow => "Raise per_task_usd so a normal task can finish.",
            Self::ToolIdentityUnpinned => "Add tools[].version or tools[].digest.",
            Self::TracesDisabled => "Set traces.format to jsonl or otel if records are required.",
            Self::IdentityUndeclared => "Add identity.agent.",
            Self::ClaudeDirectEgressMissing => {
                "Add egress host api.anthropic.com port 443 with purpose model-api."
            }
            Self::ObservabilityMissing => {
                "Declare observability.traces.format: jsonl and an audit sink with include."
            }
            Self::ApprovalAuditMissing => {
                "Set observability.audit.sink and include approvals in observability.audit.include."
            }
            Self::ConnectDnsUnfiltered => {
                "Leave dns_filter enabled so CONNECT resolution goes through Unbound."
            }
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
            assert!(!rule.meaning().is_empty(), "{rule}");
            assert!(!rule.cause().is_empty(), "{rule}");
            assert!(!rule.fix().is_empty(), "{rule}");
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
