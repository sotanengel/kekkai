//! Single source of truth for declaration keys, types, and descriptions.
//!
//! [`decode`](super::decode) and [`crate::boundary::parse`] take allowed keys
//! from here. JSON Schema generation walks the same tables.

use super::model::{
    Approval, ApprovalDefault, AuditInclude, Backend, CostReport, CredentialSourceKind, Dns,
    FsAccess, Inject, InputTrust, Keyword, LifetimeKind, MountMode, NetworkAccess, OnRollback,
    Persistence, Provider, ToolSourceKind, TraceFormat, UntrustedWrite,
};
use crate::diagnostic::RuleId;

/// Public URL of the harness schema on `main`.
pub const HARNESS_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/harness.schema.json";
/// Public URL of the boundary schema on `main`.
pub const BOUNDARY_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/boundary.schema.json";
/// JSON Schema dialect.
pub const JSON_SCHEMA_DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// One mapping in a declaration file.
pub struct Mapping {
    /// Allowed keys, in declaration order.
    pub keys: &'static [&'static str],
    /// Keys that must be present.
    pub required: &'static [&'static str],
    /// Human description of the mapping.
    pub description: &'static str,
    /// Property schemas.
    pub properties: &'static [Prop],
    /// Conditional required/forbidden keys.
    pub all_of: &'static [Cond],
}

/// One property of a [`Mapping`].
pub struct Prop {
    /// YAML key.
    pub name: &'static str,
    /// Human description.
    pub description: &'static str,
    /// Value shape.
    pub kind: Kind,
    /// Documented default, when the decoder fills one in.
    pub default: Option<DefaultValue>,
}

/// A documented default. Editors may show it; it is not applied by JSON Schema.
#[derive(Clone, Copy)]
pub enum DefaultValue {
    /// String default.
    Str(&'static str),
    /// Boolean default.
    Bool(bool),
    /// Integer default.
    Int(i64),
    /// Empty array.
    EmptyArray,
}

/// Shape of a declaration value.
#[derive(Clone, Copy)]
pub enum Kind {
    /// Exact string.
    Const(&'static str),
    /// YAML string.
    String,
    /// Non-empty YAML string.
    NonEmptyString,
    /// YAML boolean.
    Bool,
    /// YAML integer with optional bounds.
    Integer {
        /// Inclusive minimum.
        minimum: Option<i64>,
        /// Inclusive maximum.
        maximum: Option<i64>,
    },
    /// YAML number.
    Number,
    /// Closed set of strings from a [`Keyword`] enum.
    Enum(EnumId),
    /// Nested mapping.
    Object(&'static Mapping),
    /// Array of one item shape.
    Array(&'static Kind),
    /// Tool command: argv array or a shell string (the string is a later rule).
    Command,
    /// Non-empty argv array.
    Argv,
    /// Waiver rule ID.
    RuleId,
    /// Credential preset: built-in spelling or a custom name.
    Preset,
}

/// Closed enums whose spellings come from [`Keyword::ALL`] or [`RuleId`].
#[derive(Clone, Copy)]
pub enum EnumId {
    /// `model.provider`.
    Provider,
    /// `runtime.backend`.
    Backend,
    /// Workspace / tool filesystem access.
    FsAccess,
    /// Mount mode.
    MountMode,
    /// `runtime.network.dns`.
    Dns,
    /// `tools[].source`.
    ToolSource,
    /// `tools[].permissions.network`.
    NetworkAccess,
    /// `tools[].input_trust`.
    InputTrust,
    /// `tools[].approval`.
    Approval,
    /// `credentials[].source`.
    CredentialSource,
    /// `credentials[].lifetime`.
    Lifetime,
    /// `credentials[].inject` and boundary `credential_inject`.
    Inject,
    /// `approvals.default`.
    ApprovalDefault,
    /// `context.memory.persistence`.
    Persistence,
    /// `context.memory.untrusted_write`.
    UntrustedWrite,
    /// `context.session_state.on_rollback`.
    OnRollback,
    /// `observability.traces.format`.
    TraceFormat,
    /// `observability.audit.include[]`.
    AuditInclude,
    /// `observability.cost.report`.
    CostReport,
}

impl EnumId {
    /// Spellings accepted in the declaration.
    #[must_use]
    pub fn values(self) -> Vec<&'static str> {
        match self {
            Self::Provider => keyword_values::<Provider>(),
            Self::Backend => keyword_values::<Backend>(),
            Self::FsAccess => keyword_values::<FsAccess>(),
            Self::MountMode => keyword_values::<MountMode>(),
            Self::Dns => keyword_values::<Dns>(),
            Self::ToolSource => keyword_values::<ToolSourceKind>(),
            Self::NetworkAccess => keyword_values::<NetworkAccess>(),
            Self::InputTrust => keyword_values::<InputTrust>(),
            Self::Approval => keyword_values::<Approval>(),
            Self::CredentialSource => keyword_values::<CredentialSourceKind>(),
            Self::Lifetime => keyword_values::<LifetimeKind>(),
            Self::Inject => keyword_values::<Inject>(),
            Self::ApprovalDefault => keyword_values::<ApprovalDefault>(),
            Self::Persistence => keyword_values::<Persistence>(),
            Self::UntrustedWrite => keyword_values::<UntrustedWrite>(),
            Self::OnRollback => keyword_values::<OnRollback>(),
            Self::TraceFormat => keyword_values::<TraceFormat>(),
            Self::AuditInclude => keyword_values::<AuditInclude>(),
            Self::CostReport => keyword_values::<CostReport>(),
        }
    }
}

fn keyword_values<K: Keyword>() -> Vec<&'static str> {
    K::ALL.iter().map(|(_, text)| *text).collect()
}

/// Known waiver rule IDs, including the `HARNESS-` prefix.
#[must_use]
pub fn rule_id_values() -> Vec<String> {
    RuleId::ALL.iter().map(ToString::to_string).collect()
}

/// `if`/`then`/`else` over one property.
pub struct Cond {
    /// Property inspected by `if`.
    pub property: &'static str,
    /// Match a single spelling.
    pub equals: Option<&'static str>,
    /// Match any of these spellings. Empty when [`Self::equals`] is set.
    pub one_of: &'static [&'static str],
    /// When true, `if` also requires [`Self::property`] to be present.
    pub require_property: bool,
    /// Keys required when `if` matches.
    pub then_required: &'static [&'static str],
    /// Keys forbidden when `if` matches.
    pub then_forbidden: &'static [&'static str],
    /// Keys required when `if` does not match.
    pub else_required: &'static [&'static str],
    /// Keys forbidden when `if` does not match.
    pub else_forbidden: &'static [&'static str],
}

const fn prop(name: &'static str, description: &'static str, kind: Kind) -> Prop {
    Prop {
        name,
        description,
        kind,
        default: None,
    }
}

const fn prop_default(
    name: &'static str,
    description: &'static str,
    kind: Kind,
    default: DefaultValue,
) -> Prop {
    Prop {
        name,
        description,
        kind,
        default: Some(default),
    }
}

/// `harness.yaml` (`kind: AgentEnvironment`).
pub mod harness {
    use super::{Cond, DefaultValue, EnumId, Kind, Mapping, prop, prop_default};
    use crate::names;

    const STRING: Kind = Kind::String;
    const NONEMPTY: Kind = Kind::NonEmptyString;
    const BOOL: Kind = Kind::Bool;
    const NUMBER: Kind = Kind::Number;
    const PORT: Kind = Kind::Integer {
        minimum: Some(1),
        maximum: Some(65_535),
    };
    const U32: Kind = Kind::Integer {
        minimum: Some(0),
        maximum: Some(4_294_967_295),
    };

    /// Root mapping.
    pub static ROOT: Mapping = Mapping {
        keys: &[
            "apiVersion",
            "kind",
            "metadata",
            "model",
            "runtime",
            "tools",
            "credentials",
            "proxy_presets",
            "approvals",
            "limits",
            "verification",
            "boundary",
            "waivers",
            "observability",
            "context",
            "identity",
            "hooks",
        ],
        required: &["apiVersion", "kind", "metadata", "model", "runtime"],
        description: "Agent environment declaration (`harness.yaml`).",
        properties: &[
            prop(
                "apiVersion",
                "Manifest format version. Only harness/v1 is accepted.",
                Kind::Const(names::API_VERSION),
            ),
            prop(
                "kind",
                "Document kind. Must be AgentEnvironment.",
                Kind::Const(names::MANIFEST_KIND),
            ),
            prop(
                "metadata",
                "Name and description of the environment.",
                Kind::Object(&METADATA),
            ),
            prop(
                "model",
                "Model provider and the credential that reaches it.",
                Kind::Object(&MODEL),
            ),
            prop(
                "runtime",
                "Backend, image, resources, filesystem, and network.",
                Kind::Object(&RUNTIME),
            ),
            prop_default(
                "tools",
                "Tools the agent may call. Empty means no tools.",
                Kind::Array(&Kind::Object(&TOOL)),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "credentials",
                "Named credentials. Values never belong in this file.",
                Kind::Array(&Kind::Object(&CREDENTIAL)),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "proxy_presets",
                "Custom reverse-proxy presets. Built-in presets are not listed here.",
                Kind::Array(&Kind::Object(&PROXY_PRESET)),
                DefaultValue::EmptyArray,
            ),
            prop(
                "approvals",
                "Default approval gate. Omitting the block uses required-for-irreversible.",
                Kind::Object(&APPROVALS),
            ),
            prop(
                "limits",
                "Cost, time, and tool-call limits. Missing required limits are HARNESS-E008, not a schema error.",
                Kind::Object(&LIMITS),
            ),
            prop(
                "verification",
                "Policy tests, injection tests, and the eval hook.",
                Kind::Object(&VERIFICATION),
            ),
            prop(
                "boundary",
                "Path to the organisation boundary file.",
                Kind::Object(&BOUNDARY_REF),
            ),
            prop_default(
                "waivers",
                "Time-bounded exceptions to named rules.",
                Kind::Array(&Kind::Object(&WAIVER)),
                DefaultValue::EmptyArray,
            ),
            prop(
                "observability",
                "Trace, audit, and cost reporting destinations.",
                Kind::Object(&OBSERVABILITY),
            ),
            prop(
                "context",
                "Memory and session-state persistence.",
                Kind::Object(&CONTEXT),
            ),
            prop(
                "identity",
                "Agent principal and optional delegator.",
                Kind::Object(&IDENTITY),
            ),
            prop(
                "hooks",
                "Argv hooks around tool calls.",
                Kind::Object(&HOOKS),
            ),
        ],
        all_of: &[],
    };

    /// `metadata`.
    pub static METADATA: Mapping = Mapping {
        keys: &["name", "description"],
        required: &["name"],
        description: "Environment identity.",
        properties: &[
            prop(
                "name",
                "Identifier: lowercase letters, digits, and hyphens.",
                NONEMPTY,
            ),
            prop_default(
                "description",
                "Human description. ${env:NAME} interpolation is allowed.",
                STRING,
                DefaultValue::Str(""),
            ),
        ],
        all_of: &[],
    };

    /// `model`.
    pub static MODEL: Mapping = Mapping {
        keys: &["provider", "name", "credential", "endpoint"],
        required: &["provider", "name"],
        description: "Model provider settings.",
        properties: &[
            prop(
                "provider",
                "openai, anthropic, local, or custom.",
                Kind::Enum(EnumId::Provider),
            ),
            prop("name", "Model name.", NONEMPTY),
            prop(
                "credential",
                "Name of a credentials[] entry. Required unless provider is local.",
                NONEMPTY,
            ),
            prop(
                "endpoint",
                "Custom provider URL. Allowed only when provider is custom.",
                NONEMPTY,
            ),
        ],
        all_of: &[
            Cond {
                property: "provider",
                equals: Some("local"),
                one_of: &[],
                require_property: true,
                then_required: &[],
                then_forbidden: &[],
                else_required: &["credential"],
                else_forbidden: &[],
            },
            Cond {
                property: "provider",
                equals: Some("custom"),
                one_of: &[],
                require_property: true,
                then_required: &[],
                then_forbidden: &[],
                else_required: &[],
                else_forbidden: &["endpoint"],
            },
        ],
    };

    /// `runtime`.
    pub static RUNTIME: Mapping = Mapping {
        keys: &["backend", "image", "resources", "filesystem", "network"],
        required: &["backend", "image", "resources"],
        description: "Where and how the agent runs.",
        properties: &[
            prop(
                "backend",
                "Apply backend. This version accepts docker only.",
                Kind::Enum(EnumId::Backend),
            ),
            prop("image", "Container image with a tag or digest.", NONEMPTY),
            prop(
                "resources",
                "CPU, memory, and timeout.",
                Kind::Object(&RESOURCES),
            ),
            prop(
                "filesystem",
                "Workspace, extra mounts, and tmp size.",
                Kind::Object(&FILESYSTEM),
            ),
            prop(
                "network",
                "Egress allow-list and DNS settings.",
                Kind::Object(&NETWORK),
            ),
        ],
        all_of: &[],
    };

    /// `runtime.resources`.
    pub static RESOURCES: Mapping = Mapping {
        keys: &["cpu", "memory", "timeout"],
        required: &["timeout"],
        description: "Runtime resource limits.",
        properties: &[
            prop_default(
                "cpu",
                "CPU quota as a quoted decimal string, for example \"1\" or \"0.5\".",
                STRING,
                DefaultValue::Str("1"),
            ),
            prop_default(
                "memory",
                "Memory size with a Ki/Mi/Gi/Ti suffix.",
                STRING,
                DefaultValue::Str("2Gi"),
            ),
            prop("timeout", "Per-task wall clock, for example 30m.", STRING),
        ],
        all_of: &[],
    };

    /// `runtime.filesystem`.
    pub static FILESYSTEM: Mapping = Mapping {
        keys: &["workspace", "mounts", "tmp_size"],
        required: &[],
        description: "Filesystem exposure.",
        properties: &[
            prop("workspace", "Agent work area.", Kind::Object(&WORKSPACE)),
            prop_default(
                "mounts",
                "Extra mounts. Default mode is read-only.",
                Kind::Array(&Kind::Object(&MOUNT)),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "tmp_size",
                "tmpfs size.",
                STRING,
                DefaultValue::Str("512Mi"),
            ),
        ],
        all_of: &[],
    };

    /// `runtime.filesystem.workspace`.
    pub static WORKSPACE: Mapping = Mapping {
        keys: &["path", "mode"],
        required: &[],
        description: "Workspace path and access.",
        properties: &[
            prop_default(
                "path",
                "Path relative to the manifest.",
                NONEMPTY,
                DefaultValue::Str("./workspace"),
            ),
            prop_default(
                "mode",
                "none, read-only, or read-write.",
                Kind::Enum(EnumId::FsAccess),
                DefaultValue::Str("read-write"),
            ),
        ],
        all_of: &[],
    };

    /// One `runtime.filesystem.mounts` entry.
    pub static MOUNT: Mapping = Mapping {
        keys: &["path", "mode"],
        required: &["path"],
        description: "Extra mount.",
        properties: &[
            prop("path", "Path relative to the manifest.", NONEMPTY),
            prop_default(
                "mode",
                "read-only or read-write.",
                Kind::Enum(EnumId::MountMode),
                DefaultValue::Str("read-only"),
            ),
        ],
        all_of: &[],
    };

    /// `runtime.network`.
    pub static NETWORK: Mapping = Mapping {
        keys: &["egress", "dns", "dns_filter"],
        required: &[],
        description: "Network policy. Empty egress means no outside access.",
        properties: &[
            prop_default(
                "egress",
                "Allowed destinations. Each host needs a purpose.",
                Kind::Array(&Kind::Object(&EGRESS)),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "dns",
                "restricted resolves only declared hosts; open warns.",
                Kind::Enum(EnumId::Dns),
                DefaultValue::Str("restricted"),
            ),
            prop(
                "dns_filter",
                "Pinned Unbound filter. Omitted values use the safe defaults.",
                Kind::Object(&DNS_FILTER),
            ),
        ],
        all_of: &[],
    };

    /// `runtime.network.dns_filter`.
    pub static DNS_FILTER: Mapping = Mapping {
        keys: &[
            "enabled",
            "unbound",
            "subnet",
            "unbound_address",
            "proxy_address",
        ],
        required: &[],
        description: "Unbound private-address filter settings.",
        properties: &[
            prop_default(
                "enabled",
                "When false, generated clusters skip Unbound.",
                BOOL,
                DefaultValue::Bool(true),
            ),
            prop_default(
                "unbound",
                "Pinned Debian package version. latest is rejected.",
                NONEMPTY,
                DefaultValue::Str("1.26.3-0+deb13u1"),
            ),
            prop_default(
                "subnet",
                "RFC1918 IPv4 CIDR for Unbound and the proxy.",
                STRING,
                DefaultValue::Str("172.31.210.0/24"),
            ),
            prop_default(
                "unbound_address",
                "Unbound address inside the subnet.",
                STRING,
                DefaultValue::Str("172.31.210.53"),
            ),
            prop_default(
                "proxy_address",
                "egress-proxy address inside the subnet. The only Unbound client.",
                STRING,
                DefaultValue::Str("172.31.210.10"),
            ),
        ],
        all_of: &[],
    };

    /// One egress rule.
    pub static EGRESS: Mapping = Mapping {
        keys: &["host", "port", "purpose"],
        required: &["host", "purpose"],
        description: "One allowed destination.",
        properties: &[
            prop(
                "host",
                "Hostname. A leading *. wildcard is allowed.",
                NONEMPTY,
            ),
            prop_default(
                "port",
                "TCP port. Defaults to 443.",
                PORT,
                DefaultValue::Int(443),
            ),
            prop("purpose", "model-api or tool:<tool-name>.", NONEMPTY),
        ],
        all_of: &[],
    };

    /// One tool.
    pub static TOOL: Mapping = Mapping {
        keys: &[
            "name",
            "source",
            "command",
            "url",
            "permissions",
            "input_trust",
            "credentials",
            "approval",
            "requires_scope",
            "description",
            "version",
            "digest",
        ],
        required: &["name", "source"],
        description: "A tool the agent may call.",
        properties: &[
            prop("name", "Unique tool name.", NONEMPTY),
            prop(
                "source",
                "mcp, local, or http.",
                Kind::Enum(EnumId::ToolSource),
            ),
            prop(
                "command",
                "Argv array, or a shell string. A shell string is HARNESS-E011 after schema.",
                Kind::Command,
            ),
            prop(
                "url",
                "HTTP tool URL. Allowed only when source is http.",
                NONEMPTY,
            ),
            prop(
                "permissions",
                "Filesystem, network, and irreversible flags.",
                Kind::Object(&PERMISSIONS),
            ),
            prop_default(
                "input_trust",
                "Whether tool output is trusted.",
                Kind::Enum(EnumId::InputTrust),
                DefaultValue::Str("untrusted"),
            ),
            prop_default(
                "credentials",
                "Credential names handed to the tool.",
                Kind::Array(&NONEMPTY),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "approval",
                "required or none.",
                Kind::Enum(EnumId::Approval),
                DefaultValue::Str("none"),
            ),
            prop_default(
                "requires_scope",
                "Scopes the tool needs.",
                Kind::Array(&NONEMPTY),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "description",
                "Human description.",
                STRING,
                DefaultValue::Str(""),
            ),
            prop("version", "Pinned tool release.", NONEMPTY),
            prop("digest", "sha256: plus 64 hex digits.", NONEMPTY),
        ],
        all_of: &[Cond {
            property: "source",
            equals: Some("http"),
            one_of: &[],
            require_property: true,
            then_required: &["url"],
            then_forbidden: &["command"],
            else_required: &["command"],
            else_forbidden: &["url"],
        }],
    };

    /// `tools[].permissions`.
    pub static PERMISSIONS: Mapping = Mapping {
        keys: &["filesystem", "network", "irreversible"],
        required: &[],
        description: "Tool permission flags. Defaults stay closed.",
        properties: &[
            prop_default(
                "filesystem",
                "none, read-only, or read-write.",
                Kind::Enum(EnumId::FsAccess),
                DefaultValue::Str("none"),
            ),
            prop_default(
                "network",
                "none or egress-declared.",
                Kind::Enum(EnumId::NetworkAccess),
                DefaultValue::Str("none"),
            ),
            prop_default(
                "irreversible",
                "True when the tool can send, pay, or delete.",
                BOOL,
                DefaultValue::Bool(false),
            ),
        ],
        all_of: &[],
    };

    /// One credential.
    pub static CREDENTIAL: Mapping = Mapping {
        keys: &[
            "name", "source", "env", "path", "ref", "scope", "lifetime", "max_ttl", "inject",
            "preset",
        ],
        required: &["name", "source", "scope"],
        description: "A named credential. The value is never written here.",
        properties: &[
            prop("name", "Unique credential name.", NONEMPTY),
            prop(
                "source",
                "env, file, or vault-ref.",
                Kind::Enum(EnumId::CredentialSource),
            ),
            prop(
                "env",
                "Environment variable. Required when source is env.",
                NONEMPTY,
            ),
            prop("path", "File path. Required when source is file.", NONEMPTY),
            prop(
                "ref",
                "Vault reference. Required when source is vault-ref.",
                NONEMPTY,
            ),
            prop(
                "scope",
                "Declared scope. Static text; interpolation is rejected.",
                NONEMPTY,
            ),
            prop_default(
                "lifetime",
                "session, short-lived, or long-lived.",
                Kind::Enum(EnumId::Lifetime),
                DefaultValue::Str("session"),
            ),
            prop("max_ttl", "Required when lifetime is short-lived.", STRING),
            prop_default(
                "inject",
                "egress-proxy, env, or file.",
                Kind::Enum(EnumId::Inject),
                DefaultValue::Str("egress-proxy"),
            ),
            prop(
                "preset",
                "claude-code, codex, gemini-cli, or a proxy_presets name. Allowed only for inject egress-proxy. Omitting it with egress-proxy is HARNESS-E018.",
                Kind::Preset,
            ),
        ],
        all_of: &[
            Cond {
                property: "source",
                equals: Some("env"),
                one_of: &[],
                require_property: true,
                then_required: &["env"],
                then_forbidden: &["path", "ref"],
                else_required: &[],
                else_forbidden: &[],
            },
            Cond {
                property: "source",
                equals: Some("file"),
                one_of: &[],
                require_property: true,
                then_required: &["path"],
                then_forbidden: &["env", "ref"],
                else_required: &[],
                else_forbidden: &[],
            },
            Cond {
                property: "source",
                equals: Some("vault-ref"),
                one_of: &[],
                require_property: true,
                then_required: &["ref"],
                then_forbidden: &["env", "path"],
                else_required: &[],
                else_forbidden: &[],
            },
            Cond {
                property: "lifetime",
                equals: Some("short-lived"),
                one_of: &[],
                require_property: true,
                then_required: &["max_ttl"],
                then_forbidden: &[],
                else_required: &[],
                else_forbidden: &["max_ttl"],
            },
            Cond {
                property: "inject",
                equals: None,
                one_of: &["env", "file"],
                require_property: true,
                then_required: &[],
                then_forbidden: &["preset"],
                else_required: &[],
                else_forbidden: &[],
            },
        ],
    };

    /// One custom proxy preset.
    pub static PROXY_PRESET: Mapping = Mapping {
        keys: &[
            "name",
            "header",
            "format",
            "upstream",
            "port",
            "path_prefix",
            "base_url_env",
            "placeholder_env",
        ],
        required: &[
            "name",
            "header",
            "format",
            "upstream",
            "port",
            "path_prefix",
            "base_url_env",
            "placeholder_env",
        ],
        description: "Custom credential-injecting reverse proxy.",
        properties: &[
            prop(
                "name",
                "Preset name. Built-in names cannot be redefined.",
                NONEMPTY,
            ),
            prop("header", "Header the proxy overwrites.", NONEMPTY),
            prop(
                "format",
                "Header value template containing {value} once.",
                NONEMPTY,
            ),
            prop(
                "upstream",
                "Fixed upstream host. Wildcards are rejected.",
                NONEMPTY,
            ),
            prop("port", "Upstream port.", PORT),
            prop(
                "path_prefix",
                "Path prefix starting with / and not ending with /.",
                NONEMPTY,
            ),
            prop(
                "base_url_env",
                "Environment variable that receives the local base URL.",
                NONEMPTY,
            ),
            prop(
                "placeholder_env",
                "Environment variable that receives the placeholder.",
                NONEMPTY,
            ),
        ],
        all_of: &[],
    };

    /// `approvals`.
    pub static APPROVALS: Mapping = Mapping {
        keys: &["default", "approvers", "timeout"],
        required: &[],
        description: "Approval defaults.",
        properties: &[
            prop_default(
                "default",
                "required-for-irreversible, required-for-all, or none.",
                Kind::Enum(EnumId::ApprovalDefault),
                DefaultValue::Str("required-for-irreversible"),
            ),
            prop_default(
                "approvers",
                "Approver identifiers.",
                Kind::Array(&NONEMPTY),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "timeout",
                "How long an approval may wait.",
                STRING,
                DefaultValue::Str("24h"),
            ),
        ],
        all_of: &[],
    };

    /// `limits`.
    pub static LIMITS: Mapping = Mapping {
        keys: &["cost", "time", "tool_calls"],
        required: &[],
        description: "Optional at schema level. Plan still requires cost and time via HARNESS-E008.",
        properties: &[
            prop("cost", "USD limits.", Kind::Object(&COST_LIMITS)),
            prop("time", "Time limits.", Kind::Object(&TIME_LIMITS)),
            prop(
                "tool_calls",
                "Tool-call limits.",
                Kind::Object(&TOOL_CALL_LIMITS),
            ),
        ],
        all_of: &[],
    };

    /// `limits.cost`.
    pub static COST_LIMITS: Mapping = Mapping {
        keys: &["per_task_usd", "per_day_usd"],
        required: &[],
        description: "Cost ceilings in USD.",
        properties: &[
            prop("per_task_usd", "Per-task USD ceiling.", NUMBER),
            prop("per_day_usd", "Per-day USD ceiling.", NUMBER),
        ],
        all_of: &[],
    };

    /// `limits.time`.
    pub static TIME_LIMITS: Mapping = Mapping {
        keys: &["per_task"],
        required: &[],
        description: "Time ceilings.",
        properties: &[prop("per_task", "Per-task duration.", STRING)],
        all_of: &[],
    };

    /// `limits.tool_calls`.
    pub static TOOL_CALL_LIMITS: Mapping = Mapping {
        keys: &["per_task"],
        required: &[],
        description: "Tool-call ceilings.",
        properties: &[prop_default(
            "per_task",
            "Maximum tool calls per task.",
            U32,
            DefaultValue::Int(200),
        )],
        all_of: &[],
    };

    /// `verification`.
    pub static VERIFICATION: Mapping = Mapping {
        keys: &["policy_tests", "injection_tests", "eval"],
        required: &[],
        description: "Verification inputs.",
        properties: &[
            prop("policy_tests", "Directory of policy tests.", NONEMPTY),
            prop("injection_tests", "Directory of injection tests.", NONEMPTY),
            prop("eval", "Eval command hook.", Kind::Object(&EVAL)),
        ],
        all_of: &[],
    };

    /// `verification.eval`.
    pub static EVAL: Mapping = Mapping {
        keys: &["command", "required_on_permission_increase"],
        required: &["command"],
        description: "Eval hook. The command must be argv, never a shell string.",
        properties: &[
            prop("command", "Argv array.", Kind::Argv),
            prop_default(
                "required_on_permission_increase",
                "Whether a permission increase requires eval.",
                BOOL,
                DefaultValue::Bool(true),
            ),
        ],
        all_of: &[],
    };

    /// `boundary`.
    pub static BOUNDARY_REF: Mapping = Mapping {
        keys: &["ref"],
        required: &["ref"],
        description: "Boundary file reference.",
        properties: &[prop(
            "ref",
            "Path to boundary.yaml, relative to the manifest.",
            NONEMPTY,
        )],
        all_of: &[],
    };

    /// One waiver.
    pub static WAIVER: Mapping = Mapping {
        keys: &["rule", "path", "reason", "expires", "approved_by"],
        required: &["rule", "path", "reason", "expires", "approved_by"],
        description: "A time-bounded exception.",
        properties: &[
            prop("rule", "Known rule ID such as HARNESS-E005.", Kind::RuleId),
            prop("path", "Field path the waiver applies to.", NONEMPTY),
            prop("reason", "Why the exception is needed.", NONEMPTY),
            prop("expires", "Expiry date YYYY-MM-DD.", NONEMPTY),
            prop("approved_by", "Who approved the exception.", NONEMPTY),
        ],
        all_of: &[],
    };

    /// `observability`.
    pub static OBSERVABILITY: Mapping = Mapping {
        keys: &["traces", "audit", "cost", "enforcement"],
        required: &["traces"],
        description: "Observability destinations. traces is required when the block is present.",
        properties: &[
            prop(
                "traces",
                "Trace format and destination.",
                Kind::Object(&TRACES),
            ),
            prop("audit", "Audit sink.", Kind::Object(&AUDIT)),
            prop("cost", "Cost report granularity.", Kind::Object(&COST)),
            prop(
                "enforcement",
                "Runtime that enforces policy.json.",
                Kind::Object(&ENFORCEMENT),
            ),
        ],
        all_of: &[],
    };

    /// `observability.traces`.
    pub static TRACES: Mapping = Mapping {
        keys: &["format", "endpoint", "host", "retention"],
        required: &["format"],
        description: "Trace export.",
        properties: &[
            prop(
                "format",
                "otel, jsonl, or none.",
                Kind::Enum(EnumId::TraceFormat),
            ),
            prop(
                "endpoint",
                "OTLP endpoint. Required when format is otel.",
                NONEMPTY,
            ),
            prop("host", "Trace host.", NONEMPTY),
            prop("retention", "Retention duration.", STRING),
        ],
        all_of: &[Cond {
            property: "format",
            equals: Some("otel"),
            one_of: &[],
            require_property: true,
            then_required: &["endpoint"],
            then_forbidden: &[],
            else_required: &[],
            else_forbidden: &[],
        }],
    };

    /// `observability.audit`.
    pub static AUDIT: Mapping = Mapping {
        keys: &["sink", "include"],
        required: &["sink"],
        description: "Audit log destination.",
        properties: &[
            prop("sink", "Audit sink path.", NONEMPTY),
            prop_default(
                "include",
                "Event kinds to record.",
                Kind::Array(&Kind::Enum(EnumId::AuditInclude)),
                DefaultValue::EmptyArray,
            ),
        ],
        all_of: &[],
    };

    /// `observability.cost`.
    pub static COST: Mapping = Mapping {
        keys: &["report"],
        required: &["report"],
        description: "Cost reporting.",
        properties: &[prop("report", "per-task.", Kind::Enum(EnumId::CostReport))],
        all_of: &[],
    };

    /// `observability.enforcement`.
    pub static ENFORCEMENT: Mapping = Mapping {
        keys: &["runtime"],
        required: &["runtime"],
        description: "Policy enforcement runtime.",
        properties: &[prop("runtime", "Runtime name.", NONEMPTY)],
        all_of: &[],
    };

    /// `context`.
    pub static CONTEXT: Mapping = Mapping {
        keys: &["memory", "session_state"],
        required: &[],
        description: "Memory and session state.",
        properties: &[
            prop("memory", "Memory persistence.", Kind::Object(&MEMORY)),
            prop(
                "session_state",
                "Session state rollback behaviour.",
                Kind::Object(&SESSION_STATE),
            ),
        ],
        all_of: &[],
    };

    /// `context.memory`.
    pub static MEMORY: Mapping = Mapping {
        keys: &["persistence", "path", "retention", "untrusted_write"],
        required: &[],
        description: "Memory boundary.",
        properties: &[
            prop_default(
                "persistence",
                "none, session, or persistent.",
                Kind::Enum(EnumId::Persistence),
                DefaultValue::Str("session"),
            ),
            prop("path", "Persistent memory path.", NONEMPTY),
            prop(
                "retention",
                "Required when persistence is persistent.",
                STRING,
            ),
            prop_default(
                "untrusted_write",
                "deny or allow.",
                Kind::Enum(EnumId::UntrustedWrite),
                DefaultValue::Str("deny"),
            ),
        ],
        all_of: &[Cond {
            property: "persistence",
            equals: Some("persistent"),
            one_of: &[],
            require_property: true,
            then_required: &["retention"],
            then_forbidden: &[],
            else_required: &[],
            else_forbidden: &[],
        }],
    };

    /// `context.session_state`.
    pub static SESSION_STATE: Mapping = Mapping {
        keys: &["path", "on_rollback"],
        required: &[],
        description: "Session state.",
        properties: &[
            prop("path", "Session state path.", NONEMPTY),
            prop_default(
                "on_rollback",
                "keep, snapshot, or discard.",
                Kind::Enum(EnumId::OnRollback),
                DefaultValue::Str("keep"),
            ),
        ],
        all_of: &[],
    };

    /// `identity`.
    pub static IDENTITY: Mapping = Mapping {
        keys: &["agent", "on_behalf_of"],
        required: &["agent"],
        description: "Agent identity.",
        properties: &[
            prop("agent", "Agent principal.", NONEMPTY),
            prop("on_behalf_of", "Delegating principal.", NONEMPTY),
        ],
        all_of: &[],
    };

    /// `hooks`.
    pub static HOOKS: Mapping = Mapping {
        keys: &["pre_tool_call", "post_tool_call"],
        required: &[],
        description: "Hooks. Commands must be argv arrays.",
        properties: &[
            prop_default(
                "pre_tool_call",
                "Argv commands run before a tool call.",
                Kind::Array(&Kind::Argv),
                DefaultValue::EmptyArray,
            ),
            prop_default(
                "post_tool_call",
                "Argv commands run after a tool call.",
                Kind::Array(&Kind::Argv),
                DefaultValue::EmptyArray,
            ),
        ],
        all_of: &[],
    };
}

/// `boundary.yaml` (`kind: AgentBoundary`).
pub mod boundary {
    use super::{DefaultValue, EnumId, Kind, Mapping, prop, prop_default};
    use crate::names;

    const STRING: Kind = Kind::String;
    const NONEMPTY: Kind = Kind::NonEmptyString;
    const BOOL: Kind = Kind::Bool;
    const NUMBER: Kind = Kind::Number;
    const U32: Kind = Kind::Integer {
        minimum: Some(0),
        maximum: Some(4_294_967_295),
    };

    /// Root mapping.
    pub static ROOT: Mapping = Mapping {
        keys: &[
            "apiVersion",
            "kind",
            "metadata",
            "capabilities",
            "conditions",
            "limits",
            "observability",
            "context",
        ],
        required: &["apiVersion", "kind", "metadata", "capabilities"],
        description: "Organisation or team upper bound (`boundary.yaml`).",
        properties: &[
            prop(
                "apiVersion",
                "Manifest format version. Only harness/v1 is accepted.",
                Kind::Const(names::API_VERSION),
            ),
            prop(
                "kind",
                "Document kind. Must be AgentBoundary.",
                Kind::Const("AgentBoundary"),
            ),
            prop(
                "metadata",
                "Boundary name and owner.",
                Kind::Object(&METADATA),
            ),
            prop(
                "capabilities",
                "Allow and deny capability patterns.",
                Kind::Object(&CAPABILITIES),
            ),
            prop(
                "conditions",
                "Combination conditions.",
                Kind::Object(&CONDITIONS),
            ),
            prop("limits", "Numeric ceilings.", Kind::Object(&LIMITS)),
            prop(
                "observability",
                "Allowed trace formats.",
                Kind::Object(&OBSERVABILITY),
            ),
            prop(
                "context",
                "Memory persistence ceiling.",
                Kind::Object(&CONTEXT),
            ),
        ],
        all_of: &[],
    };

    /// `metadata`.
    pub static METADATA: Mapping = Mapping {
        keys: &["name", "owner"],
        required: &["name", "owner"],
        description: "Boundary identity.",
        properties: &[
            prop("name", "Boundary name.", NONEMPTY),
            prop("owner", "Owner identifier such as team:platform.", NONEMPTY),
        ],
        all_of: &[],
    };

    /// `capabilities`.
    pub static CAPABILITIES: Mapping = Mapping {
        keys: &["allow", "deny"],
        required: &["allow"],
        description: "Capability patterns. Deny wins over allow.",
        properties: &[
            prop("allow", "Permitted patterns.", Kind::Array(&STRING)),
            prop_default(
                "deny",
                "Forbidden patterns.",
                Kind::Array(&STRING),
                DefaultValue::EmptyArray,
            ),
        ],
        all_of: &[],
    };

    /// `conditions`.
    pub static CONDITIONS: Mapping = Mapping {
        keys: &[
            "irreversible_requires_approval",
            "untrusted_reader_with_external_sender_requires_approval",
            "credential_inject",
        ],
        required: &[],
        description: "Conditions that capability strings cannot express.",
        properties: &[
            prop_default(
                "irreversible_requires_approval",
                "Irreversible tools must require approval.",
                BOOL,
                DefaultValue::Bool(true),
            ),
            prop_default(
                "untrusted_reader_with_external_sender_requires_approval",
                "Untrusted reader plus external sender requires approval.",
                BOOL,
                DefaultValue::Bool(true),
            ),
            prop(
                "credential_inject",
                "Allowed inject methods. Omitting the key uses [egress-proxy].",
                Kind::Array(&Kind::Enum(EnumId::Inject)),
            ),
        ],
        all_of: &[],
    };

    /// `limits`.
    pub static LIMITS: Mapping = Mapping {
        keys: &["cost", "time", "tool_calls"],
        required: &[],
        description: "Upper bounds the candidate must not exceed.",
        properties: &[
            prop("cost", "USD ceilings.", Kind::Object(&COST_LIMITS)),
            prop("time", "Time ceilings.", Kind::Object(&TIME_LIMITS)),
            prop(
                "tool_calls",
                "Tool-call ceilings.",
                Kind::Object(&TOOL_CALL_LIMITS),
            ),
        ],
        all_of: &[],
    };

    /// `limits.cost`.
    pub static COST_LIMITS: Mapping = Mapping {
        keys: &["per_task_usd_max", "per_day_usd_max"],
        required: &[],
        description: "USD maxima.",
        properties: &[
            prop("per_task_usd_max", "Maximum per-task USD.", NUMBER),
            prop("per_day_usd_max", "Maximum per-day USD.", NUMBER),
        ],
        all_of: &[],
    };

    /// `limits.time`.
    pub static TIME_LIMITS: Mapping = Mapping {
        keys: &["per_task_max"],
        required: &[],
        description: "Time maxima.",
        properties: &[prop("per_task_max", "Maximum per-task duration.", STRING)],
        all_of: &[],
    };

    /// `limits.tool_calls`.
    pub static TOOL_CALL_LIMITS: Mapping = Mapping {
        keys: &["per_task_max"],
        required: &[],
        description: "Tool-call maxima.",
        properties: &[prop("per_task_max", "Maximum tool calls per task.", U32)],
        all_of: &[],
    };

    /// `observability`.
    pub static OBSERVABILITY: Mapping = Mapping {
        keys: &["traces"],
        required: &["traces"],
        description: "Observability ceilings.",
        properties: &[prop(
            "traces",
            "Allowed trace formats.",
            Kind::Object(&TRACES),
        )],
        all_of: &[],
    };

    /// `observability.traces`.
    pub static TRACES: Mapping = Mapping {
        keys: &["allow_formats"],
        required: &["allow_formats"],
        description: "Allowed observability.traces.format values. Empty means unrestricted.",
        properties: &[prop(
            "allow_formats",
            "Format names. Parse currently keeps them as strings.",
            Kind::Array(&STRING),
        )],
        all_of: &[],
    };

    /// `context`.
    pub static CONTEXT: Mapping = Mapping {
        keys: &["memory"],
        required: &[],
        description: "Context ceilings.",
        properties: &[prop("memory", "Memory ceiling.", Kind::Object(&MEMORY))],
        all_of: &[],
    };

    /// `context.memory`.
    pub static MEMORY: Mapping = Mapping {
        keys: &["max_persistence"],
        required: &[],
        description: "Highest allowed memory persistence.",
        properties: &[prop(
            "max_persistence",
            "none, session, or persistent. Parse currently keeps the string.",
            STRING,
        )],
        all_of: &[],
    };
}

/// Every harness mapping, for tests that keys and properties agree.
pub static HARNESS_MAPPINGS: &[&Mapping] = &[
    &harness::ROOT,
    &harness::METADATA,
    &harness::MODEL,
    &harness::RUNTIME,
    &harness::RESOURCES,
    &harness::FILESYSTEM,
    &harness::WORKSPACE,
    &harness::MOUNT,
    &harness::NETWORK,
    &harness::DNS_FILTER,
    &harness::EGRESS,
    &harness::TOOL,
    &harness::PERMISSIONS,
    &harness::CREDENTIAL,
    &harness::PROXY_PRESET,
    &harness::APPROVALS,
    &harness::LIMITS,
    &harness::COST_LIMITS,
    &harness::TIME_LIMITS,
    &harness::TOOL_CALL_LIMITS,
    &harness::VERIFICATION,
    &harness::EVAL,
    &harness::BOUNDARY_REF,
    &harness::WAIVER,
    &harness::OBSERVABILITY,
    &harness::TRACES,
    &harness::AUDIT,
    &harness::COST,
    &harness::ENFORCEMENT,
    &harness::CONTEXT,
    &harness::MEMORY,
    &harness::SESSION_STATE,
    &harness::IDENTITY,
    &harness::HOOKS,
];

/// Every boundary mapping.
pub static BOUNDARY_MAPPINGS: &[&Mapping] = &[
    &boundary::ROOT,
    &boundary::METADATA,
    &boundary::CAPABILITIES,
    &boundary::CONDITIONS,
    &boundary::LIMITS,
    &boundary::COST_LIMITS,
    &boundary::TIME_LIMITS,
    &boundary::TOOL_CALL_LIMITS,
    &boundary::OBSERVABILITY,
    &boundary::TRACES,
    &boundary::CONTEXT,
    &boundary::MEMORY,
];

#[cfg(test)]
mod tests {
    use super::{BOUNDARY_MAPPINGS, HARNESS_MAPPINGS};

    fn assert_mapping_keys_match_properties(mapping: &super::Mapping) {
        let names: Vec<&str> = mapping.properties.iter().map(|prop| prop.name).collect();
        assert_eq!(mapping.keys, names.as_slice(), "{}", mapping.description);
        for required in mapping.required {
            assert!(
                mapping.keys.contains(required),
                "{} required key {required} is not in keys",
                mapping.description
            );
        }
    }

    #[test]
    fn mapping_keys_match_properties() {
        for mapping in HARNESS_MAPPINGS
            .iter()
            .chain(BOUNDARY_MAPPINGS.iter())
            .copied()
        {
            assert_mapping_keys_match_properties(mapping);
        }
    }
}
