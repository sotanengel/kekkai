//! The typed manifest model (design document section 3.2).
//!
//! Permission-related settings are enums or checked newtypes, never bare
//! strings or booleans. Conditional fields live inside the variant that
//! needs them, so a credential read from the environment always has a
//! variable name and a short-lived credential always has a TTL.
//!
//! Two defects have rule IDs instead of being schema errors: missing limits
//! (`HARNESS-E008`) and a tool command written as a shell string
//! (`HARNESS-E011`). A [`Manifest<Draft>`] can hold them so that every rule
//! can report on the same model. A [`Manifest<Complete>`] cannot, and is
//! what later stages that act on the manifest take.

use std::fmt;
use std::net::Ipv4Addr;

use super::interpolation::{EnvVarName, Text};
use super::path::FieldPath;
use super::values::{ByteSize, Cpus, Date, Duration, Host, Image, Invalid, Name, Port, Url, Usd};
use crate::diagnostic::RuleId;

/// An enum whose values are spelled as fixed words in the manifest.
pub trait Keyword: Copy + Sized + 'static {
    /// Every value with its spelling, in the order of the design document.
    const ALL: &'static [(Self, &'static str)];

    /// The spelling used in the manifest.
    fn as_str(self) -> &'static str;
}

macro_rules! keyword_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $( $(#[$variant_meta:meta])* $variant:ident => $text:literal, )+
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $( $(#[$variant_meta])* $variant, )+
        }

        impl Keyword for $name {
            const ALL: &'static [(Self, &'static str)] = &[ $( (Self::$variant, $text), )+ ];

            fn as_str(self) -> &'static str {
                match self {
                    $( Self::$variant => $text, )+
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

/// Which defects a [`Manifest`] can represent.
pub trait Phase: sealed::Sealed + fmt::Debug + Clone + PartialEq {
    /// How `limits` is held.
    type Limits: fmt::Debug + Clone + PartialEq;
    /// How a local or MCP tool's `command` is held.
    type Command: fmt::Debug + Clone + PartialEq;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Draft {}
    impl Sealed for super::Complete {}
}

/// A manifest that passed the schema but may still break rules that have
/// IDs: `limits` may be missing or partial, and commands may be strings.
#[derive(Debug, Clone, PartialEq)]
pub enum Draft {}

/// A manifest whose required limits are present and whose commands are all
/// argument vectors.
#[derive(Debug, Clone, PartialEq)]
pub enum Complete {}

impl Phase for Draft {
    type Limits = Option<DraftLimits>;
    type Command = CommandSpec;
}

impl Phase for Complete {
    type Limits = Limits;
    type Command = Argv;
}

/// A whole manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest<P: Phase> {
    /// `metadata`.
    pub metadata: Metadata,
    /// `model`.
    pub model: Model,
    /// `runtime`.
    pub runtime: Runtime,
    /// `tools`; empty by default.
    pub tools: Vec<Tool<P>>,
    /// `credentials`; empty by default.
    pub credentials: Vec<Credential>,
    /// `proxy_presets`; empty by default. Built-in presets are not listed here.
    pub proxy_presets: Vec<ProxyPreset>,
    /// `approvals`.
    pub approvals: Approvals,
    /// `limits`.
    pub limits: P::Limits,
    /// `verification`; empty by default.
    pub verification: Verification,
    /// `boundary`; `None` when the manifest has no boundary reference.
    pub boundary: Option<BoundaryRef>,
    /// `waivers`; empty by default.
    pub waivers: Vec<Waiver>,
    /// `observability`; absent means traces are not configured.
    pub observability: Option<Observability>,
    /// `context`; absent means memory is not declared.
    pub context: Option<Context>,
    /// `identity`; absent warns.
    pub identity: Option<Identity>,
    /// `hooks`; absent means no hooks.
    pub hooks: Option<Hooks>,
}

/// `metadata`.
#[derive(Debug, Clone, PartialEq)]
pub struct Metadata {
    /// The environment's identifier.
    pub name: Name,
    /// A human description; empty by default.
    pub description: Text,
}

keyword_enum! {
    /// `model.provider`.
    pub enum Provider {
        /// `openai`.
        OpenAi => "openai",
        /// `anthropic`.
        Anthropic => "anthropic",
        /// `local`.
        Local => "local",
        /// `custom`.
        Custom => "custom",
    }
}

/// `model`.
#[derive(Debug, Clone, PartialEq)]
pub struct Model {
    /// The provider.
    pub provider: Provider,
    /// The model name.
    pub name: Text,
    /// The credential used for the model API. Present unless the provider is
    /// `local`, where it is optional.
    pub credential: Option<Name>,
    /// The endpoint of a `custom` provider. Never present for others.
    pub endpoint: Option<Url>,
}

keyword_enum! {
    /// `runtime.backend`.
    pub enum Backend {
        /// `docker`, the only backend of this version.
        Docker => "docker",
    }
}

/// `runtime`.
#[derive(Debug, Clone, PartialEq)]
pub struct Runtime {
    /// Where the environment is applied.
    pub backend: Backend,
    /// The agent's container image.
    pub image: Image,
    /// `runtime.resources`.
    pub resources: Resources,
    /// `runtime.filesystem`.
    pub filesystem: Filesystem,
    /// `runtime.network`.
    pub network: Network,
}

/// `runtime.resources`.
#[derive(Debug, Clone, PartialEq)]
pub struct Resources {
    /// CPU quota; `"1"` by default.
    pub cpu: Cpus,
    /// Memory limit; `2Gi` by default.
    pub memory: ByteSize,
    /// The time limit of one task. Required.
    pub timeout: Duration,
}

/// `runtime.filesystem`.
#[derive(Debug, Clone, PartialEq)]
pub struct Filesystem {
    /// The agent's work area.
    pub workspace: Workspace,
    /// Extra mounts; none by default.
    pub mounts: Vec<Mount>,
    /// The tmpfs size; `512Mi` by default.
    pub tmp_size: ByteSize,
}

keyword_enum! {
    /// File system access of the workspace or of a tool.
    pub enum FsAccess {
        /// `none`.
        NoAccess => "none",
        /// `read-only`.
        ReadOnly => "read-only",
        /// `read-write`.
        ReadWrite => "read-write",
    }
}

/// `runtime.filesystem.workspace`.
#[derive(Debug, Clone, PartialEq)]
pub struct Workspace {
    /// Path relative to the manifest; `./workspace` by default.
    pub path: Text,
    /// Access; `read-write` by default.
    pub mode: FsAccess,
}

keyword_enum! {
    /// `runtime.filesystem.mounts[].mode`.
    pub enum MountMode {
        /// `read-only`, the default.
        ReadOnly => "read-only",
        /// `read-write`.
        ReadWrite => "read-write",
    }
}

/// One of `runtime.filesystem.mounts`.
#[derive(Debug, Clone, PartialEq)]
pub struct Mount {
    /// Path relative to the manifest.
    pub path: Text,
    /// Access; `read-only` by default.
    pub mode: MountMode,
}

keyword_enum! {
    /// `runtime.network.dns`.
    pub enum Dns {
        /// `restricted`, the default: only declared egress hosts resolve.
        Restricted => "restricted",
        /// `open`.
        Open => "open",
    }
}

/// An IPv4 network. The address is the network address, with host bits clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    address: Ipv4Addr,
    prefix_len: u8,
}

impl Ipv4Cidr {
    /// Builds a prefix that the caller has already checked.
    pub(crate) const fn from_parts(address: Ipv4Addr, prefix_len: u8) -> Self {
        Self {
            address,
            prefix_len,
        }
    }

    /// First address of the prefix.
    #[must_use]
    pub(crate) const fn network(self) -> Ipv4Addr {
        self.address
    }

    /// Address Docker reserves as the gateway (`network + 1`).
    #[must_use]
    pub(crate) fn gateway(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.address).saturating_add(1))
    }

    /// Last address of the prefix.
    #[must_use]
    pub(crate) fn broadcast(self) -> Ipv4Addr {
        let mask = ipv4_prefix_mask(self.prefix_len);
        Ipv4Addr::from(u32::from(self.address) | !mask)
    }

    /// True when `address` is inside this prefix, including the network address.
    #[must_use]
    pub(crate) fn contains(self, address: Ipv4Addr) -> bool {
        let mask = ipv4_prefix_mask(self.prefix_len);
        u32::from(address) & mask == u32::from(self.address)
    }

    /// True when the whole prefix sits inside RFC 1918 space.
    #[must_use]
    pub(crate) fn is_rfc1918(self) -> bool {
        const BLOCKS: &[(Ipv4Addr, u8)] = &[
            (Ipv4Addr::new(10, 0, 0, 0), 8),
            (Ipv4Addr::new(172, 16, 0, 0), 12),
            (Ipv4Addr::new(192, 168, 0, 0), 16),
        ];
        BLOCKS.iter().any(|(network, prefix)| {
            self.prefix_len >= *prefix
                && u32::from(self.address) & ipv4_prefix_mask(*prefix) == u32::from(*network)
        })
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix_len)
    }
}

/// Mask with the high `prefix` bits set. Prefixes outside 1..=32 yield 0.
const fn ipv4_prefix_mask(prefix: u8) -> u32 {
    if prefix > 0 && prefix <= 32 {
        u32::MAX << (32 - prefix)
    } else {
        0
    }
}

/// `runtime.network.dns_filter`. Omitted declarations use the pinned default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsFilter {
    /// When false, generated clusters do not resolve through Unbound.
    pub enabled: bool,
    /// Debian package version installed in the generated image.
    pub unbound_package: String,
    /// Internal bridge that holds Unbound and egress-proxy.
    pub subnet: Ipv4Cidr,
    /// Unbound's address on [`Self::subnet`].
    pub unbound_address: Ipv4Addr,
    /// egress-proxy's address on [`Self::subnet`]. The only Unbound client.
    pub proxy_address: Ipv4Addr,
}

impl DnsFilter {
    /// Pinned Unbound on Debian trixie. Not `latest`.
    ///
    /// Bookworm's 1.17.1 does not elide SVCB/HTTPS private hints; that fix
    /// is in Unbound 1.25.0. trixie-security publishes this package.
    /// <https://packages.debian.org/trixie/unbound>
    pub const DEFAULT_PACKAGE: &'static str = "1.26.3-0+deb13u1";

    /// Filter on, package pinned, subnet `172.31.210.0/24`.
    #[must_use]
    pub fn pinned_default() -> Self {
        Self {
            enabled: true,
            unbound_package: Self::DEFAULT_PACKAGE.to_owned(),
            subnet: Ipv4Cidr::from_parts(Ipv4Addr::new(172, 31, 210, 0), 24),
            unbound_address: Ipv4Addr::new(172, 31, 210, 53),
            proxy_address: Ipv4Addr::new(172, 31, 210, 10),
        }
    }
}

/// `runtime.network`.
#[derive(Debug, Clone, PartialEq)]
pub struct Network {
    /// Allowed destinations; none by default, meaning no outside access.
    pub egress: Vec<Egress>,
    /// Name resolution.
    pub dns: Dns,
    /// Resolver that strips special-purpose answers before CONNECT.
    pub dns_filter: DnsFilter,
}

/// Why an egress destination is allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purpose {
    /// `model-api`.
    ModelApi,
    /// `tool:<name>`.
    Tool(Name),
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModelApi => f.write_str("model-api"),
            Self::Tool(name) => write!(f, "tool:{name}"),
        }
    }
}

/// One of `runtime.network.egress`.
#[derive(Debug, Clone, PartialEq)]
pub struct Egress {
    /// The destination host.
    pub host: Host,
    /// The destination port; 443 by default.
    pub port: Port,
    /// Why the destination is needed.
    pub purpose: Purpose,
}

/// A command as an argument vector: a program and its arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct Argv {
    /// The program; never empty.
    pub program: Text,
    /// The arguments, passed without a shell.
    pub args: Vec<Text>,
}

/// A tool command as written in a [`Draft`] manifest.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandSpec {
    /// An argument vector, as required.
    Argv(Argv),
    /// A single string, which would run through a shell (`HARNESS-E011`).
    Shell(Text),
}

/// How a tool is reached, with the fields its `source` requires.
#[derive(Debug, Clone, PartialEq)]
pub enum ToolSource<C> {
    /// `source: mcp` with its `command`.
    Mcp {
        /// The command that starts the MCP server.
        command: C,
    },
    /// `source: local` with its `command`.
    Local {
        /// The command that runs the tool.
        command: C,
    },
    /// `source: http` with its `url`.
    Http {
        /// The endpoint.
        url: Url,
    },
}

keyword_enum! {
    /// The `source` spelling of a [`ToolSource`].
    pub enum ToolSourceKind {
        /// `mcp`.
        Mcp => "mcp",
        /// `local`.
        Local => "local",
        /// `http`.
        Http => "http",
    }
}

impl<C> ToolSource<C> {
    /// The `source` value.
    #[must_use]
    pub fn kind(&self) -> ToolSourceKind {
        match self {
            Self::Mcp { .. } => ToolSourceKind::Mcp,
            Self::Local { .. } => ToolSourceKind::Local,
            Self::Http { .. } => ToolSourceKind::Http,
        }
    }
}

keyword_enum! {
    /// `tools[].permissions.network`.
    pub enum NetworkAccess {
        /// `none`, the default.
        NoNetwork => "none",
        /// `egress-declared`.
        EgressDeclared => "egress-declared",
    }
}

/// `tools[].permissions.irreversible`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reversibility {
    /// `false`, the default.
    Reversible,
    /// `true`: deletes, pays, or sends outside.
    Irreversible,
}

/// `tools[].permissions`.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolPermissions {
    /// File system access; `none` by default.
    pub filesystem: FsAccess,
    /// Network access; `none` by default.
    pub network: NetworkAccess,
    /// Whether effects can be undone; reversible by default.
    pub irreversible: Reversibility,
}

keyword_enum! {
    /// `tools[].input_trust`.
    pub enum InputTrust {
        /// `trusted`.
        Trusted => "trusted",
        /// `untrusted`, the default.
        Untrusted => "untrusted",
    }
}

keyword_enum! {
    /// `tools[].approval`.
    pub enum Approval {
        /// `required`.
        Required => "required",
        /// `none`, the default.
        NotRequired => "none",
    }
}

/// A credential scope. Free text, but static so that rules can inspect it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope(pub String);

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One of `tools`.
#[derive(Debug, Clone, PartialEq)]
pub struct Tool<P: Phase> {
    /// Unique name.
    pub name: Name,
    /// `source` with `command` or `url`.
    pub source: ToolSource<P::Command>,
    /// `permissions`.
    pub permissions: ToolPermissions,
    /// Trust in what the tool reads; `untrusted` by default.
    pub input_trust: InputTrust,
    /// Names of the credentials handed to the tool; none by default.
    pub credentials: Vec<Name>,
    /// Whether a person approves each call; `none` by default.
    pub approval: Approval,
    /// Scopes the tool needs; none by default.
    pub requires_scope: Vec<Scope>,
    /// A human description; empty by default.
    pub description: Text,
    /// Pinned release of the tool binary. Absent when unset.
    pub version: Option<Text>,
    /// Pinned digest (`sha256:` + 64 hex digits). Absent when unset.
    pub digest: Option<Text>,
}

/// Where a credential's value comes from, with the field that locates it.
#[derive(Debug, Clone, PartialEq)]
pub enum CredentialSource {
    /// `source: env` with `env`.
    Env {
        /// The variable that holds the value.
        var: EnvVarName,
    },
    /// `source: file` with `path`.
    File {
        /// The file that holds the value.
        path: Text,
    },
    /// `source: vault-ref` with `ref`.
    VaultRef {
        /// The reference string.
        reference: Text,
    },
}

keyword_enum! {
    /// The `source` spelling of a [`CredentialSource`].
    pub enum CredentialSourceKind {
        /// `env`.
        Env => "env",
        /// `file`.
        File => "file",
        /// `vault-ref`.
        VaultRef => "vault-ref",
    }
}

keyword_enum! {
    /// The `lifetime` spelling of a [`Lifetime`].
    pub enum LifetimeKind {
        /// `session`.
        Session => "session",
        /// `short-lived`.
        ShortLived => "short-lived",
        /// `long-lived`.
        LongLived => "long-lived",
    }
}

/// `credentials[].lifetime`, with the TTL a short-lived credential needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// `session`, the default.
    Session,
    /// `short-lived` with `max_ttl`.
    ShortLived {
        /// The longest time a token may live.
        max_ttl: Duration,
    },
    /// `long-lived`.
    LongLived,
}

keyword_enum! {
    /// `credentials[].inject`.
    pub enum Inject {
        /// `egress-proxy`, the default.
        EgressProxy => "egress-proxy",
        /// `env`.
        Env => "env",
        /// `file`.
        File => "file",
    }
}

/// One of `credentials`.
#[derive(Debug, Clone, PartialEq)]
pub struct Credential {
    /// Unique name.
    pub name: Name,
    /// Where the value comes from.
    pub source: CredentialSource,
    /// The declared scope.
    pub scope: Scope,
    /// How long the value lives.
    pub lifetime: Lifetime,
    /// How the value reaches its user.
    pub inject: Inject,
    /// Which proxy preset injects this credential. Required by rule
    /// `HARNESS-E018` when `inject` is `egress-proxy`. Absent otherwise.
    pub preset: Option<PresetName>,
}

/// A built-in preset or a name declared under `proxy_presets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetName {
    /// Claude Code: `ANTHROPIC_BASE_URL` and `x-api-key`.
    ClaudeCode,
    /// Codex: agent-home `config.toml` and `Authorization: Bearer`.
    Codex,
    /// Gemini CLI. Plan rejects this; internal HTTP is not generated.
    GeminiCli,
    /// A name from `proxy_presets`.
    Custom(Name),
}

impl PresetName {
    /// Parses a preset name. Unknown spellings are custom names.
    ///
    /// # Errors
    ///
    /// Returns why `raw` is not a built-in spelling or a [`Name`].
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        match raw {
            "claude-code" => Ok(Self::ClaudeCode),
            "codex" => Ok(Self::Codex),
            "gemini-cli" => Ok(Self::GeminiCli),
            other => Name::parse(other).map(Self::Custom),
        }
    }

    /// The spelling used in the manifest.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::GeminiCli => "gemini-cli",
            Self::Custom(name) => name.as_str(),
        }
    }

    /// `true` for `claude-code`, `codex`, and `gemini-cli`.
    #[must_use]
    pub fn is_builtin(&self) -> bool {
        !matches!(self, Self::Custom(_))
    }
}

impl fmt::Display for PresetName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `format` of a custom proxy preset: literal text around a single `{value}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderFormat {
    prefix: String,
    suffix: String,
}

impl HeaderFormat {
    /// Checks that `raw` contains `{value}` once and no YAML- or
    /// substitution-sensitive characters.
    ///
    /// # Errors
    ///
    /// Returns why `raw` cannot be used as a header value template.
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let Some((prefix, suffix)) = raw.split_once("{value}") else {
            return Err(Invalid {
                reason: format!("format \"{raw}\" に {{value}} がありません。"),
                fix: "format: \"{{value}}\" または format: \"Bearer {{value}}\" のように書いてください。"
                    .to_owned(),
            });
        };
        if suffix.contains("{value}") {
            return Err(Invalid {
                reason: format!("format \"{raw}\" に {{value}} が複数あります。"),
                fix: "format の中の {{value}} は1つだけにしてください。".to_owned(),
            });
        }
        if !header_format_literal_ok(prefix) || !header_format_literal_ok(suffix) {
            return Err(Invalid {
                reason: format!(
                    "format \"{raw}\" に使えない文字があります。改行、引用符、% は書けません。"
                ),
                fix: "format: \"Bearer {{value}}\" のように、{{value}} の前後は表示できる文字だけにしてください。"
                    .to_owned(),
            });
        }
        Ok(Self {
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
        })
    }

    /// The text before `{value}`.
    #[must_use]
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    /// The text after `{value}`.
    #[must_use]
    pub fn suffix(&self) -> &str {
        &self.suffix
    }

    /// A format whose pieces are already checked. Built-in presets only.
    #[must_use]
    pub(crate) fn from_parts(prefix: &str, suffix: &str) -> Self {
        Self {
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
        }
    }
}

fn header_format_literal_ok(text: &str) -> bool {
    text.chars().all(|c| {
        c.is_ascii() && !c.is_ascii_control() && !matches!(c, '"' | '\'' | '%' | '\\' | '{' | '}')
    })
}

/// A user-declared inject preset. Every field is required; there is no default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyPreset {
    /// Unique name. Must not be a built-in preset name.
    pub name: Name,
    /// Header the proxy sets, such as `x-api-key`.
    pub header: String,
    /// How the credential value is written into that header.
    pub format: HeaderFormat,
    /// Fixed upstream host. Not taken from the request.
    pub upstream: Host,
    /// Fixed upstream port.
    pub port: Port,
    /// Path prefix on the inject listener, such as `/my-api`.
    pub path_prefix: String,
    /// Agent environment variable that receives the internal base URL.
    pub base_url_env: EnvVarName,
    /// Agent environment variable that receives the placeholder key.
    pub placeholder_env: EnvVarName,
}

/// Path prefixes owned by built-in presets. Custom presets must not use them.
pub const BUILTIN_PATH_PREFIXES: &[&str] = &["/anthropic", "/openai"];

/// Checks a custom preset path prefix.
///
/// # Errors
///
/// Returns why `raw` is not a single absolute prefix.
pub fn parse_path_prefix(raw: &str) -> Result<String, Invalid> {
    let ok = raw.starts_with('/')
        && raw.len() > 1
        && !raw.ends_with('/')
        && !raw.contains("//")
        && raw
            .split('/')
            .skip(1)
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'));
    if ok {
        return Ok(raw.to_owned());
    }
    Err(Invalid {
        reason: format!(
            "path_prefix \"{raw}\" は使えません。先頭が / のパスで、末尾の / や .. は書けません。"
        ),
        fix: "path_prefix: /my-api のように書いてください。".to_owned(),
    })
}

/// Whether two inject prefixes would capture each other's requests.
#[must_use]
pub fn path_prefixes_overlap(left: &str, right: &str) -> bool {
    let left = format!("{left}/");
    let right = format!("{right}/");
    left.starts_with(&right) || right.starts_with(&left)
}

/// Checks a header name written in a custom preset.
///
/// # Errors
///
/// Returns why `raw` is not a header name.
pub fn parse_header_name(raw: &str) -> Result<String, Invalid> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
    if ok {
        return Ok(raw.to_ascii_lowercase());
    }
    Err(Invalid {
        reason: format!("header \"{raw}\" はヘッダ名ではありません。"),
        fix: "header: x-api-key のように、英数字とハイフンで書いてください。".to_owned(),
    })
}

keyword_enum! {
    /// `approvals.default`.
    pub enum ApprovalDefault {
        /// `required-for-irreversible`, the default.
        RequiredForIrreversible => "required-for-irreversible",
        /// `required-for-all`.
        RequiredForAll => "required-for-all",
        /// `none`.
        Disabled => "none",
    }
}

/// `approvals`.
#[derive(Debug, Clone, PartialEq)]
pub struct Approvals {
    /// The default gate.
    pub default: ApprovalDefault,
    /// Approver identifiers; none by default.
    pub approvers: Vec<Text>,
    /// How long an approval may wait; `24h` by default.
    pub timeout: Duration,
}

/// `limits` as written, before rule `HARNESS-E008` is applied.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftLimits {
    /// `limits.cost`.
    pub cost: DraftCostLimits,
    /// `limits.time`.
    pub time: DraftTimeLimits,
    /// `limits.tool_calls`.
    pub tool_calls: ToolCallLimits,
}

/// `limits.cost` as written.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftCostLimits {
    /// Required by rule `HARNESS-E008`.
    pub per_task_usd: Option<Usd>,
    /// Optional.
    pub per_day_usd: Option<Usd>,
}

/// `limits.time` as written.
#[derive(Debug, Clone, PartialEq)]
pub struct DraftTimeLimits {
    /// Required by rule `HARNESS-E008`.
    pub per_task: Option<Duration>,
}

/// `limits.tool_calls`.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolCallLimits {
    /// Calls per task; 200 by default.
    pub per_task: u32,
}

/// `limits` with the required values present.
#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    /// `limits.cost`.
    pub cost: CostLimits,
    /// `limits.time`.
    pub time: TimeLimits,
    /// `limits.tool_calls`.
    pub tool_calls: ToolCallLimits,
}

/// `limits.cost` with the per-task limit present.
#[derive(Debug, Clone, PartialEq)]
pub struct CostLimits {
    /// Cost limit of one task.
    pub per_task_usd: Usd,
    /// Cost limit of one day.
    pub per_day_usd: Option<Usd>,
}

/// `limits.time` with the per-task limit present.
#[derive(Debug, Clone, PartialEq)]
pub struct TimeLimits {
    /// Time limit of one task.
    pub per_task: Duration,
}

/// `verification`.
#[derive(Debug, Clone, PartialEq)]
pub struct Verification {
    /// Directory of policy unit tests.
    pub policy_tests: Option<Text>,
    /// Directory of injection tests.
    pub injection_tests: Option<Text>,
    /// The eval hook.
    pub eval: Option<Eval>,
}

/// `verification.eval`.
#[derive(Debug, Clone, PartialEq)]
pub struct Eval {
    /// The command that runs the evaluation.
    pub command: Argv,
    /// Whether a plan that adds permissions needs a passing eval; `true` by
    /// default.
    pub required_on_permission_increase: bool,
}

/// `boundary`.
#[derive(Debug, Clone, PartialEq)]
pub struct BoundaryRef {
    /// Path of the boundary file, relative to the manifest.
    pub reference: Text,
}

/// One of `waivers`.
#[derive(Debug, Clone, PartialEq)]
pub struct Waiver {
    /// The rule being waived.
    pub rule: RuleId,
    /// The field the waiver applies to.
    pub path: FieldPath,
    /// Why the rule is waived.
    pub reason: String,
    /// The last day the waiver applies.
    pub expires: Date,
    /// Who approved it.
    pub approved_by: String,
}

impl Manifest<Draft> {
    /// The same manifest as [`Complete`], or `None` while `limits` lacks a
    /// required value or a command is a shell string.
    ///
    /// This only removes the representable defects. It does not run the
    /// rules; callers that act on the manifest must also require that the
    /// rules reported no errors.
    #[must_use]
    pub fn to_complete(&self) -> Option<Manifest<Complete>> {
        let limits = self.limits.as_ref()?;
        let limits = Limits {
            cost: CostLimits {
                per_task_usd: limits.cost.per_task_usd?,
                per_day_usd: limits.cost.per_day_usd,
            },
            time: TimeLimits {
                per_task: limits.time.per_task?,
            },
            tool_calls: limits.tool_calls.clone(),
        };
        let tools = self
            .tools
            .iter()
            .map(Tool::to_complete)
            .collect::<Option<Vec<_>>>()?;
        Some(Manifest {
            metadata: self.metadata.clone(),
            model: self.model.clone(),
            runtime: self.runtime.clone(),
            tools,
            credentials: self.credentials.clone(),
            proxy_presets: self.proxy_presets.clone(),
            approvals: self.approvals.clone(),
            limits,
            verification: self.verification.clone(),
            boundary: self.boundary.clone(),
            waivers: self.waivers.clone(),
            observability: self.observability.clone(),
            context: self.context.clone(),
            identity: self.identity.clone(),
            hooks: self.hooks.clone(),
        })
    }
}

keyword_enum! {
    /// `context.memory.persistence`.
    pub enum Persistence {
        /// Nothing is kept.
        None => "none",
        /// Kept for the session, then dropped.
        Session => "session",
        /// Kept across sessions. Requires `retention`.
        Persistent => "persistent",
    }
}

keyword_enum! {
    /// `context.memory.untrusted_write`.
    pub enum UntrustedWrite {
        /// Untrusted input must not be written into memory.
        Deny => "deny",
        /// Untrusted input may be written. Checked like E007.
        Allow => "allow",
    }
}

keyword_enum! {
    /// `context.session_state.on_rollback`.
    pub enum OnRollback {
        /// Leave workspace and memory as they are.
        Keep => "keep",
        /// A runtime may snapshot them. kekkai does not snapshot.
        Snapshot => "snapshot",
        /// A runtime may discard them. kekkai does not delete user data.
        Discard => "discard",
    }
}

/// Persistence and rollback declarations. No memory implementation.
#[derive(Debug, Clone, PartialEq)]
pub struct Context {
    /// Memory boundary.
    pub memory: MemoryBoundary,
    /// Session state boundary.
    pub session_state: SessionState,
}

/// `context.memory`.
#[derive(Debug, Clone, PartialEq)]
pub struct MemoryBoundary {
    /// How long memory lives.
    pub persistence: Persistence,
    /// Where persistent memory is stored.
    pub path: Option<Text>,
    /// Required when persistence is `persistent`.
    pub retention: Option<crate::manifest::values::Duration>,
    /// Whether untrusted input may be written.
    pub untrusted_write: UntrustedWrite,
}

/// `context.session_state`.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionState {
    /// State directory.
    pub path: Option<Text>,
    /// What a runtime should do with workspace and memory on rollback.
    pub on_rollback: OnRollback,
}

/// Who the agent acts as.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    /// Agent principal.
    pub agent: Text,
    /// Delegating principal. Absent when unset.
    pub on_behalf_of: Option<Text>,
}

/// Hook command lists. kekkai checks them; it does not run them.
#[derive(Debug, Clone, PartialEq)]
pub struct Hooks {
    /// Commands run before a tool call. Non-zero exit means deny.
    pub pre_tool_call: Vec<Argv>,
    /// Commands run after a tool call.
    pub post_tool_call: Vec<Argv>,
}

keyword_enum! {
    /// `observability.traces.format`.
    pub enum TraceFormat {
        /// OpenTelemetry. Emits OTLP environment variables only.
        Otel => "otel",
        /// Newline-delimited JSON. No exporter endpoint is required.
        Jsonl => "jsonl",
        /// Traces off. Warns, and a boundary may forbid it.
        None => "none",
    }
}

keyword_enum! {
    /// One value of `observability.audit.include`.
    pub enum AuditInclude {
        /// Approval decisions.
        Approvals => "approvals",
        /// Tool calls.
        ToolCalls => "tool-calls",
        /// Egress denials.
        EgressDenied => "egress-denied",
    }
}

keyword_enum! {
    /// `observability.cost.report`.
    pub enum CostReport {
        /// One figure per task, for limit enforcement checks.
        PerTask => "per-task",
    }
}

/// Where traces, audit records, and cost figures are declared to go.
/// kekkai does not run a tracing backend.
#[derive(Debug, Clone, PartialEq)]
pub struct Observability {
    /// Trace export declaration.
    pub traces: Traces,
    /// Audit sink. Absent when unset.
    pub audit: Option<Audit>,
    /// Cost report granularity. Absent when unset.
    pub cost: Option<Cost>,
    /// Name of the runtime that enforces `policy.json`. Absent when unset.
    pub enforcement_runtime: Option<Text>,
}

/// `observability.traces`.
#[derive(Debug, Clone, PartialEq)]
pub struct Traces {
    /// `otel`, `jsonl`, or `none`.
    pub format: TraceFormat,
    /// Exporter URL or `${env:NAME}`. Required for `otel`.
    pub endpoint: Option<Text>,
    /// Host that `endpoint` reaches, when the URL is not literal.
    pub host: Option<Text>,
    /// How long traces are kept.
    pub retention: Option<crate::manifest::values::Duration>,
}

/// `observability.audit`.
#[derive(Debug, Clone, PartialEq)]
pub struct Audit {
    /// Directory that receives the records.
    pub sink: Text,
    /// Which events to record.
    pub include: Vec<AuditInclude>,
}

/// `observability.cost`.
#[derive(Debug, Clone, PartialEq)]
pub struct Cost {
    /// Report granularity.
    pub report: CostReport,
}

impl Tool<Draft> {
    fn to_complete(&self) -> Option<Tool<Complete>> {
        let argv = |command: &CommandSpec| match command {
            CommandSpec::Argv(argv) => Some(argv.clone()),
            CommandSpec::Shell(_) => None,
        };
        let source = match &self.source {
            ToolSource::Mcp { command } => ToolSource::Mcp {
                command: argv(command)?,
            },
            ToolSource::Local { command } => ToolSource::Local {
                command: argv(command)?,
            },
            ToolSource::Http { url } => ToolSource::Http { url: url.clone() },
        };
        Some(Tool {
            name: self.name.clone(),
            source,
            permissions: self.permissions.clone(),
            input_trust: self.input_trust,
            credentials: self.credentials.clone(),
            approval: self.approval,
            requires_scope: self.requires_scope.clone(),
            description: self.description.clone(),
            version: self.version.clone(),
            digest: self.digest.clone(),
        })
    }
}
