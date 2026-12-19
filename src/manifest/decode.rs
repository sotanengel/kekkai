//! Turns a YAML tree into a [`Manifest<Draft>`], checking the schema.
//!
//! Every mapping is checked for unknown keys first, so a misspelled key is
//! reported as such instead of silently falling back to a default. The
//! first structural problem stops decoding.

use std::collections::HashMap;
use std::net::Ipv4Addr;

use super::error::{Location, SchemaError, SchemaErrorKind as Kind};
use super::interpolation::{EnvVarName, Text, require_literal};
use super::model::{
    Approval, ApprovalDefault, Approvals, Argv, BUILTIN_PATH_PREFIXES, Backend, BoundaryRef,
    CommandSpec, Credential, CredentialSource, CredentialSourceKind, Dns, DnsFilter, Draft,
    DraftCostLimits, DraftLimits, DraftTimeLimits, Egress, Eval, Filesystem, FsAccess,
    HeaderFormat, Inject, InputTrust, Ipv4Cidr, Keyword, Lifetime, LifetimeKind, Manifest,
    Metadata, Model, Mount, MountMode, Network, NetworkAccess, PresetName, Provider, ProxyPreset,
    Purpose, Resources, Reversibility, Runtime, Scope, Tool, ToolCallLimits, ToolPermissions,
    ToolSource, ToolSourceKind, Verification, Waiver, Workspace, parse_header_name,
    parse_path_prefix, path_prefixes_overlap,
};
use super::path::FieldPath;
use super::values::{ByteSize, Cpus, Date, Duration, Host, Image, Invalid, Name, Port, Url, Usd};
use super::yaml::{Entry, Node, Resolved, Value};
use crate::diagnostic::RuleId;
use crate::names;
use crate::suggest::closest;

const DEFAULT_CPU_MILLIS: u64 = 1000;
const DEFAULT_MEMORY_BYTES: u64 = 2 << 30;
const DEFAULT_TMP_SIZE_BYTES: u64 = 512 << 20;
const DEFAULT_WORKSPACE: &str = "./workspace";
const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_seconds(24 * 3600);
const DEFAULT_TOOL_CALLS_PER_TASK: u32 = 200;

/// Decodes and checks a manifest.
///
/// # Errors
///
/// Returns the first structural schema violation.
#[allow(clippy::too_many_lines)]
pub fn decode(root: &Node) -> Result<Manifest<Draft>, SchemaError> {
    let path = FieldPath::root();
    match &root.value {
        Value::Mapping(entries) => check_header(entries)?,
        Value::Scalar(scalar) if scalar.resolve() == Resolved::Null => {
            return Err(SchemaError::new(
                Kind::Empty,
                path,
                None,
                "宣言ファイルの文書が空です。",
                "apiVersion、kind、metadata、model、runtime、limits を書いてください。",
            ));
        }
        _ => {
            return Err(type_mismatch(
                root,
                &path,
                "マッピング",
                "apiVersion: harness/v1",
            ));
        }
    }

    let field = Field {
        node: root,
        path,
        anchor: None,
    };
    let mut f = Fields::of(
        &field,
        &[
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
    )?;
    f.take("apiVersion");
    f.take("kind");
    let metadata = metadata(&f.require("metadata", "metadata:\n  name: my-agent")?)?;
    let model = model(&f.require("model", "model:\n  provider: anthropic\n  name: ...")?)?;
    let runtime = runtime(&f.require("runtime", "runtime:\n  backend: docker\n  ...")?)?;
    let tools = optional_list(f.take("tools"), tool)?;
    unique_names(&tools, |t| &t.name, "tools")?;
    let credentials = optional_list(f.take("credentials"), credential)?;
    unique_names(&credentials, |c| &c.name, "credentials")?;
    let proxy_presets = optional_list(f.take("proxy_presets"), proxy_preset)?;
    unique_names(&proxy_presets, |preset| &preset.name, "proxy_presets")?;
    reject_preset_prefix_collisions(&proxy_presets)?;
    let approvals = f
        .take("approvals")
        .map_or_else(|| Ok(default_approvals()), |a| approvals(&a))?;
    let limits = f.take("limits").map(|l| limits(&l)).transpose()?;
    let verification = f.take("verification").map_or_else(
        || {
            Ok(Verification {
                policy_tests: None,
                injection_tests: None,
                eval: None,
            })
        },
        |v| verification(&v),
    )?;
    let boundary = f.take("boundary").map(|b| boundary(&b)).transpose()?;
    let waivers = optional_list(f.take("waivers"), waiver)?;
    let observability = f
        .take("observability")
        .map(|node| observability(&node))
        .transpose()?;
    let context = f
        .take("context")
        .map(|node| context_decl(&node))
        .transpose()?;
    let identity = f.take("identity").map(|node| identity(&node)).transpose()?;
    let hooks = f.take("hooks").map(|node| hooks(&node)).transpose()?;
    f.finish()?;

    Ok(Manifest {
        metadata,
        model,
        runtime,
        tools,
        credentials,
        proxy_presets,
        approvals,
        limits,
        verification,
        boundary,
        waivers,
        observability,
        context,
        identity,
        hooks,
    })
}

fn context_decl(field: &Field<'_>) -> Result<crate::manifest::model::Context, SchemaError> {
    use crate::manifest::model::{
        Context, MemoryBoundary, OnRollback, Persistence, SessionState, UntrustedWrite,
    };
    let mut f = Fields::of(field, &["memory", "session_state"])?;
    let memory = match f.take("memory") {
        Some(node) => memory_boundary(&node)?,
        None => MemoryBoundary {
            persistence: Persistence::Session,
            path: None,
            retention: None,
            untrusted_write: UntrustedWrite::Deny,
        },
    };
    let session_state = match f.take("session_state") {
        Some(node) => session_state(&node)?,
        None => SessionState {
            path: None,
            on_rollback: OnRollback::Keep,
        },
    };
    f.finish()?;
    Ok(Context {
        memory,
        session_state,
    })
}

fn memory_boundary(
    field: &Field<'_>,
) -> Result<crate::manifest::model::MemoryBoundary, SchemaError> {
    use crate::manifest::model::{MemoryBoundary, Persistence, UntrustedWrite};
    let mut f = Fields::of(
        field,
        &["persistence", "path", "retention", "untrusted_write"],
    )?;
    let persistence: Persistence = f
        .take("persistence")
        .map(|node| keyword(&node))
        .transpose()?
        .unwrap_or(Persistence::Session);
    let path = f
        .take("path")
        .map(|node| nonempty_text(&node, "./workspace/memory"))
        .transpose()?;
    let retention = f
        .take("retention")
        .map(|node| parsed(&node, "30d", crate::manifest::values::Duration::parse))
        .transpose()?;
    let untrusted_write: UntrustedWrite = f
        .take("untrusted_write")
        .map(|node| keyword(&node))
        .transpose()?
        .unwrap_or(UntrustedWrite::Deny);
    if persistence == Persistence::Persistent && retention.is_none() {
        return Err(f.missing(
            "retention",
            "persistence: persistent のとき retention は必須です。".to_owned(),
            "retention: 30d のように書いてください。".to_owned(),
        ));
    }
    f.finish()?;
    Ok(MemoryBoundary {
        persistence,
        path,
        retention,
        untrusted_write,
    })
}

fn session_state(field: &Field<'_>) -> Result<crate::manifest::model::SessionState, SchemaError> {
    use crate::manifest::model::{OnRollback, SessionState};
    let mut f = Fields::of(field, &["path", "on_rollback"])?;
    let path = f
        .take("path")
        .map(|node| nonempty_text(&node, "./workspace/state"))
        .transpose()?;
    let on_rollback: OnRollback = f
        .take("on_rollback")
        .map(|node| keyword(&node))
        .transpose()?
        .unwrap_or(OnRollback::Keep);
    f.finish()?;
    Ok(SessionState { path, on_rollback })
}

fn identity(field: &Field<'_>) -> Result<crate::manifest::model::Identity, SchemaError> {
    use crate::manifest::model::Identity;
    let mut f = Fields::of(field, &["agent", "on_behalf_of"])?;
    let agent = nonempty_text(
        &f.require("agent", "agent: agent:doc-summarizer")?,
        "agent:doc-summarizer",
    )?;
    let on_behalf_of = f
        .take("on_behalf_of")
        .map(|node| nonempty_text(&node, "team:platform"))
        .transpose()?;
    f.finish()?;
    Ok(Identity {
        agent,
        on_behalf_of,
    })
}

fn hooks(field: &Field<'_>) -> Result<crate::manifest::model::Hooks, SchemaError> {
    use crate::manifest::model::Hooks;
    let mut f = Fields::of(field, &["pre_tool_call", "post_tool_call"])?;
    let pre_tool_call = optional_list(f.take("pre_tool_call"), command_spec_argv)?;
    let post_tool_call = optional_list(f.take("post_tool_call"), command_spec_argv)?;
    f.finish()?;
    Ok(Hooks {
        pre_tool_call,
        post_tool_call,
    })
}

fn command_spec_argv(field: &Field<'_>) -> Result<crate::manifest::model::Argv, SchemaError> {
    match command_spec(field)? {
        crate::manifest::model::CommandSpec::Argv(argv) => Ok(argv),
        crate::manifest::model::CommandSpec::Shell(_) => Err(invalid(
            field,
            Invalid {
                reason: "hook command は配列で書いてください。文字列はシェル経由になります。"
                    .to_owned(),
                fix: "[\"./hooks/pre-tool-call.sh\"] のように配列で書いてください。".to_owned(),
            },
        )),
    }
}

fn observability(field: &Field<'_>) -> Result<crate::manifest::model::Observability, SchemaError> {
    use crate::manifest::model::Observability;
    let mut f = Fields::of(field, &["traces", "audit", "cost", "enforcement"])?;
    let traces = traces(&f.require(
        "traces",
        "traces:\n  format: otel\n  host: otel.example.com",
    )?)?;
    let audit = f.take("audit").map(|node| audit(&node)).transpose()?;
    let cost = f.take("cost").map(|node| cost(&node)).transpose()?;
    let enforcement_runtime = match f.take("enforcement") {
        Some(node) => {
            let mut inner = Fields::of(&node, &["runtime"])?;
            let runtime = nonempty_text(
                &inner.require("runtime", "runtime: kekkai-policy")?,
                "kekkai-policy",
            )?;
            inner.finish()?;
            Some(runtime)
        }
        None => None,
    };
    f.finish()?;
    Ok(Observability {
        traces,
        audit,
        cost,
        enforcement_runtime,
    })
}

fn traces(field: &Field<'_>) -> Result<crate::manifest::model::Traces, SchemaError> {
    use crate::manifest::model::{TraceFormat, Traces};
    let mut f = Fields::of(field, &["format", "endpoint", "host", "retention"])?;
    let format: TraceFormat = keyword(&f.require("format", "format: otel")?)?;
    let endpoint = f
        .take("endpoint")
        .map(|node| nonempty_text(&node, "https://otel.example.com:4318"))
        .transpose()?;
    let host = f
        .take("host")
        .map(|node| nonempty_text(&node, "otel.example.com"))
        .transpose()?;
    let retention = f
        .take("retention")
        .map(|node| parsed(&node, "90d", crate::manifest::values::Duration::parse))
        .transpose()?;
    if format == TraceFormat::Otel && endpoint.is_none() {
        return Err(f.missing(
            "endpoint",
            "traces.format が otel のとき endpoint は必須です。".to_owned(),
            "endpoint: \"${env:OTEL_EXPORTER_OTLP_ENDPOINT}\" のように書いてください。".to_owned(),
        ));
    }
    f.finish()?;
    Ok(Traces {
        format,
        endpoint,
        host,
        retention,
    })
}

fn audit(field: &Field<'_>) -> Result<crate::manifest::model::Audit, SchemaError> {
    use crate::manifest::model::{Audit, AuditInclude};
    let mut f = Fields::of(field, &["sink", "include"])?;
    let sink = nonempty_text(&f.require("sink", "sink: ./audit/")?, "./audit/")?;
    let include = optional_list(f.take("include"), keyword::<AuditInclude>)?;
    f.finish()?;
    Ok(Audit { sink, include })
}

fn cost(field: &Field<'_>) -> Result<crate::manifest::model::Cost, SchemaError> {
    use crate::manifest::model::{Cost, CostReport};
    let mut f = Fields::of(field, &["report"])?;
    let report: CostReport = keyword(&f.require("report", "report: per-task")?)?;
    f.finish()?;
    Ok(Cost { report })
}

/// Checks `apiVersion` and `kind` before anything else, so that a manifest
/// for another version is reported as such rather than by its fields.
fn check_header(entries: &[Entry]) -> Result<(), SchemaError> {
    for (key, expected, kind) in [
        ("apiVersion", names::API_VERSION, Kind::ApiVersion),
        ("kind", names::MANIFEST_KIND, Kind::Kind),
    ] {
        let path = FieldPath::root().field(key);
        let Some(entry) = entries.iter().find(|entry| entry.key == key) else {
            return Err(SchemaError::new(
                Kind::MissingField,
                path,
                None,
                format!("必須の {key} がありません。"),
                format!("先頭に {key}: {expected} を追加してください。"),
            ));
        };
        let found = match &entry.value.value {
            Value::Scalar(scalar) => scalar.text.clone(),
            other => other.type_name().to_owned(),
        };
        let is_expected = matches!(
            &entry.value.value,
            Value::Scalar(scalar) if scalar.resolve() == Resolved::Str(expected)
        );
        if !is_expected {
            return Err(SchemaError::new(
                kind,
                path,
                Some(entry.value.location),
                format!(
                    "{key} が \"{found}\" です。このバージョンの {} は {key}: {expected} の宣言だけを扱います。",
                    names::COMMAND
                ),
                format!("{key}: {expected} と書いてください。"),
            ));
        }
    }
    Ok(())
}

/// A value in the tree with its path and where its key (or element) starts.
struct Field<'a> {
    node: &'a Node,
    path: FieldPath,
    /// Where the key of this value is; `None` for the document root.
    anchor: Option<Location>,
}

/// The keys of one mapping, checked against the schema's list.
struct Fields<'a> {
    path: FieldPath,
    anchor: Option<Location>,
    entries: &'a [Entry],
    taken: Vec<bool>,
}

impl<'a> Fields<'a> {
    /// Requires `field` to be a mapping whose keys are all in `allowed`.
    fn of(field: &Field<'a>, allowed: &[&str]) -> Result<Self, SchemaError> {
        let Value::Mapping(entries) = &field.node.value else {
            return Err(type_mismatch(
                field.node,
                &field.path,
                "マッピング",
                &format!("{}: の下に `キー: 値` を並べる形", last_key(&field.path)),
            ));
        };
        if let Some(entry) = entries
            .iter()
            .find(|entry| !allowed.contains(&entry.key.as_str()))
        {
            return Err(unknown_field(&field.path, entry, allowed));
        }
        Ok(Self {
            path: field.path.clone(),
            anchor: field.anchor,
            entries,
            taken: vec![false; entries.len()],
        })
    }

    fn take(&mut self, key: &str) -> Option<Field<'a>> {
        let index = self.entries.iter().position(|entry| entry.key == key)?;
        self.taken[index] = true;
        let entry = &self.entries[index];
        Some(Field {
            node: &entry.value,
            path: self.path.field(key),
            anchor: Some(entry.key_location),
        })
    }

    fn require(&mut self, key: &str, example: &str) -> Result<Field<'a>, SchemaError> {
        self.take(key).ok_or_else(|| {
            self.missing(
                key,
                format!("必須の {key} がありません。"),
                format!("{example} を追加してください。"),
            )
        })
    }

    fn missing(&self, key: &str, reason: String, fix: String) -> SchemaError {
        SchemaError::new(
            Kind::MissingField,
            self.path.field(key),
            self.anchor,
            reason,
            fix,
        )
    }

    /// Fails when `key` is present, which is not allowed in this combination.
    fn forbid(&mut self, key: &str, reason: String, fix: String) -> Result<(), SchemaError> {
        match self.take(key) {
            None => Ok(()),
            Some(field) => Err(SchemaError::new(
                Kind::ForbiddenField,
                field.path,
                field.anchor,
                reason,
                fix,
            )),
        }
    }

    /// Fails when a key passed the unknown-field check but was never read,
    /// so that no accepted key is ever silently ignored.
    fn finish(self) -> Result<(), SchemaError> {
        match self
            .entries
            .iter()
            .zip(&self.taken)
            .find(|(_, taken)| !**taken)
        {
            None => Ok(()),
            Some((entry, _)) => Err(SchemaError::new(
                Kind::Internal,
                self.path.field(&entry.key),
                Some(entry.key_location),
                format!(
                    "内部エラー: {} が {} を読み取っていません。",
                    names::COMMAND,
                    entry.key
                ),
                format!(
                    "{} の不具合です。この宣言を添えて報告してください。",
                    names::COMMAND
                ),
            )),
        }
    }
}

fn last_key(path: &FieldPath) -> String {
    match path.segments().last() {
        Some(super::path::Segment::Field(name)) => name.clone(),
        _ => path.to_string(),
    }
}

/// The path as the subject of a sentence: `最上位` for the root, and a
/// space before the particle that follows a path such as `tools[0]`.
fn place(path: &FieldPath) -> String {
    if path.is_root() {
        "最上位".to_owned()
    } else {
        format!("{path} ")
    }
}

/// `text` followed by a space when it ends in an ASCII character, so that
/// a Japanese particle does not stick to a quoted value or a number.
fn before_particle(text: &str) -> String {
    if text.ends_with(|c: char| c.is_ascii_graphic()) {
        format!("{text} ")
    } else {
        text.to_owned()
    }
}

fn unknown_field(path: &FieldPath, entry: &Entry, allowed: &[&str]) -> SchemaError {
    let key = &entry.key;
    let list = allowed.join(", ");
    let fix = match closest(key, allowed) {
        Some(intended) => format!(
            "{intended} の書き間違いではありませんか。{}に書けるフィールド: {list}",
            place(path)
        ),
        None => format!(
            "{key} を削除してください。{}に書けるフィールド: {list}",
            place(path)
        ),
    };
    SchemaError::new(
        Kind::UnknownField,
        path.field(key),
        Some(entry.key_location),
        format!(
            "未知のフィールド {key} があります。書き間違いで権限が意図せず緩むのを防ぐため、未知のフィールドはエラーにしています。"
        ),
        fix,
    )
}
/// How a node looks in an error message.
fn describe(node: &Node) -> String {
    match &node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Null => "値なし（null）".to_owned(),
            Resolved::Str(text) => format!("文字列 \"{text}\""),
            other => format!("{} {}", other.type_name(), scalar.text),
        },
        other => other.type_name().to_owned(),
    }
}

fn type_mismatch(node: &Node, path: &FieldPath, expected: &str, example: &str) -> SchemaError {
    let resolved = match &node.value {
        Value::Scalar(scalar) => Some((scalar, scalar.resolve())),
        _ => None,
    };
    let fix = match resolved {
        Some((_, Resolved::Null)) => format!("値を書いてください（例: {example}）。"),
        Some((scalar, Resolved::Bool(_) | Resolved::Int(_) | Resolved::Float(_)))
            if expected == "文字列" =>
        {
            format!("\"{}\" のように引用符で囲んでください。", scalar.text)
        }
        Some((_, Resolved::Str(_))) if expected == "真偽値" => {
            "true か false を書いてください（YAML 1.2 では yes/no/on/off や引用符で囲んだ値は真偽値ではありません）。"
                .to_owned()
        }
        Some((scalar, Resolved::Str(text)))
            if !scalar.plain && matches!(expected, "整数" | "数値") =>
        {
            format!("引用符を外して {text} と書いてください。")
        }
        _ => format!("{example} のように書いてください。"),
    };
    SchemaError::new(
        Kind::TypeMismatch,
        path.clone(),
        Some(node.location),
        format!(
            "{expected}が必要ですが、{}が書かれています。",
            before_particle(&describe(node))
        ),
        fix,
    )
}

fn invalid(field: &Field<'_>, invalid: Invalid) -> SchemaError {
    SchemaError::new(
        Kind::InvalidValue,
        field.path.clone(),
        Some(field.node.location),
        invalid.reason,
        invalid.fix,
    )
}

/// A string scalar.
fn string<'a>(field: &Field<'a>, example: &str) -> Result<&'a str, SchemaError> {
    match &field.node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Str(_) => Ok(scalar.text.as_str()),
            _ => Err(type_mismatch(field.node, &field.path, "文字列", example)),
        },
        _ => Err(type_mismatch(field.node, &field.path, "文字列", example)),
    }
}

/// A free-text string that may hold `${env:NAME}`.
fn text(field: &Field<'_>, example: &str) -> Result<Text, SchemaError> {
    let raw = string(field, example)?;
    Text::parse(raw).map_err(|err| {
        SchemaError::new(
            Kind::Interpolation,
            field.path.clone(),
            Some(field.node.location),
            err.reason,
            "${env:NAME} の形で環境変数を参照するか、${ を含まない値にしてください。",
        )
    })
}

fn nonempty_text(field: &Field<'_>, example: &str) -> Result<Text, SchemaError> {
    let value = text(field, example)?;
    if value.as_str().is_empty() {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("{} が空文字列です。", last_key(&field.path)),
                fix: format!("{example} のように値を書いてください。"),
            },
        ));
    }
    Ok(value)
}

/// A string that is checked statically and so may not hold `${...}`.
fn literal<'a>(field: &Field<'a>, example: &str) -> Result<&'a str, SchemaError> {
    let raw = string(field, example)?;
    require_literal(raw).map_err(|err| {
        SchemaError::new(
            Kind::Interpolation,
            field.path.clone(),
            Some(field.node.location),
            err.reason,
            format!("{example} のように値を直接書いてください。"),
        )
    })?;
    Ok(raw)
}

fn nonempty_literal(field: &Field<'_>, example: &str) -> Result<String, SchemaError> {
    let value = literal(field, example)?;
    if value.is_empty() {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("{} が空文字列です。", last_key(&field.path)),
                fix: format!("{example} のように値を書いてください。"),
            },
        ));
    }
    Ok(value.to_owned())
}

fn keyword<K: Keyword>(field: &Field<'_>) -> Result<K, SchemaError> {
    let spellings: Vec<&str> = K::ALL.iter().map(|(_, text)| *text).collect();
    let example = spellings.first().copied().unwrap_or_default();
    let value = literal(field, example)?;
    if let Some((found, _)) = K::ALL.iter().find(|(_, text)| *text == value) {
        return Ok(*found);
    }
    let key = last_key(&field.path);
    let list = spellings.join("、");
    let fix = match closest(value, &spellings) {
        Some(intended) => format!("{key}: {intended} のように書いてください（使える値: {list}）。"),
        None => format!("{list} のいずれかを書いてください。"),
    };
    Err(SchemaError::new(
        Kind::InvalidEnum,
        field.path.clone(),
        Some(field.node.location),
        format!("{key} に \"{value}\" は使えません。使える値は {list} です。"),
        fix,
    ))
}

fn boolean(field: &Field<'_>, example: &str) -> Result<bool, SchemaError> {
    match &field.node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Bool(value) => Ok(value),
            _ => Err(type_mismatch(field.node, &field.path, "真偽値", example)),
        },
        _ => Err(type_mismatch(field.node, &field.path, "真偽値", example)),
    }
}

fn integer(field: &Field<'_>, example: &str) -> Result<i64, SchemaError> {
    match &field.node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Int(Some(value)) => Ok(value),
            Resolved::Int(None) => Err(invalid(
                field,
                Invalid {
                    reason: format!("整数 {} が大きすぎます。", scalar.text),
                    fix: format!("{example} のように書いてください。"),
                },
            )),
            _ => Err(type_mismatch(field.node, &field.path, "整数", example)),
        },
        _ => Err(type_mismatch(field.node, &field.path, "整数", example)),
    }
}

fn number(field: &Field<'_>, example: &str) -> Result<f64, SchemaError> {
    let too_large = |text: &str| {
        invalid(
            field,
            Invalid {
                reason: format!("数値 {text} が大きすぎます。"),
                fix: format!("{example} のように書いてください。"),
            },
        )
    };
    match &field.node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Int(Some(value)) => i32::try_from(value)
                .map(f64::from)
                .map_err(|_| too_large(&scalar.text)),
            Resolved::Int(None) => Err(too_large(&scalar.text)),
            Resolved::Float(value) => Ok(value),
            _ => Err(type_mismatch(field.node, &field.path, "数値", example)),
        },
        _ => Err(type_mismatch(field.node, &field.path, "数値", example)),
    }
}

fn name(field: &Field<'_>, example: &str) -> Result<Name, SchemaError> {
    let raw = literal(field, example)?;
    Name::parse(raw).map_err(|err| invalid(field, err))
}

fn parsed<T>(
    field: &Field<'_>,
    example: &str,
    parse: impl FnOnce(&str) -> Result<T, Invalid>,
) -> Result<T, SchemaError> {
    let raw = literal(field, example)?;
    parse(raw).map_err(|err| invalid(field, err))
}

fn list<'a>(field: &Field<'a>, example: &str) -> Result<Vec<Field<'a>>, SchemaError> {
    let Value::Sequence(items) = &field.node.value else {
        return Err(type_mismatch(field.node, &field.path, "配列", example));
    };
    Ok(items
        .iter()
        .enumerate()
        .map(|(index, item)| Field {
            node: item,
            path: field.path.index(index),
            anchor: Some(item.location),
        })
        .collect())
}

fn optional_list<T>(
    field: Option<Field<'_>>,
    element: impl Fn(&Field<'_>) -> Result<T, SchemaError>,
) -> Result<Vec<T>, SchemaError> {
    let Some(field) = field else {
        return Ok(Vec::new());
    };
    list(&field, "[]")?.iter().map(element).collect()
}

fn unique_names<T>(
    items: &[T],
    name_of: impl Fn(&T) -> &Name,
    section: &str,
) -> Result<(), SchemaError> {
    let mut seen: HashMap<&Name, usize> = HashMap::new();
    for (index, item) in items.iter().enumerate() {
        let name = name_of(item);
        if let Some(first) = seen.insert(name, index) {
            return Err(SchemaError::new(
                Kind::DuplicateName,
                FieldPath::root().field(section).index(index).field("name"),
                None,
                format!(
                    "{section}[{first}] と {section}[{index}] の名前がどちらも {name} です。名前は参照に使うため一意である必要があります。"
                ),
                format!(
                    "{section}[{index}] の name を別の名前にするか、重複した宣言を1つにまとめてください。"
                ),
            ));
        }
    }
    Ok(())
}

fn default_text(raw: &str, path: &FieldPath) -> Result<Text, SchemaError> {
    Text::parse(raw).map_err(|err| {
        SchemaError::new(
            Kind::Internal,
            path.clone(),
            None,
            format!("内部エラー: 既定値 {raw} が不正です（{}）。", err.reason),
            format!("{} の不具合です。報告してください。", names::COMMAND),
        )
    })
}

fn metadata(field: &Field<'_>) -> Result<Metadata, SchemaError> {
    let mut f = Fields::of(field, &["name", "description"])?;
    let name = name(
        &f.require("name", "name: doc-summarizer")?,
        "doc-summarizer",
    )?;
    let description = match f.take("description") {
        Some(d) => text(&d, "社内文書の要約")?,
        None => default_text("", &field.path)?,
    };
    f.finish()?;
    Ok(Metadata { name, description })
}

fn model(field: &Field<'_>) -> Result<Model, SchemaError> {
    let mut f = Fields::of(field, &["provider", "name", "credential", "endpoint"])?;
    let provider: Provider = keyword(&f.require("provider", "provider: anthropic")?)?;
    let name = nonempty_text(
        &f.require("name", "name: claude-sonnet-4-5")?,
        "claude-sonnet-4-5",
    )?;
    let credential = f
        .take("credential")
        .map(|c| self::name(&c, "anthropic-api-key"))
        .transpose()?;
    if credential.is_none() && provider != Provider::Local {
        return Err(f.missing(
            "credential",
            format!(
                "provider が {provider} のとき credential は必須です（モデルAPIの鍵は credentials に宣言して名前で参照します）。"
            ),
            format!("credential: {provider}-api-key のように、credentials に宣言した名前を追加してください。"),
        ));
    }
    let endpoint = if provider == Provider::Custom {
        f.take("endpoint")
            .map(|e| {
                let value = nonempty_text(&e, "https://llm.example.com/v1")?;
                Url::parse(value).map_err(|err| invalid(&e, err))
            })
            .transpose()?
    } else {
        f.forbid(
            "endpoint",
            format!(
                "endpoint は provider: custom のときだけ書けます（provider は {provider} です）。"
            ),
            "endpoint を削除するか、provider: custom にしてください。".to_owned(),
        )?;
        None
    };
    f.finish()?;
    Ok(Model {
        provider,
        name,
        credential,
        endpoint,
    })
}

fn runtime(field: &Field<'_>) -> Result<Runtime, SchemaError> {
    let mut f = Fields::of(
        field,
        &["backend", "image", "resources", "filesystem", "network"],
    )?;
    let backend: Backend = keyword(&f.require("backend", "backend: docker")?)?;
    let image_field = f.require("image", "image: ghcr.io/example/agent-runtime:1.4.0")?;
    let image = Image::parse(text(&image_field, "ghcr.io/example/agent-runtime:1.4.0")?)
        .map_err(|err| invalid(&image_field, err))?;
    let resources = resources(&f.require("resources", "resources:\n    timeout: 30m")?)?;
    let filesystem = match f.take("filesystem") {
        Some(fs) => filesystem(&fs)?,
        None => default_filesystem(&field.path)?,
    };
    let network = match f.take("network") {
        Some(n) => network(&n)?,
        None => Network {
            egress: Vec::new(),
            dns: Dns::Restricted,
            dns_filter: DnsFilter::pinned_default(),
        },
    };
    f.finish()?;
    Ok(Runtime {
        backend,
        image,
        resources,
        filesystem,
        network,
    })
}

fn resources(field: &Field<'_>) -> Result<Resources, SchemaError> {
    let mut f = Fields::of(field, &["cpu", "memory", "timeout"])?;
    let cpu = f
        .take("cpu")
        .map(|c| parsed(&c, "\"1\"", Cpus::parse))
        .transpose()?
        .unwrap_or(Cpus::from_millis(DEFAULT_CPU_MILLIS));
    let memory = f
        .take("memory")
        .map(|m| parsed(&m, "2Gi", ByteSize::parse))
        .transpose()?
        .unwrap_or(ByteSize::from_bytes(DEFAULT_MEMORY_BYTES));
    let timeout = parsed(
        &f.require("timeout", "timeout: 30m")?,
        "30m",
        Duration::parse,
    )?;
    f.finish()?;
    Ok(Resources {
        cpu,
        memory,
        timeout,
    })
}

fn default_filesystem(runtime: &FieldPath) -> Result<Filesystem, SchemaError> {
    Ok(Filesystem {
        workspace: Workspace {
            path: default_text(DEFAULT_WORKSPACE, runtime)?,
            mode: FsAccess::ReadWrite,
        },
        mounts: Vec::new(),
        tmp_size: ByteSize::from_bytes(DEFAULT_TMP_SIZE_BYTES),
    })
}

fn filesystem(field: &Field<'_>) -> Result<Filesystem, SchemaError> {
    let mut f = Fields::of(field, &["workspace", "mounts", "tmp_size"])?;
    let defaults = default_filesystem(&field.path)?;
    let workspace = match f.take("workspace") {
        Some(w) => workspace(&w)?,
        None => defaults.workspace,
    };
    let mounts = optional_list(f.take("mounts"), mount)?;
    let tmp_size = f
        .take("tmp_size")
        .map(|t| parsed(&t, "512Mi", ByteSize::parse))
        .transpose()?
        .unwrap_or(defaults.tmp_size);
    f.finish()?;
    Ok(Filesystem {
        workspace,
        mounts,
        tmp_size,
    })
}

fn workspace(field: &Field<'_>) -> Result<Workspace, SchemaError> {
    let mut f = Fields::of(field, &["path", "mode"])?;
    let path = match f.take("path") {
        Some(p) => nonempty_text(&p, "./workspace")?,
        None => default_text(DEFAULT_WORKSPACE, &field.path)?,
    };
    let mode = f
        .take("mode")
        .map(|m| keyword(&m))
        .transpose()?
        .unwrap_or(FsAccess::ReadWrite);
    f.finish()?;
    Ok(Workspace { path, mode })
}

fn mount(field: &Field<'_>) -> Result<Mount, SchemaError> {
    let mut f = Fields::of(field, &["path", "mode"])?;
    let path = nonempty_text(&f.require("path", "path: ./docs")?, "./docs")?;
    let mode = f
        .take("mode")
        .map(|m| keyword(&m))
        .transpose()?
        .unwrap_or(MountMode::ReadOnly);
    f.finish()?;
    Ok(Mount { path, mode })
}

fn network(field: &Field<'_>) -> Result<Network, SchemaError> {
    let mut f = Fields::of(field, &["egress", "dns", "dns_filter"])?;
    let egress = optional_list(f.take("egress"), egress)?;
    let dns = f
        .take("dns")
        .map(|d| keyword(&d))
        .transpose()?
        .unwrap_or(Dns::Restricted);
    let dns_filter = match f.take("dns_filter") {
        Some(filter) => dns_filter(&filter)?,
        None => DnsFilter::pinned_default(),
    };
    f.finish()?;
    Ok(Network {
        egress,
        dns,
        dns_filter,
    })
}

fn dns_filter(field: &Field<'_>) -> Result<DnsFilter, SchemaError> {
    let mut f = Fields::of(
        field,
        &[
            "enabled",
            "unbound",
            "subnet",
            "unbound_address",
            "proxy_address",
        ],
    )?;
    let enabled = f
        .take("enabled")
        .map(|value| boolean(&value, "true"))
        .transpose()?
        .unwrap_or(true);
    let unbound_package = match f.take("unbound") {
        Some(value) => unbound_package(&value)?,
        None => DnsFilter::DEFAULT_PACKAGE.to_owned(),
    };
    let defaults = DnsFilter::pinned_default();
    let subnet_field = f.take("subnet");
    let unbound_field = f.take("unbound_address");
    let proxy_field = f.take("proxy_address");
    let subnet = match &subnet_field {
        Some(value) => ipv4_cidr(value)?,
        None => defaults.subnet,
    };
    let unbound_address = match &unbound_field {
        Some(value) => ipv4_address(value)?,
        None => defaults.unbound_address,
    };
    let proxy_address = match &proxy_field {
        Some(value) => ipv4_address(value)?,
        None => defaults.proxy_address,
    };
    f.finish()?;
    check_fixed_address(
        field,
        unbound_field.as_ref().or(subnet_field.as_ref()),
        "unbound_address",
        unbound_address,
        subnet,
    )?;
    check_fixed_address(
        field,
        proxy_field.as_ref().or(subnet_field.as_ref()),
        "proxy_address",
        proxy_address,
        subnet,
    )?;
    if unbound_address == proxy_address {
        let place = proxy_field
            .as_ref()
            .or(unbound_field.as_ref())
            .unwrap_or(field);
        return Err(invalid(
            place,
            Invalid {
                reason: format!("proxy_address と unbound_address が同じ {proxy_address} です。"),
                fix: "Unbound と egress-proxy に、サブネット内の別々のアドレスを書いてください。"
                    .to_owned(),
            },
        ));
    }
    Ok(DnsFilter {
        enabled,
        unbound_package,
        subnet,
        unbound_address,
        proxy_address,
    })
}

fn check_fixed_address(
    parent: &Field<'_>,
    written: Option<&Field<'_>>,
    name: &str,
    address: Ipv4Addr,
    subnet: Ipv4Cidr,
) -> Result<(), SchemaError> {
    let Some((reason, fix)) = fixed_address_problem(name, address, subnet) else {
        return Ok(());
    };
    Err(invalid(written.unwrap_or(parent), Invalid { reason, fix }))
}

fn fixed_address_problem(
    name: &str,
    address: Ipv4Addr,
    subnet: Ipv4Cidr,
) -> Option<(String, String)> {
    if !subnet.contains(address) {
        return Some((
            format!("{name} {address} は subnet {subnet} の外です。"),
            "サブネットの中のアドレスを書いてください。".to_owned(),
        ));
    }
    if address == subnet.network() || address == subnet.broadcast() {
        return Some((
            format!("{name} {address} はネットワークアドレスまたはブロードキャストです。"),
            "ホストに割り当てられるアドレスを書いてください。".to_owned(),
        ));
    }
    let gateway = subnet.gateway();
    if address == gateway {
        return Some((
            format!("{name} {address} はゲートウェイ {gateway} と重なります。"),
            "ゲートウェイ以外のアドレスを書いてください。".to_owned(),
        ));
    }
    None
}

fn ipv4_address(field: &Field<'_>) -> Result<Ipv4Addr, SchemaError> {
    let raw = literal(field, "172.31.210.53")?;
    raw.parse::<Ipv4Addr>().map_err(|_| {
        invalid(
            field,
            Invalid {
                reason: format!("\"{raw}\" は IPv4 アドレスではありません。"),
                fix: "172.31.210.53 のように、ドット付き十進で書いてください。".to_owned(),
            },
        )
    })
}

fn ipv4_cidr(field: &Field<'_>) -> Result<Ipv4Cidr, SchemaError> {
    let raw = literal(field, "172.31.210.0/24")?;
    let Some((address_text, prefix_text)) = raw.split_once('/') else {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" は IPv4 CIDR ではありません。"),
                fix: "subnet: 172.31.210.0/24 のように書いてください。".to_owned(),
            },
        ));
    };
    let address = address_text.parse::<Ipv4Addr>().map_err(|_| {
        invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" は IPv4 CIDR ではありません。"),
                fix: "subnet: 172.31.210.0/24 のように書いてください。".to_owned(),
            },
        )
    })?;
    let prefix_len = prefix_text.parse::<u8>().map_err(|_| {
        invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" は IPv4 CIDR ではありません。"),
                fix: "subnet: 172.31.210.0/24 のように書いてください。".to_owned(),
            },
        )
    })?;
    if prefix_len > 32 {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" は IPv4 CIDR ではありません。"),
                fix: "プレフィックス長は 0 から 32 です。".to_owned(),
            },
        ));
    }
    let mask = ipv4_prefix_mask(prefix_len);
    if u32::from(address) & !mask != 0 {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" はネットワークアドレスではありません。"),
                fix: "172.31.210.0/24 のように、ホストビットが 0 のアドレスを書いてください。"
                    .to_owned(),
            },
        ));
    }
    if !(16..=29).contains(&prefix_len) {
        return Err(invalid(
            field,
            Invalid {
                reason: format!(
                    "subnet \"{raw}\" のプレフィックス長は 16 以上 29 以下にしてください。"
                ),
                fix: "ゲートウェイ、Unbound、egress-proxy、agent が収まる大きさにしてください。"
                    .to_owned(),
            },
        ));
    }
    let cidr = Ipv4Cidr::from_parts(address, prefix_len);
    if !cidr.is_rfc1918() {
        return Err(invalid(
            field,
            Invalid {
                reason: format!("subnet \"{raw}\" は RFC1918 の私設アドレス範囲の外です。"),
                fix: "10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 の内側を書いてください。"
                    .to_owned(),
            },
        ));
    }
    Ok(cidr)
}

fn ipv4_prefix_mask(prefix: u8) -> u32 {
    if prefix > 0 && prefix <= 32 {
        u32::MAX << (32 - u32::from(prefix))
    } else {
        0
    }
}

/// A Debian package version. `latest` is rejected so the image cannot float.
fn unbound_package(field: &Field<'_>) -> Result<String, SchemaError> {
    let raw = literal(field, DnsFilter::DEFAULT_PACKAGE)?;
    let pinned = !raw.is_empty()
        && raw.len() <= 128
        && !raw.eq_ignore_ascii_case("latest")
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '~'));
    if pinned {
        return Ok(raw.to_owned());
    }
    Err(invalid(
        field,
        Invalid {
            reason: format!(
                "unbound \"{raw}\" は固定のパッケージ版ではありません。latest や空白、補間は書けません。"
            ),
            fix: format!(
                "unbound: {} のように、Debian のパッケージ版を書いてください。",
                DnsFilter::DEFAULT_PACKAGE
            ),
        },
    ))
}

fn egress(field: &Field<'_>) -> Result<Egress, SchemaError> {
    let mut f = Fields::of(field, &["host", "port", "purpose"])?;
    let host_field = f.require("host", "host: api.anthropic.com")?;
    let host = Host::parse(text(&host_field, "api.anthropic.com")?)
        .map_err(|err| invalid(&host_field, err))?;
    let port = match f.take("port") {
        Some(p) => Port::from_number(integer(&p, "443")?).map_err(|err| invalid(&p, err))?,
        None => Port::HTTPS,
    };
    let purpose = purpose(&f.require("purpose", "purpose: model-api")?)?;
    f.finish()?;
    Ok(Egress {
        host,
        port,
        purpose,
    })
}

fn purpose(field: &Field<'_>) -> Result<Purpose, SchemaError> {
    let raw = literal(field, "model-api")?;
    if raw == "model-api" {
        return Ok(Purpose::ModelApi);
    }
    if let Some(tool) = raw.strip_prefix("tool:") {
        return Name::parse(tool).map(Purpose::Tool).map_err(|err| {
            invalid(
                field,
                Invalid {
                    reason: format!("purpose \"{raw}\" の tool 名が不正です。{}", err.reason),
                    fix: format!("purpose: tool:<tool名> の形で、{}", err.fix),
                },
            )
        });
    }
    Err(invalid(
        field,
        Invalid {
            reason: format!(
                "purpose \"{raw}\" は使えません。purpose は model-api か tool:<tool名> です。"
            ),
            fix: "purpose: model-api（モデルAPI用）か purpose: tool:slack-draft（tool用）のように書いてください。"
                .to_owned(),
        },
    ))
}

fn tool(field: &Field<'_>) -> Result<Tool<Draft>, SchemaError> {
    let mut f = Fields::of(
        field,
        &[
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
    )?;
    let name = name(&f.require("name", "name: doc-search")?, "doc-search")?;
    let kind: ToolSourceKind = keyword(&f.require("source", "source: mcp")?)?;
    let source = match kind {
        ToolSourceKind::Mcp | ToolSourceKind::Local => {
            f.forbid(
                "url",
                format!("url は source: http のときだけ書けます（source は {kind} です）。"),
                "url を削除するか、source: http にしてください。".to_owned(),
            )?;
            let command = command_spec(
                &f.require("command", "command: [\"doc-search-mcp\", \"--readonly\"]")?,
            )?;
            if kind == ToolSourceKind::Mcp {
                ToolSource::Mcp { command }
            } else {
                ToolSource::Local { command }
            }
        }
        ToolSourceKind::Http => {
            f.forbid(
                "command",
                "command は source: mcp か local のときだけ書けます（source は http です）。"
                    .to_owned(),
                "command を削除するか、source を mcp か local にしてください。".to_owned(),
            )?;
            let url_field = f.require("url", "url: https://api.example.com/v1")?;
            let url = Url::parse(text(&url_field, "https://api.example.com/v1")?)
                .map_err(|err| invalid(&url_field, err))?;
            ToolSource::Http { url }
        }
    };
    let permissions = match f.take("permissions") {
        Some(p) => permissions(&p)?,
        None => ToolPermissions {
            filesystem: FsAccess::NoAccess,
            network: NetworkAccess::NoNetwork,
            irreversible: Reversibility::Reversible,
        },
    };
    let input_trust = f
        .take("input_trust")
        .map(|i| keyword(&i))
        .transpose()?
        .unwrap_or(InputTrust::Untrusted);
    let credentials = optional_list(f.take("credentials"), |c| self::name(c, "slack-bot-token"))?;
    let approval = f
        .take("approval")
        .map(|a| keyword(&a))
        .transpose()?
        .unwrap_or(Approval::NotRequired);
    let requires_scope = optional_list(f.take("requires_scope"), scope)?;
    let description = match f.take("description") {
        Some(d) => text(&d, "社内文書を検索する")?,
        None => default_text("", &field.path)?,
    };
    let version = match f.take("version") {
        Some(field) => Some(nonempty_text(&field, "1.4.0")?),
        None => None,
    };
    let digest = match f.take("digest") {
        Some(field) => Some(tool_digest(&field)?),
        None => None,
    };
    f.finish()?;
    Ok(Tool {
        name,
        source,
        permissions,
        input_trust,
        credentials,
        approval,
        requires_scope,
        description,
        version,
        digest,
    })
}

fn tool_digest(field: &Field<'_>) -> Result<Text, SchemaError> {
    let value = nonempty_text(
        field,
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    )?;
    let raw = value.as_str();
    let hex = raw.strip_prefix("sha256:").unwrap_or("");
    let ok = hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    if ok {
        Ok(value)
    } else {
        Err(invalid(
            field,
            Invalid {
                reason: format!("digest \"{raw}\" は sha256: と64桁の16進数ではありません。"),
                fix: "digest: sha256: のあとに64桁の16進数を書いてください。".to_owned(),
            },
        ))
    }
}

fn command_spec(field: &Field<'_>) -> Result<CommandSpec, SchemaError> {
    match &field.node.value {
        Value::Sequence(_) => argv(field).map(CommandSpec::Argv),
        Value::Scalar(scalar) if matches!(scalar.resolve(), Resolved::Str(_)) => {
            text(field, "mail-mcp --all").map(CommandSpec::Shell)
        }
        _ => Err(type_mismatch(
            field.node,
            &field.path,
            "文字列の配列（argv）",
            "[\"doc-search-mcp\", \"--readonly\"]",
        )),
    }
}

fn argv(field: &Field<'_>) -> Result<Argv, SchemaError> {
    let example = "[\"doc-search-mcp\", \"--readonly\"]";
    let items = list(field, example)?;
    let mut words = items
        .iter()
        .map(|item| text(item, "--readonly"))
        .collect::<Result<Vec<_>, _>>()?
        .into_iter();
    let Some(program) = words.next() else {
        return Err(invalid(
            field,
            Invalid {
                reason: format!(
                    "{} が空の配列です。実行するプログラムがありません。",
                    last_key(&field.path)
                ),
                fix: format!(
                    "{}: {example} のように、プログラムと引数を書いてください。",
                    last_key(&field.path)
                ),
            },
        ));
    };
    if program.as_str().is_empty() {
        return Err(invalid(
            &items[0],
            Invalid {
                reason: "プログラム名（配列の最初の要素）が空文字列です。".to_owned(),
                fix: format!(
                    "{example} のように、最初の要素に実行するプログラムを書いてください。"
                ),
            },
        ));
    }
    Ok(Argv {
        program,
        args: words.collect(),
    })
}

fn permissions(field: &Field<'_>) -> Result<ToolPermissions, SchemaError> {
    let mut f = Fields::of(field, &["filesystem", "network", "irreversible"])?;
    let filesystem = f
        .take("filesystem")
        .map(|v| keyword(&v))
        .transpose()?
        .unwrap_or(FsAccess::NoAccess);
    let network = f
        .take("network")
        .map(|v| keyword(&v))
        .transpose()?
        .unwrap_or(NetworkAccess::NoNetwork);
    let irreversible = match f.take("irreversible") {
        Some(v) if boolean(&v, "false")? => Reversibility::Irreversible,
        _ => Reversibility::Reversible,
    };
    f.finish()?;
    Ok(ToolPermissions {
        filesystem,
        network,
        irreversible,
    })
}

fn scope(field: &Field<'_>) -> Result<Scope, SchemaError> {
    nonempty_literal(field, "slack:chat:write").map(Scope)
}

#[allow(clippy::too_many_lines)]
fn credential(field: &Field<'_>) -> Result<Credential, SchemaError> {
    let mut f = Fields::of(
        field,
        &[
            "name", "source", "env", "path", "ref", "scope", "lifetime", "max_ttl", "inject",
            "preset",
        ],
    )?;
    let name = name(
        &f.require("name", "name: anthropic-api-key")?,
        "anthropic-api-key",
    )?;
    let kind: CredentialSourceKind = keyword(&f.require("source", "source: env")?)?;
    for (key, owner) in [
        ("env", CredentialSourceKind::Env),
        ("path", CredentialSourceKind::File),
        ("ref", CredentialSourceKind::VaultRef),
    ] {
        if owner != kind {
            f.forbid(
                key,
                format!("{key} は source: {owner} のときだけ書けます（source は {kind} です）。"),
                format!("{key} を削除するか、source: {owner} にしてください。"),
            )?;
        }
    }
    let source = match kind {
        CredentialSourceKind::Env => {
            let env = f.require("env", "env: ANTHROPIC_API_KEY")?;
            let raw = literal(&env, "ANTHROPIC_API_KEY")?;
            let var = EnvVarName::parse(raw).map_err(|reason| {
                invalid(
                    &env,
                    Invalid {
                        reason,
                        fix: "env: ANTHROPIC_API_KEY のように環境変数名を書いてください。"
                            .to_owned(),
                    },
                )
            })?;
            CredentialSource::Env { var }
        }
        CredentialSourceKind::File => CredentialSource::File {
            path: nonempty_text(
                &f.require("path", "path: ~/.config/agent/token")?,
                "~/.config/agent/token",
            )?,
        },
        CredentialSourceKind::VaultRef => CredentialSource::VaultRef {
            reference: nonempty_text(
                &f.require("ref", "ref: vault://secret/agent/token")?,
                "vault://secret/agent/token",
            )?,
        },
    };
    let scope = scope(&f.require("scope", "scope: model-api")?)?;
    let lifetime_kind = f
        .take("lifetime")
        .map(|l| keyword(&l))
        .transpose()?
        .unwrap_or(LifetimeKind::Session);
    let lifetime = match lifetime_kind {
        LifetimeKind::ShortLived => {
            let Some(ttl) = f.take("max_ttl") else {
                return Err(f.missing(
                    "max_ttl",
                    "lifetime が short-lived のとき max_ttl は必須です。".to_owned(),
                    "max_ttl: 1h のように、トークンの最大有効期間を追加してください。".to_owned(),
                ));
            };
            Lifetime::ShortLived {
                max_ttl: parsed(&ttl, "1h", Duration::parse)?,
            }
        }
        other => {
            f.forbid(
                "max_ttl",
                format!("max_ttl は lifetime: short-lived のときだけ書けます（lifetime は {other} です）。"),
                "max_ttl を削除するか、lifetime: short-lived にしてください。".to_owned(),
            )?;
            if other == LifetimeKind::LongLived {
                Lifetime::LongLived
            } else {
                Lifetime::Session
            }
        }
    };
    let inject = f
        .take("inject")
        .map(|i| keyword(&i))
        .transpose()?
        .unwrap_or(Inject::EgressProxy);
    let preset = if inject == Inject::EgressProxy {
        f.take("preset")
            .map(|node| preset_name(&node))
            .transpose()?
    } else {
        f.forbid(
            "preset",
            "preset は inject: egress-proxy のときだけ書けます。".to_owned(),
            "preset を削除するか、inject: egress-proxy にしてください。".to_owned(),
        )?;
        None
    };
    f.finish()?;
    Ok(Credential {
        name,
        source,
        scope,
        lifetime,
        inject,
        preset,
    })
}

fn preset_name(field: &Field<'_>) -> Result<PresetName, SchemaError> {
    let raw = literal(field, "claude-code")?;
    PresetName::parse(raw).map_err(|err| invalid(field, err))
}

fn proxy_preset(field: &Field<'_>) -> Result<ProxyPreset, SchemaError> {
    let mut f = Fields::of(
        field,
        &[
            "name",
            "header",
            "format",
            "upstream",
            "port",
            "path_prefix",
            "base_url_env",
            "placeholder_env",
        ],
    )?;
    let name_field = f.require("name", "name: my-api")?;
    let name = name(&name_field, "my-api")?;
    if PresetName::parse(name.as_str())
        .ok()
        .is_some_and(|preset| preset.is_builtin())
    {
        return Err(invalid(
            &name_field,
            Invalid {
                reason: format!(
                    "proxy_presets の名前 \"{name}\" は組み込みプリセットです。再定義はできません。"
                ),
                fix: "別の name を使うか、credentials の preset に組み込み名を書いてください。"
                    .to_owned(),
            },
        ));
    }
    let header_field = f.require("header", "header: x-api-key")?;
    let header = parse_header_name(literal(&header_field, "x-api-key")?)
        .map_err(|err| invalid(&header_field, err))?;
    let format_field = f.require("format", "format: \"{value}\"")?;
    let format = HeaderFormat::parse(literal(&format_field, "\"{value}\"")?)
        .map_err(|err| invalid(&format_field, err))?;
    let upstream_field = f.require("upstream", "upstream: api.example.com")?;
    let upstream = Host::parse(text(&upstream_field, "api.example.com")?)
        .map_err(|err| invalid(&upstream_field, err))?;
    if upstream.text().as_str().contains('*') {
        return Err(invalid(
            &upstream_field,
            Invalid {
                reason: format!(
                    "upstream \"{}\" にワイルドカードは使えません。上流は固定のホスト名です。",
                    upstream.text().as_str()
                ),
                fix: "upstream: api.example.com のようにホスト名を1つ書いてください。".to_owned(),
            },
        ));
    }
    let port_field = f.require("port", "port: 443")?;
    let port =
        Port::from_number(integer(&port_field, "443")?).map_err(|err| invalid(&port_field, err))?;
    let prefix_field = f.require("path_prefix", "path_prefix: /my-api")?;
    let path_prefix = parse_path_prefix(literal(&prefix_field, "/my-api")?)
        .map_err(|err| invalid(&prefix_field, err))?;
    if BUILTIN_PATH_PREFIXES
        .iter()
        .any(|builtin| path_prefixes_overlap(&path_prefix, builtin))
    {
        return Err(invalid(
            &prefix_field,
            Invalid {
                reason: format!(
                    "path_prefix \"{path_prefix}\" は組み込みプリセットの経路と重なります。"
                ),
                fix: "path_prefix: /my-api のように、/anthropic と /openai 以外を書いてください。"
                    .to_owned(),
            },
        ));
    }
    let base_url_env = env_var_name(
        &f.require("base_url_env", "base_url_env: MY_API_BASE_URL")?,
        "MY_API_BASE_URL",
    )?;
    let placeholder_env = env_var_name(
        &f.require("placeholder_env", "placeholder_env: MY_API_KEY")?,
        "MY_API_KEY",
    )?;
    f.finish()?;
    Ok(ProxyPreset {
        name,
        header,
        format,
        upstream,
        port,
        path_prefix,
        base_url_env,
        placeholder_env,
    })
}

fn env_var_name(field: &Field<'_>, example: &str) -> Result<EnvVarName, SchemaError> {
    let raw = literal(field, example)?;
    EnvVarName::parse(raw).map_err(|reason| {
        invalid(
            field,
            Invalid {
                reason,
                fix: format!("{example} のように環境変数名を書いてください。"),
            },
        )
    })
}

fn reject_preset_prefix_collisions(presets: &[ProxyPreset]) -> Result<(), SchemaError> {
    for (index, preset) in presets.iter().enumerate() {
        if let Some(earlier) = presets[..index]
            .iter()
            .find(|other| path_prefixes_overlap(&preset.path_prefix, &other.path_prefix))
        {
            return Err(SchemaError::new(
                Kind::InvalidValue,
                FieldPath::root()
                    .field("proxy_presets")
                    .index(index)
                    .field("path_prefix"),
                None,
                format!(
                    "path_prefix \"{}\" は proxy_presets の \"{}\" （{}）と重なります。",
                    preset.path_prefix, earlier.name, earlier.path_prefix
                ),
                "重ならない path_prefix にしてください。".to_owned(),
            ));
        }
    }
    Ok(())
}

fn default_approvals() -> Approvals {
    Approvals {
        default: ApprovalDefault::RequiredForIrreversible,
        approvers: Vec::new(),
        timeout: DEFAULT_APPROVAL_TIMEOUT,
    }
}

fn approvals(field: &Field<'_>) -> Result<Approvals, SchemaError> {
    let mut f = Fields::of(field, &["default", "approvers", "timeout"])?;
    let defaults = default_approvals();
    let default = f
        .take("default")
        .map(|d| keyword(&d))
        .transpose()?
        .unwrap_or(defaults.default);
    let approvers = optional_list(f.take("approvers"), |a| nonempty_text(a, "team:platform"))?;
    let timeout = f
        .take("timeout")
        .map(|t| parsed(&t, "24h", Duration::parse))
        .transpose()?
        .unwrap_or(defaults.timeout);
    f.finish()?;
    Ok(Approvals {
        default,
        approvers,
        timeout,
    })
}

fn limits(field: &Field<'_>) -> Result<DraftLimits, SchemaError> {
    let mut f = Fields::of(field, &["cost", "time", "tool_calls"])?;
    let cost = match f.take("cost") {
        Some(c) => {
            let mut cf = Fields::of(&c, &["per_task_usd", "per_day_usd"])?;
            let usd = |field: Field<'_>| -> Result<Usd, SchemaError> {
                Usd::new(number(&field, "2.00")?).map_err(|err| invalid(&field, err))
            };
            let per_task_usd = cf.take("per_task_usd").map(usd).transpose()?;
            let per_day_usd = cf.take("per_day_usd").map(usd).transpose()?;
            cf.finish()?;
            DraftCostLimits {
                per_task_usd,
                per_day_usd,
            }
        }
        None => DraftCostLimits {
            per_task_usd: None,
            per_day_usd: None,
        },
    };
    let time = match f.take("time") {
        Some(t) => {
            let mut tf = Fields::of(&t, &["per_task"])?;
            let per_task = tf
                .take("per_task")
                .map(|p| parsed(&p, "30m", Duration::parse))
                .transpose()?;
            tf.finish()?;
            DraftTimeLimits { per_task }
        }
        None => DraftTimeLimits { per_task: None },
    };
    let tool_calls = match f.take("tool_calls") {
        Some(t) => {
            let mut tf = Fields::of(&t, &["per_task"])?;
            let per_task = match tf.take("per_task") {
                Some(p) => {
                    let value = integer(&p, "200")?;
                    u32::try_from(value).map_err(|_| {
                        invalid(
                            &p,
                            Invalid {
                                reason: format!(
                                    "tool呼び出し回数の上限 {value} は範囲外です。0以上の整数を書きます。"
                                ),
                                fix: "per_task: 200 のように書いてください。".to_owned(),
                            },
                        )
                    })?
                }
                None => DEFAULT_TOOL_CALLS_PER_TASK,
            };
            tf.finish()?;
            ToolCallLimits { per_task }
        }
        None => ToolCallLimits {
            per_task: DEFAULT_TOOL_CALLS_PER_TASK,
        },
    };
    f.finish()?;
    Ok(DraftLimits {
        cost,
        time,
        tool_calls,
    })
}

fn verification(field: &Field<'_>) -> Result<Verification, SchemaError> {
    let mut f = Fields::of(field, &["policy_tests", "injection_tests", "eval"])?;
    let policy_tests = f
        .take("policy_tests")
        .map(|p| nonempty_text(&p, "./tests/policy/"))
        .transpose()?;
    let injection_tests = f
        .take("injection_tests")
        .map(|p| nonempty_text(&p, "./tests/injection/"))
        .transpose()?;
    let eval = f.take("eval").map(|e| eval(&e)).transpose()?;
    f.finish()?;
    Ok(Verification {
        policy_tests,
        injection_tests,
        eval,
    })
}

fn eval(field: &Field<'_>) -> Result<Eval, SchemaError> {
    let mut f = Fields::of(field, &["command", "required_on_permission_increase"])?;
    let command = argv(&f.require("command", "command: [\"promptfoo\", \"eval\"]")?)?;
    let required_on_permission_increase = f
        .take("required_on_permission_increase")
        .map(|r| boolean(&r, "true"))
        .transpose()?
        .unwrap_or(true);
    f.finish()?;
    Ok(Eval {
        command,
        required_on_permission_increase,
    })
}

fn boundary(field: &Field<'_>) -> Result<BoundaryRef, SchemaError> {
    let mut f = Fields::of(field, &["ref"])?;
    let reference = nonempty_text(
        &f.require("ref", "ref: ./boundary.yaml")?,
        "./boundary.yaml",
    )?;
    f.finish()?;
    Ok(BoundaryRef { reference })
}

fn waiver(field: &Field<'_>) -> Result<Waiver, SchemaError> {
    let mut f = Fields::of(field, &["rule", "path", "reason", "expires", "approved_by"])?;
    let rule_field = f.require("rule", "rule: HARNESS-E005")?;
    let rule_raw = literal(&rule_field, "HARNESS-E005")?;
    let rule = RuleId::parse(rule_raw).ok_or_else(|| {
        invalid(
            &rule_field,
            Invalid {
                reason: format!("\"{rule_raw}\" は既知のルールIDではありません。"),
                fix: format!(
                    "rule: {} のように、{}- で始まるルールIDを書いてください。",
                    RuleId::EgressWildcard,
                    names::RULE_ID_PREFIX
                ),
            },
        )
    })?;
    let path_field = f.require("path", "path: runtime.network.egress[2]")?;
    let path_raw = literal(&path_field, "runtime.network.egress[2]")?;
    let path = FieldPath::parse(path_raw).map_err(|err| {
        invalid(
            &path_field,
            Invalid {
                reason: format!(
                    "\"{path_raw}\" はフィールドパスの形式ではありません（{}文字目）。",
                    path_raw[..err.offset].chars().count() + 1
                ),
                fix: "path: runtime.network.egress[2] のように、フィールド名と添字（[0] など）で書いてください。"
                    .to_owned(),
            },
        )
    })?;
    let reason = nonempty_literal(
        &f.require("reason", "reason: ...")?,
        "社内プロキシ配下のため",
    )?;
    let expires = parsed(
        &f.require("expires", "expires: 2027-03-31")?,
        "2027-03-31",
        Date::parse,
    )?;
    let approved_by = nonempty_literal(
        &f.require("approved_by", "approved_by: platform-team")?,
        "platform-team",
    )?;
    f.finish()?;
    Ok(Waiver {
        rule,
        path,
        reason,
        expires,
        approved_by,
    })
}

#[cfg(test)]
mod tests {
    use crate::diagnostic::RuleId;
    use crate::manifest::error::{Location, SchemaError, SchemaErrorKind as Kind};
    use crate::manifest::interpolation::Text;
    use crate::manifest::model::{
        Approval, ApprovalDefault, Backend, CommandSpec, CredentialSource, Dns, DnsFilter, Draft,
        FsAccess, Inject, InputTrust, Lifetime, Manifest, MountMode, NetworkAccess, PresetName,
        Provider, Purpose, Reversibility, Scope, ToolSource,
    };
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;
    use crate::manifest::values::Name;

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    const SAFE_WAIVERS: &str =
        "waivers: []                  # §6.4。例外許可は理由と期限つきでここに書く";
    const WAIVER: &str = "waivers:
  - rule: HARNESS-E005
    path: runtime.network.egress[1]
    reason: 社内プロキシ配下のサブドメインが不定のため
    expires: 2027-03-31
    approved_by: platform-team";

    /// The safe example with a waiver, so that every object appears once.
    fn full() -> String {
        replace_line(SAFE, SAFE_WAIVERS, WAIVER)
    }

    fn decode(text: &str) -> Manifest<Draft> {
        match parse_manifest(text) {
            Ok(parsed) => parsed.manifest,
            Err(err) => panic!("unexpected schema error: {err:?}"),
        }
    }

    fn error(text: &str) -> SchemaError {
        match parse_manifest(text) {
            Ok(parsed) => panic!("expected a schema error, got {:?}", parsed.manifest),
            Err(err) => err,
        }
    }

    #[track_caller]
    fn assert_error(text: &str, kind: Kind, path: &str) -> SchemaError {
        let err = error(text);
        assert_eq!(
            (err.kind, err.path.to_string().as_str()),
            (kind, path),
            "{err:#?}"
        );
        assert!(!err.reason.is_empty(), "{err:#?}");
        assert!(!err.fix.is_empty(), "{err:#?}");
        err
    }

    #[track_caller]
    fn replace_line(base: &str, old: &str, new: &str) -> String {
        let mut found = false;
        let mut out = String::new();
        for line in base.lines() {
            if !found && line == old {
                found = true;
                if !new.is_empty() {
                    out.push_str(new);
                    out.push('\n');
                }
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        assert!(found, "line not found: {old:?}");
        out
    }

    #[track_caller]
    fn insert_after(base: &str, anchor: &str, new: &str) -> String {
        replace_line(base, anchor, &format!("{anchor}\n{new}"))
    }

    fn text(raw: &str) -> Text {
        Text::parse(raw).unwrap()
    }

    fn argv(source: &ToolSource<CommandSpec>) -> Vec<String> {
        match source {
            ToolSource::Mcp {
                command: CommandSpec::Argv(argv),
            }
            | ToolSource::Local {
                command: CommandSpec::Argv(argv),
            } => std::iter::once(&argv.program)
                .chain(&argv.args)
                .map(|t| t.as_str().to_owned())
                .collect(),
            other => panic!("expected an argv command, got {other:?}"),
        }
    }

    #[test]
    fn safe_example_metadata_and_model_follow_the_manifest() {
        let m = decode(SAFE);

        assert_eq!(m.metadata.name.as_str(), "doc-summarizer");
        assert_eq!(
            m.metadata.description.as_str(),
            "社内文書検索と要約。外部送信は承認必須。"
        );

        assert_eq!(m.model.provider, Provider::Anthropic);
        assert_eq!(m.model.name.as_str(), "claude-sonnet-4-5");
        assert_eq!(
            m.model.credential.as_ref().map(Name::as_str),
            Some("anthropic-api-key")
        );
        assert_eq!(m.model.endpoint, None);
    }

    #[test]
    fn safe_example_runtime_follows_the_manifest() {
        let m = decode(SAFE);
        let runtime = &m.runtime;
        assert_eq!(runtime.backend, Backend::Docker);
        assert_eq!(
            runtime.image.text().as_str(),
            "ghcr.io/example/agent-runtime:1.4.0"
        );
        assert_eq!(runtime.resources.cpu.millis(), 1000);
        assert_eq!(runtime.resources.memory.bytes(), 2 << 30);
        assert_eq!(runtime.resources.timeout.seconds(), 1800);
        assert_eq!(runtime.filesystem.workspace.path.as_str(), "./workspace");
        assert_eq!(runtime.filesystem.workspace.mode, FsAccess::ReadWrite);
        assert_eq!(runtime.filesystem.mounts.len(), 1);
        assert_eq!(runtime.filesystem.mounts[0].path.as_str(), "./docs");
        assert_eq!(runtime.filesystem.mounts[0].mode, MountMode::ReadOnly);
        assert_eq!(runtime.filesystem.tmp_size.bytes(), 512 << 20);
        let egress = &runtime.network.egress;
        assert_eq!(egress.len(), 2);
        assert_eq!(egress[0].host.text().as_str(), "api.anthropic.com");
        assert_eq!(egress[0].port.get(), 443);
        assert_eq!(egress[0].purpose, Purpose::ModelApi);
        assert_eq!(egress[1].host.text().as_str(), "slack.com");
        assert_eq!(egress[1].purpose.to_string(), "tool:slack-draft");
        assert_eq!(runtime.network.dns, Dns::Restricted);
    }

    #[test]
    fn safe_example_tools_follow_the_manifest() {
        let m = decode(SAFE);
        assert_eq!(m.tools.len(), 2);
        let search = &m.tools[0];
        assert_eq!(search.name.as_str(), "doc-search");
        assert_eq!(argv(&search.source), ["doc-search-mcp", "--readonly"]);
        assert_eq!(search.permissions.filesystem, FsAccess::ReadOnly);
        assert_eq!(search.permissions.network, NetworkAccess::NoNetwork);
        assert_eq!(search.permissions.irreversible, Reversibility::Reversible);
        assert_eq!(search.input_trust, InputTrust::Trusted);
        assert!(search.credentials.is_empty());
        assert_eq!(search.approval, Approval::NotRequired);
        let draft = &m.tools[1];
        assert_eq!(draft.name.as_str(), "slack-draft");
        assert_eq!(argv(&draft.source), ["slack-mcp"]);
        assert_eq!(draft.permissions.filesystem, FsAccess::NoAccess);
        assert_eq!(draft.permissions.network, NetworkAccess::EgressDeclared);
        assert_eq!(draft.permissions.irreversible, Reversibility::Irreversible);
        assert_eq!(
            draft
                .credentials
                .iter()
                .map(Name::as_str)
                .collect::<Vec<_>>(),
            ["slack-bot-token"]
        );
        assert_eq!(draft.approval, Approval::Required);
        assert!(draft.requires_scope.is_empty());
    }

    #[test]
    fn safe_example_credentials_and_approvals_follow_the_manifest() {
        let m = decode(SAFE);
        assert_eq!(m.credentials.len(), 2);
        let key = &m.credentials[0];
        assert_eq!(key.name.as_str(), "anthropic-api-key");
        assert!(
            matches!(&key.source, CredentialSource::Env { var } if var.as_str() == "ANTHROPIC_API_KEY")
        );
        assert_eq!(key.scope, Scope("model-api".into()));
        assert_eq!(key.lifetime, Lifetime::Session);
        assert_eq!(key.inject, Inject::EgressProxy);
        assert_eq!(key.preset, Some(PresetName::ClaudeCode));
        let token = &m.credentials[1];
        assert_eq!(token.scope.0, "slack:chat:write:draft-only");
        assert!(
            matches!(token.lifetime, Lifetime::ShortLived { max_ttl } if max_ttl.seconds() == 3600)
        );
        assert_eq!(token.inject, Inject::Env);
        assert_eq!(token.preset, None);
        assert!(m.proxy_presets.is_empty());

        assert_eq!(
            m.approvals.default,
            ApprovalDefault::RequiredForIrreversible
        );
        assert_eq!(m.approvals.approvers, [text("team:platform")]);
        assert_eq!(m.approvals.timeout.seconds(), 86_400);
    }

    #[test]
    fn safe_example_limits_verification_and_boundary_follow_the_manifest() {
        let m = decode(SAFE);
        let limits = m.limits.as_ref().unwrap();
        assert!((limits.cost.per_task_usd.unwrap().get() - 2.0).abs() < f64::EPSILON);
        assert!((limits.cost.per_day_usd.unwrap().get() - 50.0).abs() < f64::EPSILON);
        assert_eq!(limits.time.per_task.unwrap().seconds(), 1800);
        assert_eq!(limits.tool_calls.per_task, 200);

        assert_eq!(
            m.verification.policy_tests.as_ref().map(Text::as_str),
            Some("./tests/policy/")
        );
        assert_eq!(
            m.verification.injection_tests.as_ref().map(Text::as_str),
            Some("./tests/injection/")
        );
        let eval = m.verification.eval.as_ref().unwrap();
        assert_eq!(eval.command.program.as_str(), "promptfoo");
        assert_eq!(
            eval.command
                .args
                .iter()
                .map(Text::as_str)
                .collect::<Vec<_>>(),
            ["eval", "-c", "eval.yaml"]
        );
        assert!(eval.required_on_permission_increase);

        assert_eq!(
            m.boundary.as_ref().map(|b| b.reference.as_str()),
            Some("./boundary.yaml")
        );
        assert!(m.waivers.is_empty());
    }

    #[test]
    fn waivers_and_optional_tool_fields_are_read() {
        let text = insert_after(
            &full(),
            "    approval: required       # required | none。irreversible=trueなら必須",
            "    requires_scope: [\"slack:chat:write:draft-only\"]\n    description: Slackの下書きを作る",
        );
        let m = decode(&text);
        assert_eq!(
            m.tools[1].requires_scope,
            [Scope("slack:chat:write:draft-only".into())]
        );
        assert_eq!(m.tools[1].description.as_str(), "Slackの下書きを作る");

        let waiver = &m.waivers[0];
        assert_eq!(waiver.rule, RuleId::EgressWildcard);
        assert_eq!(waiver.path.to_string(), "runtime.network.egress[1]");
        assert_eq!(waiver.reason, "社内プロキシ配下のサブドメインが不定のため");
        assert_eq!(waiver.expires.to_string(), "2027-03-31");
        assert_eq!(waiver.approved_by, "platform-team");
    }

    #[test]
    fn minimal_manifest_gets_safe_defaults() {
        let m = decode(MINIMAL);
        assert_eq!(m.metadata.description.as_str(), "");
        assert_eq!(m.model.provider, Provider::Local);
        assert_eq!(m.model.credential, None);
        assert_eq!(m.runtime.resources.cpu.millis(), 1000);
        assert_eq!(m.runtime.resources.memory.bytes(), 2 << 30);
        assert_eq!(m.runtime.filesystem.workspace.path.as_str(), "./workspace");
        assert_eq!(m.runtime.filesystem.workspace.mode, FsAccess::ReadWrite);
        assert!(m.runtime.filesystem.mounts.is_empty());
        assert_eq!(m.runtime.filesystem.tmp_size.bytes(), 512 << 20);
        assert!(m.runtime.network.egress.is_empty());
        assert_eq!(m.runtime.network.dns, Dns::Restricted);
        assert!(m.tools.is_empty());
        assert!(m.credentials.is_empty());
        assert_eq!(
            m.approvals.default,
            ApprovalDefault::RequiredForIrreversible
        );
        assert!(m.approvals.approvers.is_empty());
        assert_eq!(m.approvals.timeout.seconds(), 86_400);
        let limits = m.limits.as_ref().unwrap();
        assert!((limits.cost.per_task_usd.unwrap().get() - 1.0).abs() < f64::EPSILON);
        assert_eq!(limits.cost.per_day_usd, None);
        assert_eq!(limits.tool_calls.per_task, 200);
        assert_eq!(m.verification.policy_tests, None);
        assert_eq!(m.verification.injection_tests, None);
        assert_eq!(m.verification.eval, None);
        assert_eq!(m.boundary, None);
        assert!(m.waivers.is_empty());
    }

    #[test]
    fn omitted_tool_fields_default_to_the_safe_side() {
        let m = decode(&format!(
            "{MINIMAL}tools:\n  - name: fetcher\n    source: local\n    command: [fetch]\n"
        ));
        let tool = &m.tools[0];
        assert_eq!(argv(&tool.source), ["fetch"]);
        assert_eq!(tool.permissions.filesystem, FsAccess::NoAccess);
        assert_eq!(tool.permissions.network, NetworkAccess::NoNetwork);
        assert_eq!(tool.permissions.irreversible, Reversibility::Reversible);
        assert_eq!(tool.input_trust, InputTrust::Untrusted);
        assert!(tool.credentials.is_empty());
        assert_eq!(tool.approval, Approval::NotRequired);
        assert!(tool.requires_scope.is_empty());
        assert_eq!(tool.description.as_str(), "");
    }

    #[test]
    fn omitted_mount_egress_credential_and_eval_fields_get_defaults() {
        let text = insert_after(
            MINIMAL,
            "    timeout: 30m",
            "  filesystem:\n    mounts:\n      - path: ./data\n  network:\n    egress:\n      - host: api.example.com\n        purpose: model-api",
        );
        let text = format!(
            "{text}credentials:\n  - name: key\n    source: env\n    env: KEY\n    scope: model-api\nverification:\n  eval:\n    command: [run-eval]\n"
        );
        let m = decode(&text);
        assert_eq!(m.runtime.filesystem.mounts[0].mode, MountMode::ReadOnly);
        assert_eq!(m.runtime.network.egress[0].port.get(), 443);
        assert_eq!(m.credentials[0].lifetime, Lifetime::Session);
        assert_eq!(m.credentials[0].inject, Inject::EgressProxy);
        assert_eq!(m.credentials[0].preset, None);
        assert!(m.verification.eval.unwrap().required_on_permission_increase);
    }

    #[test]
    fn broken_example_is_structurally_valid_and_keeps_its_defects() {
        let m = decode(BROKEN);
        assert_eq!(m.limits, None);
        assert_eq!(
            m.tools[0].source,
            ToolSource::Mcp {
                command: CommandSpec::Shell(text("mail-mcp --all"))
            }
        );
        assert_eq!(argv(&m.tools[1].source), ["slack-mcp", "send"]);
        assert_eq!(m.tools[1].approval, Approval::NotRequired);
        assert_eq!(m.tools[1].input_trust, InputTrust::Untrusted);
        assert_eq!(m.runtime.filesystem.mounts[0].path.as_str(), "~/.ssh");
        assert_eq!(m.runtime.filesystem.mounts[0].mode, MountMode::ReadWrite);
        assert_eq!(
            m.runtime.network.egress[0].host.text().as_str(),
            "*.example.com"
        );
        assert_eq!(m.runtime.network.egress[0].port.get(), 443);
        assert_eq!(m.credentials[1].scope.0, "gmail:full-access");
        assert_eq!(m.credentials[0].inject, Inject::Env);
    }

    #[test]
    fn unknown_fields_are_rejected_at_every_level() {
        let full = full();
        for (anchor, line, path) in [
            ("kind: AgentEnvironment", "extra: 1", "extra"),
            ("  name: doc-summarizer", "  labels: {}", "metadata.labels"),
            ("metadata:", "  <<: {}", "metadata.<<"),
            (
                "  name: claude-sonnet-4-5",
                "  temperature: 0",
                "model.temperature",
            ),
            (
                "  backend: docker",
                "  backend_config: {}",
                "runtime.backend_config",
            ),
            ("    memory: 2Gi", "    gpu: \"1\"", "runtime.resources.gpu"),
            (
                "    tmp_size: 512Mi",
                "    tmpsize: 1Gi",
                "runtime.filesystem.tmpsize",
            ),
            (
                "      path: ./workspace",
                "      readonly: true",
                "runtime.filesystem.workspace.readonly",
            ),
            (
                "      - path: ./docs",
                "        recursive: true",
                "runtime.filesystem.mounts[0].recursive",
            ),
            ("  network:", "    proxy: none", "runtime.network.proxy"),
            (
                "        purpose: tool:slack-draft",
                "        protocol: tcp",
                "runtime.network.egress[1].protocol",
            ),
            (
                "    command: [\"doc-search-mcp\", \"--readonly\"]",
                "    input_trsut: untrusted",
                "tools[0].input_trsut",
            ),
            (
                "      network: egress-declared",
                "      shell: true",
                "tools[1].permissions.shell",
            ),
            (
                "    max_ttl: 1h",
                "    value: xoxb-123",
                "credentials[1].value",
            ),
            (
                "  default: required-for-irreversible",
                "  bypass: true",
                "approvals.bypass",
            ),
            ("limits:", "  memory: 1Gi", "limits.memory"),
            (
                "    per_day_usd: 50.00",
                "    per_month_usd: 100",
                "limits.cost.per_month_usd",
            ),
            ("  time:", "    per_day: 8h", "limits.time.per_day"),
            (
                "  tool_calls:",
                "    per_day: 1000",
                "limits.tool_calls.per_day",
            ),
            ("verification:", "  skip: true", "verification.skip"),
            (
                "    required_on_permission_increase: true",
                "    timeout: 1h",
                "verification.eval.timeout",
            ),
            ("boundary:", "  inline: {}", "boundary.inline"),
            (
                "    approved_by: platform-team",
                "    scope: all",
                "waivers[0].scope",
            ),
        ] {
            assert_error(&insert_after(&full, anchor, line), Kind::UnknownField, path);
        }
    }

    #[test]
    fn unknown_field_points_at_the_key_and_suggests_the_intended_one() {
        let text = insert_after(
            SAFE,
            "    command: [\"doc-search-mcp\", \"--readonly\"]",
            "    input_trsut: untrusted",
        );
        let err = assert_error(&text, Kind::UnknownField, "tools[0].input_trsut");
        assert_eq!(
            err.location,
            Some(Location {
                line: 42,
                column: 5
            })
        );
        assert!(err.reason.contains("input_trsut"), "{}", err.reason);
        assert!(err.fix.contains("input_trust"), "{}", err.fix);
    }

    #[test]
    fn duplicate_keys_are_rejected_through_the_whole_pipeline() {
        let text = insert_after(
            SAFE,
            "    input_trust: trusted     # trusted | untrusted",
            "    input_trust: untrusted",
        );
        assert_error(&text, Kind::DuplicateKey, "tools[0].input_trust");
    }

    #[test]
    fn values_outside_each_enum_are_rejected() {
        for (old, new, path) in [
            (
                "  provider: anthropic        # openai | anthropic | local | custom",
                "  provider: gemini",
                "model.provider",
            ),
            (
                "  backend: docker",
                "  backend: kubernetes",
                "runtime.backend",
            ),
            ("  backend: docker", "  backend: Docker", "runtime.backend"),
            (
                "      mode: read-write       # read-only | read-write | none",
                "      mode: write",
                "runtime.filesystem.workspace.mode",
            ),
            (
                "        mode: read-only",
                "        mode: none",
                "runtime.filesystem.mounts[0].mode",
            ),
            (
                "    dns: restricted          # restricted | open。既定restricted",
                "    dns: closed",
                "runtime.network.dns",
            ),
            (
                "    source: mcp              # mcp | local | http",
                "    source: grpc",
                "tools[0].source",
            ),
            (
                "      filesystem: read-only",
                "      filesystem: rw",
                "tools[0].permissions.filesystem",
            ),
            (
                "      network: none",
                "      network: all",
                "tools[0].permissions.network",
            ),
            (
                "    input_trust: trusted     # trusted | untrusted",
                "    input_trust: semi",
                "tools[0].input_trust",
            ),
            (
                "    approval: required       # required | none。irreversible=trueなら必須",
                "    approval: optional",
                "tools[1].approval",
            ),
            (
                "    source: env              # env | file | vault-ref",
                "    source: keychain",
                "credentials[0].source",
            ),
            (
                "    lifetime: session        # session | short-lived | long-lived",
                "    lifetime: forever",
                "credentials[0].lifetime",
            ),
            (
                "    inject: egress-proxy     # egress-proxy | env | file",
                "    inject: header",
                "credentials[0].inject",
            ),
            (
                "  default: required-for-irreversible",
                "  default: never",
                "approvals.default",
            ),
        ] {
            assert_error(&replace_line(SAFE, old, new), Kind::InvalidEnum, path);
        }
    }

    #[test]
    fn enum_error_lists_the_allowed_values_and_suggests_the_closest() {
        let err = assert_error(
            &replace_line(SAFE, "  backend: docker", "  backend: Docker"),
            Kind::InvalidEnum,
            "runtime.backend",
        );
        assert!(err.reason.contains("Docker"), "{}", err.reason);
        assert!(err.fix.contains("docker"), "{}", err.fix);

        let err = assert_error(
            &replace_line(SAFE, "      network: none", "      network: all"),
            Kind::InvalidEnum,
            "tools[0].permissions.network",
        );
        assert!(err.reason.contains("egress-declared"), "{}", err.reason);
    }

    #[test]
    fn yaml_1_1_booleans_are_not_booleans() {
        let err = assert_error(
            &replace_line(SAFE, "      irreversible: false", "      irreversible: no"),
            Kind::TypeMismatch,
            "tools[0].permissions.irreversible",
        );
        assert!(err.reason.contains("no"), "{}", err.reason);
        assert!(err.fix.contains("false"), "{}", err.fix);

        assert_error(
            &replace_line(
                SAFE,
                "      irreversible: true     # 外部送信に相当する",
                "      irreversible: on",
            ),
            Kind::TypeMismatch,
            "tools[1].permissions.irreversible",
        );

        let m = decode(&replace_line(
            SAFE,
            "  name: claude-sonnet-4-5",
            "  name: on",
        ));
        assert_eq!(m.model.name.as_str(), "on");
        let m = decode(&replace_line(SAFE, "  name: doc-summarizer", "  name: no"));
        assert_eq!(m.metadata.name.as_str(), "no");
    }

    #[test]
    fn values_of_the_wrong_type_are_rejected() {
        for (old, new, path) in [
            (
                "      irreversible: true     # 外部送信に相当する",
                "      irreversible: \"true\"",
                "tools[1].permissions.irreversible",
            ),
            (
                "        port: 443",
                "        port: \"443\"",
                "runtime.network.egress[0].port",
            ),
            (
                "    per_task_usd: 2.00       # 必須",
                "    per_task_usd: \"2.00\"",
                "limits.cost.per_task_usd",
            ),
            ("    cpu: \"1\"", "    cpu: 1", "runtime.resources.cpu"),
            ("  name: claude-sonnet-4-5", "  name: 5", "model.name"),
            (
                "    credentials: []",
                "    credentials: slack-bot-token",
                "tools[0].credentials",
            ),
            (
                "    per_task: 200",
                "    per_task: 2.5",
                "limits.tool_calls.per_task",
            ),
            (
                "  description: 社内文書検索と要約。外部送信は承認必須。",
                "  description:",
                "metadata.description",
            ),
            (
                "  approvers: [\"team:platform\"]",
                "  approvers: team:platform",
                "approvals.approvers",
            ),
            (
                "    command: [\"slack-mcp\"]",
                "    command: {program: slack-mcp}",
                "tools[1].command",
            ),
            (
                "    command: [\"slack-mcp\"]",
                "    command: [slack-mcp, 8080]",
                "tools[1].command[1]",
            ),
        ] {
            assert_error(&replace_line(SAFE, old, new), Kind::TypeMismatch, path);
        }
        assert_error(
            &format!("{MINIMAL}tools: {{}}\n"),
            Kind::TypeMismatch,
            "tools",
        );
        assert_error(
            &format!("{MINIMAL}credentials: none\n"),
            Kind::TypeMismatch,
            "credentials",
        );
        assert_error(
            &MINIMAL.replace(
                "metadata:\n  name: minimal-agent\n",
                "metadata: minimal-agent\n",
            ),
            Kind::TypeMismatch,
            "metadata",
        );
        let without_limits = MINIMAL.split("limits:").next().unwrap();
        assert_error(
            &format!("{without_limits}limits:\n"),
            Kind::TypeMismatch,
            "limits",
        );
        assert_error("- a\n", Kind::TypeMismatch, "");
        assert_error("~\n", Kind::Empty, "");
    }

    #[test]
    fn type_error_on_a_number_suggests_quoting() {
        let err = assert_error(
            &replace_line(SAFE, "    cpu: \"1\"", "    cpu: 1"),
            Kind::TypeMismatch,
            "runtime.resources.cpu",
        );
        assert!(err.reason.contains("整数"), "{}", err.reason);
        assert!(err.fix.contains("\"1\""), "{}", err.fix);
    }

    /// (line, replacement, path) of values with the right type but the wrong form.
    const MALFORMED: &[(&str, &str, &str)] = &[
        (
            "    timeout: 30m             # 1タスクの上限時間。必須",
            "    timeout: 30 minutes",
            "runtime.resources.timeout",
        ),
        (
            "    memory: 2Gi",
            "    memory: 2GB",
            "runtime.resources.memory",
        ),
        (
            "    tmp_size: 512Mi",
            "    tmp_size: 0Mi",
            "runtime.filesystem.tmp_size",
        ),
        ("    cpu: \"1\"", "    cpu: \"0\"", "runtime.resources.cpu"),
        (
            "        port: 443",
            "        port: 0",
            "runtime.network.egress[0].port",
        ),
        (
            "        port: 443",
            "        port: 70000",
            "runtime.network.egress[0].port",
        ),
        (
            "  name: doc-summarizer",
            "  name: Doc_Summarizer",
            "metadata.name",
        ),
        (
            "  - name: doc-search",
            "  - name: Doc Search",
            "tools[0].name",
        ),
        (
            "  - name: anthropic-api-key",
            "  - name: Anthropic",
            "credentials[0].name",
        ),
        (
            "  credential: anthropic-api-key",
            "  credential: Anthropic",
            "model.credential",
        ),
        (
            "    credentials: [slack-bot-token]",
            "    credentials: [Slack]",
            "tools[1].credentials[0]",
        ),
        (
            "        purpose: model-api",
            "        purpose: model",
            "runtime.network.egress[0].purpose",
        ),
        (
            "        purpose: tool:slack-draft",
            "        purpose: tools:slack-draft",
            "runtime.network.egress[1].purpose",
        ),
        (
            "        purpose: tool:slack-draft",
            "        purpose: tool:Slack_Draft",
            "runtime.network.egress[1].purpose",
        ),
        (
            "  image: ghcr.io/example/agent-runtime:1.4.0",
            "  image: ghcr.io/example/agent-runtime",
            "runtime.image",
        ),
        (
            "      - host: api.anthropic.com",
            "      - host: https://api.anthropic.com",
            "runtime.network.egress[0].host",
        ),
        (
            "    env: ANTHROPIC_API_KEY",
            "    env: 1BAD",
            "credentials[0].env",
        ),
        (
            "    max_ttl: 1h",
            "    max_ttl: 1 hour",
            "credentials[1].max_ttl",
        ),
        (
            "    per_task_usd: 2.00       # 必須",
            "    per_task_usd: .inf",
            "limits.cost.per_task_usd",
        ),
        (
            "    per_task: 200",
            "    per_task: -1",
            "limits.tool_calls.per_task",
        ),
        ("  timeout: 24h", "  timeout: forever", "approvals.timeout"),
        (
            "    command: [\"slack-mcp\"]",
            "    command: []",
            "tools[1].command",
        ),
        (
            "    command: [\"slack-mcp\"]",
            "    command: [\"\"]",
            "tools[1].command[0]",
        ),
        (
            "    scope: model-api",
            "    scope: \"\"",
            "credentials[0].scope",
        ),
        (
            "  approvers: [\"team:platform\"]",
            "  approvers: [\"\"]",
            "approvals.approvers[0]",
        ),
        (
            "  ref: ./boundary.yaml       # §3.2.7。組織・チームの上限。planでsubset解析する",
            "  ref: \"\"",
            "boundary.ref",
        ),
        (
            "    expires: 2027-03-31",
            "    expires: 2027-02-30",
            "waivers[0].expires",
        ),
        (
            "  - rule: HARNESS-E005",
            "  - rule: HARNESS-E999",
            "waivers[0].rule",
        ),
        (
            "  - rule: HARNESS-E005",
            "  - rule: E005",
            "waivers[0].rule",
        ),
        (
            "    path: runtime.network.egress[1]",
            "    path: tools[slack-send]",
            "waivers[0].path",
        ),
        (
            "    reason: 社内プロキシ配下のサブドメインが不定のため",
            "    reason: \"\"",
            "waivers[0].reason",
        ),
    ];

    #[test]
    fn malformed_values_are_rejected() {
        let full = full();
        for &(old, new, path) in MALFORMED {
            let base = if path.starts_with("waivers") {
                full.as_str()
            } else {
                SAFE
            };
            assert_error(&replace_line(base, old, new), Kind::InvalidValue, path);
        }
        assert_error(
            &format!("{MINIMAL}tools:\n  - name: api\n    source: http\n    url: example.com\n"),
            Kind::InvalidValue,
            "tools[0].url",
        );
    }

    #[test]
    fn conditionally_required_fields_are_enforced() {
        assert_error(
            &replace_line(MINIMAL, "  provider: local", "  provider: openai"),
            Kind::MissingField,
            "model.credential",
        );
        for (tool, kind, path) in [
            ("    source: mcp\n", Kind::MissingField, "tools[0].command"),
            (
                "    source: local\n",
                Kind::MissingField,
                "tools[0].command",
            ),
            ("    source: http\n", Kind::MissingField, "tools[0].url"),
            (
                "    source: http\n    url: https://x.example\n    command: [x]\n",
                Kind::ForbiddenField,
                "tools[0].command",
            ),
            (
                "    source: mcp\n    command: [x]\n    url: https://x.example\n",
                Kind::ForbiddenField,
                "tools[0].url",
            ),
        ] {
            assert_error(&format!("{MINIMAL}tools:\n  - name: t\n{tool}"), kind, path);
        }
        for (credential, kind, path) in [
            (
                "    source: env\n",
                Kind::MissingField,
                "credentials[0].env",
            ),
            (
                "    source: file\n",
                Kind::MissingField,
                "credentials[0].path",
            ),
            (
                "    source: vault-ref\n",
                Kind::MissingField,
                "credentials[0].ref",
            ),
            (
                "    source: env\n    env: K\n    path: ./k\n",
                Kind::ForbiddenField,
                "credentials[0].path",
            ),
            (
                "    source: file\n    path: ./k\n    env: K\n",
                Kind::ForbiddenField,
                "credentials[0].env",
            ),
            (
                "    source: env\n    env: K\n    lifetime: short-lived\n",
                Kind::MissingField,
                "credentials[0].max_ttl",
            ),
            (
                "    source: env\n    env: K\n    max_ttl: 1h\n",
                Kind::ForbiddenField,
                "credentials[0].max_ttl",
            ),
            (
                "    source: env\n    env: K\n    lifetime: long-lived\n    max_ttl: 1h\n",
                Kind::ForbiddenField,
                "credentials[0].max_ttl",
            ),
        ] {
            assert_error(
                &format!("{MINIMAL}credentials:\n  - name: k\n    scope: s\n{credential}"),
                kind,
                path,
            );
        }
        assert_error(
            &insert_after(
                SAFE,
                "  name: claude-sonnet-4-5",
                "  endpoint: https://proxy.example.com",
            ),
            Kind::ForbiddenField,
            "model.endpoint",
        );
        let custom = insert_after(
            &replace_line(
                SAFE,
                "  provider: anthropic        # openai | anthropic | local | custom",
                "  provider: custom",
            ),
            "  name: claude-sonnet-4-5",
            "  endpoint: https://llm.internal.example/v1",
        );
        let m = decode(&custom);
        assert_eq!(
            m.model.endpoint.as_ref().map(|u| u.text().as_str()),
            Some("https://llm.internal.example/v1")
        );
    }

    #[test]
    fn required_fields_are_enforced() {
        let full = full();
        for (line, path) in [
            (
                "        purpose: model-api",
                "runtime.network.egress[0].purpose",
            ),
            (
                "      - host: api.anthropic.com",
                "runtime.network.egress[0].host",
            ),
            (
                "    timeout: 30m             # 1タスクの上限時間。必須",
                "runtime.resources.timeout",
            ),
            ("  name: doc-summarizer", "metadata.name"),
            (
                "  provider: anthropic        # openai | anthropic | local | custom",
                "model.provider",
            ),
            ("  name: claude-sonnet-4-5", "model.name"),
            (
                "  image: ghcr.io/example/agent-runtime:1.4.0",
                "runtime.image",
            ),
            ("  backend: docker", "runtime.backend"),
            ("    scope: model-api", "credentials[0].scope"),
            (
                "    source: mcp              # mcp | local | http",
                "tools[0].source",
            ),
            (
                "    command: [\"promptfoo\", \"eval\", \"-c\", \"eval.yaml\"]",
                "verification.eval.command",
            ),
            (
                "  ref: ./boundary.yaml       # §3.2.7。組織・チームの上限。planでsubset解析する",
                "boundary.ref",
            ),
            ("  - rule: HARNESS-E005", "waivers[0].rule"),
            ("    path: runtime.network.egress[1]", "waivers[0].path"),
            (
                "    reason: 社内プロキシ配下のサブドメインが不定のため",
                "waivers[0].reason",
            ),
            ("    expires: 2027-03-31", "waivers[0].expires"),
            ("    approved_by: platform-team", "waivers[0].approved_by"),
        ] {
            let text = match line {
                "      - host: api.anthropic.com" => replace_line(&full, line, "      - port: 443")
                    .replace(
                        "      - port: 443\n        port: 443\n",
                        "      - port: 443\n",
                    ),
                "  - rule: HARNESS-E005" => replace_line(&full, line, "  - expires: 2027-03-31")
                    .replace("    expires: 2027-03-31\n", ""),
                // `ref` is the only key, and a bare `boundary:` is null, not an empty mapping.
                l if l.starts_with("  ref: ") => {
                    replace_line(&full, line, "").replace("\nboundary:\n", "\nboundary: {}\n")
                }
                _ => replace_line(&full, line, ""),
            };
            assert_error(&text, Kind::MissingField, path);
        }
        assert_error(
            &MINIMAL.replace("  resources:\n    timeout: 30m\n", ""),
            Kind::MissingField,
            "runtime.resources",
        );
        for section in ["metadata", "model", "runtime"] {
            assert_error(
                &remove_section(MINIMAL, section),
                Kind::MissingField,
                section,
            );
        }
    }

    /// Removes a top-level key and its indented block.
    fn remove_section(base: &str, key: &str) -> String {
        let header = format!("{key}:");
        let mut skipping = false;
        let mut out = String::new();
        for line in base.lines() {
            if line == header {
                skipping = true;
                continue;
            }
            if skipping && line.starts_with(' ') {
                continue;
            }
            skipping = false;
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    #[test]
    fn api_version_and_kind_must_match() {
        let err = assert_error(
            &replace_line(SAFE, "apiVersion: harness/v1", "apiVersion: harness/v2"),
            Kind::ApiVersion,
            "apiVersion",
        );
        assert!(err.reason.contains("harness/v2"), "{}", err.reason);
        assert!(err.fix.contains("harness/v1"), "{}", err.fix);
        assert_error(
            &replace_line(SAFE, "apiVersion: harness/v1", ""),
            Kind::MissingField,
            "apiVersion",
        );
        let err = assert_error(
            &replace_line(SAFE, "kind: AgentEnvironment", "kind: AgentBoundary"),
            Kind::Kind,
            "kind",
        );
        assert!(err.fix.contains("AgentEnvironment"), "{}", err.fix);
        assert_error(
            &replace_line(SAFE, "kind: AgentEnvironment", ""),
            Kind::MissingField,
            "kind",
        );
        let v2_with_new_field = insert_after(
            &replace_line(SAFE, "apiVersion: harness/v1", "apiVersion: harness/v2"),
            "kind: AgentEnvironment",
            "sandbox: {}",
        );
        assert_error(&v2_with_new_field, Kind::ApiVersion, "apiVersion");
    }

    #[test]
    fn interpolation_is_checked_and_limited_to_free_text() {
        let m = decode(&replace_line(
            SAFE,
            "  image: ghcr.io/example/agent-runtime:1.4.0",
            "  image: ghcr.io/example/agent-runtime:${env:AGENT_TAG}",
        ));
        assert!(m.runtime.image.text().has_interpolation());
        let m = decode(&replace_line(
            SAFE,
            "    command: [\"doc-search-mcp\", \"--readonly\"]",
            "    command: [\"doc-search-mcp\", \"--token-file=${env:TOKEN_FILE}\"]",
        ));
        assert_eq!(
            argv(&m.tools[0].source)[1],
            "--token-file=${env:TOKEN_FILE}"
        );

        for (old, new, path) in [
            ("  name: claude-sonnet-4-5", "  name: ${HOME}", "model.name"),
            (
                "    command: [\"doc-search-mcp\", \"--readonly\"]",
                "    command: [\"doc-search-mcp\", \"${TOKEN}\"]",
                "tools[0].command[1]",
            ),
            (
                "      path: ./workspace",
                "      path: ./${env:}",
                "runtime.filesystem.workspace.path",
            ),
            (
                "  name: doc-summarizer",
                "  name: ${env:AGENT_NAME}",
                "metadata.name",
            ),
            (
                "    scope: model-api",
                "    scope: ${env:SCOPE}",
                "credentials[0].scope",
            ),
            (
                "        purpose: tool:slack-draft",
                "        purpose: tool:${env:TOOL}",
                "runtime.network.egress[1].purpose",
            ),
            (
                "    dns: restricted          # restricted | open。既定restricted",
                "    dns: ${env:DNS}",
                "runtime.network.dns",
            ),
            (
                "    env: ANTHROPIC_API_KEY",
                "    env: ${env:KEY_VAR}",
                "credentials[0].env",
            ),
            (
                "    credentials: [slack-bot-token]",
                "    credentials: [\"${env:CRED}\"]",
                "tools[1].credentials[0]",
            ),
            (
                "    timeout: 30m             # 1タスクの上限時間。必須",
                "    timeout: ${env:TIMEOUT}",
                "runtime.resources.timeout",
            ),
        ] {
            let err = assert_error(&replace_line(SAFE, old, new), Kind::Interpolation, path);
            assert!(err.reason.contains("${"), "{}", err.reason);
        }
        assert_error(
            &replace_line(
                &full(),
                "    reason: 社内プロキシ配下のサブドメインが不定のため",
                "    reason: ${env:REASON}",
            ),
            Kind::Interpolation,
            "waivers[0].reason",
        );
    }

    #[test]
    fn names_must_be_unique() {
        assert_error(
            &replace_line(SAFE, "  - name: slack-draft", "  - name: doc-search"),
            Kind::DuplicateName,
            "tools[1].name",
        );
        assert_error(
            &replace_line(
                SAFE,
                "  - name: slack-bot-token",
                "  - name: anthropic-api-key",
            ),
            Kind::DuplicateName,
            "credentials[1].name",
        );
    }

    #[test]
    fn complete_form_requires_limits_and_argv_commands() {
        let complete = decode(SAFE).to_complete().unwrap();
        assert!((complete.limits.cost.per_task_usd.get() - 2.0).abs() < f64::EPSILON);
        assert_eq!(complete.limits.time.per_task.seconds(), 1800);
        match &complete.tools[0].source {
            ToolSource::Mcp { command } => assert_eq!(command.program.as_str(), "doc-search-mcp"),
            other => panic!("unexpected source {other:?}"),
        }
        assert_eq!(complete.metadata, decode(SAFE).metadata);

        assert_eq!(decode(BROKEN).to_complete(), None);

        let without_limits = MINIMAL.split("limits:").next().unwrap();
        assert_eq!(
            decode(&format!(
                "{without_limits}limits:\n  cost:\n    per_task_usd: 1\n"
            ))
            .to_complete(),
            None
        );

        let limits = "limits:\n  cost:\n    per_task_usd: 1\n  time:\n    per_task: 30m\n";
        let shell_only = BROKEN.replace("# limits が丸ごと欠落\n", limits);
        assert!(decode(&shell_only).limits.is_some());
        assert_eq!(decode(&shell_only).to_complete(), None);

        let fixed = shell_only.replace(
            "command: \"mail-mcp --all\"",
            "command: [\"mail-mcp\", \"--all\"]",
        );
        assert!(decode(&fixed).to_complete().is_some());
    }

    #[test]
    fn errors_name_the_offending_value() {
        let err = error(&replace_line(SAFE, "    memory: 2Gi", "    memory: 2GB"));
        assert!(err.reason.contains("2GB"), "{}", err.reason);
        assert!(err.fix.contains("2Gi"), "{}", err.fix);
        assert_eq!(
            err.path,
            FieldPath::root()
                .field("runtime")
                .field("resources")
                .field("memory")
        );
        assert_eq!(
            err.location,
            Some(Location {
                line: 18,
                column: 13
            })
        );
    }

    fn preset_manifest(extra: &str) -> String {
        format!(
            r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: preset-agent
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
credentials:
  - name: custom-key
    source: env
    env: CUSTOM_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: my-api
{extra}limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"
        )
    }

    fn custom_preset_block() -> String {
        r#"proxy_presets:
  - name: my-api
    header: x-api-key
    format: "{value}"
    upstream: api.example.com
    port: 443
    path_prefix: /my-api
    base_url_env: MY_API_BASE_URL
    placeholder_env: MY_API_KEY
"#
        .to_owned()
    }

    #[test]
    fn custom_proxy_preset_is_read_without_defaults() {
        let manifest = decode(&preset_manifest(&custom_preset_block()));
        assert_eq!(manifest.proxy_presets.len(), 1);
        let preset = &manifest.proxy_presets[0];
        assert_eq!(preset.name.as_str(), "my-api");
        assert_eq!(preset.header, "x-api-key");
        assert_eq!(preset.format.prefix(), "");
        assert_eq!(preset.format.suffix(), "");
        assert_eq!(preset.upstream.text().as_str(), "api.example.com");
        assert_eq!(preset.port.get(), 443);
        assert_eq!(preset.path_prefix, "/my-api");
        assert_eq!(preset.base_url_env.as_str(), "MY_API_BASE_URL");
        assert_eq!(preset.placeholder_env.as_str(), "MY_API_KEY");
        assert_eq!(
            manifest.credentials[0].preset,
            Some(PresetName::Custom(Name::parse("my-api").unwrap()))
        );
    }

    #[test]
    fn builtin_preset_names_cannot_be_redefined() {
        let block = custom_preset_block().replace("name: my-api", "name: claude-code");
        assert_error(
            &preset_manifest(&block),
            Kind::InvalidValue,
            "proxy_presets[0].name",
        );
    }

    #[test]
    fn custom_preset_format_must_contain_value_once() {
        let block = custom_preset_block().replace("format: \"{value}\"", "format: \"Bearer\"");
        assert_error(
            &preset_manifest(&block),
            Kind::InvalidValue,
            "proxy_presets[0].format",
        );
    }

    #[test]
    fn custom_preset_rejects_a_missing_required_field() {
        let block = custom_preset_block().replace("    port: 443\n", "");
        assert_error(
            &preset_manifest(&block),
            Kind::MissingField,
            "proxy_presets[0].port",
        );
    }

    #[test]
    fn preset_is_forbidden_when_inject_is_not_egress_proxy() {
        let text = preset_manifest(&custom_preset_block()).replace(
            "    inject: egress-proxy\n    preset: my-api\n",
            "    inject: env\n    preset: my-api\n",
        );
        assert_error(&text, Kind::ForbiddenField, "credentials[0].preset");
    }

    #[test]
    fn omitted_dns_filter_keeps_the_pinned_unbound_package() {
        let manifest = decode(MINIMAL);
        assert!(manifest.runtime.network.dns_filter.enabled);
        assert_eq!(
            manifest.runtime.network.dns_filter.unbound_package,
            DnsFilter::DEFAULT_PACKAGE
        );
        assert_eq!(
            manifest.runtime.network.dns_filter.subnet.to_string(),
            "172.31.210.0/24"
        );
        assert_eq!(
            manifest
                .runtime
                .network
                .dns_filter
                .unbound_address
                .to_string(),
            "172.31.210.53"
        );
        assert_eq!(
            manifest
                .runtime
                .network
                .dns_filter
                .proxy_address
                .to_string(),
            "172.31.210.10"
        );
        assert_ne!(DnsFilter::DEFAULT_PACKAGE, "latest");
    }

    #[test]
    fn dns_filter_network_rejects_invalid_placement() {
        let cases = [
            ("subnet: 8.8.8.0/24\n", "runtime.network.dns_filter.subnet"),
            (
                "subnet: 172.31.210.0/30\n",
                "runtime.network.dns_filter.subnet",
            ),
            ("subnet: 10.0.0.0/8\n", "runtime.network.dns_filter.subnet"),
            (
                "subnet: 172.31.210.5/24\n",
                "runtime.network.dns_filter.subnet",
            ),
            ("subnet: not-a-cidr\n", "runtime.network.dns_filter.subnet"),
            (
                "unbound_address: 10.1.2.3\n",
                "runtime.network.dns_filter.unbound_address",
            ),
            (
                "proxy_address: 172.31.210.1\n",
                "runtime.network.dns_filter.proxy_address",
            ),
            (
                "proxy_address: 172.31.210.53\n",
                "runtime.network.dns_filter.proxy_address",
            ),
            (
                "unbound_address: 172.31.210.0\n",
                "runtime.network.dns_filter.unbound_address",
            ),
            (
                "unbound_address: 172.31.210.255\n",
                "runtime.network.dns_filter.unbound_address",
            ),
        ];
        for (body, path) in cases {
            let text = MINIMAL.replace(
                "    timeout: 30m\n",
                &format!("    timeout: 30m\n  network:\n    dns_filter:\n      {body}"),
            );
            assert_error(&text, Kind::InvalidValue, path);
        }
    }

    #[test]
    fn unbound_latest_is_rejected() {
        let text = MINIMAL.replace(
            "    timeout: 30m\n",
            "    timeout: 30m\n  network:\n    dns_filter:\n      unbound: latest\n",
        );
        assert_error(
            &text,
            Kind::InvalidValue,
            "runtime.network.dns_filter.unbound",
        );
    }
}
