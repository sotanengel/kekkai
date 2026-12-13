//! Pattern lint rules E001–E012 and W001–W008 (design document §6.1).
//!
//! `HARNESS-E008` / `HARNESS-E009` / `HARNESS-E011` live in their own modules;
//! this module holds the rest of the pattern layer. `HARNESS-E012` needs a
//! capability diff and is invoked separately from [`super::check_plan`].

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
fn is_dangerous_mount(path: &str) -> bool {
    let p = path.trim();
    if p == "/" || p == "~" {
        return true;
    }
    let lower = p.to_ascii_lowercase();
    lower == "/home"
        || lower.starts_with("/home/")
        || lower.starts_with("~/")
        || lower.contains("/.ssh")
        || lower.contains("/.aws")
        || lower.contains("/.gnupg")
        || lower.contains("/.kube")
}

fn scope_too_broad(scope: &str) -> bool {
    let s = scope.to_ascii_lowercase();
    s.contains("admin")
        || s.contains("*:*")
        || s.contains("full-access")
        || s.contains("full_access")
        || s == "*"
        || s.contains(":write:all")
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
        .map(|e| e.host.text().as_str().to_owned())
        .collect();
    let mut out = Vec::new();
    if let Some(endpoint) = &m.model.endpoint
        && let Some(host) = url_host(endpoint.text().as_str())
        && !declared.iter().any(|d| d == &host)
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
            && !declared.iter().any(|d| d == &host)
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
    out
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
    if is_dangerous_mount(workspace.path.as_str()) {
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
        if is_dangerous_mount(mount.path.as_str()) {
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
    out
}

/// HARNESS-E010: credential-like values written in the manifest.
pub(super) fn e010(input: Input<'_>) -> Vec<Diagnostic> {
    let mut out = Vec::new();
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
    // Also scan free-text description fields lightly.
    for (i, tool) in input.manifest.tools.iter().enumerate() {
        if looks_like_secret(tool.description.as_str()) {
            out.push(Diagnostic::new(
                RuleId::CredentialValueInManifest,
                FieldPath::root()
                    .field("tools")
                    .index(i)
                    .field("description"),
                format!(
                    "tool {} の description に APIキーらしい文字列が含まれています。",
                    tool.name
                ),
                "秘密情報を description から削除してください。",
            ));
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
                "inject: egress-proxy を推奨します。",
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

/// Scan argv / shell text for `sh -c` style (extra E011).
pub(super) fn e011_shell_tokens(input: Input<'_>) -> Vec<Diagnostic> {
    use crate::manifest::model::{CommandSpec, ToolSource};
    let mut out = Vec::new();
    for (i, tool) in input.manifest.tools.iter().enumerate() {
        let command = match &tool.source {
            ToolSource::Mcp { command } | ToolSource::Local { command } => command,
            ToolSource::Http { .. } => continue,
        };
        let bad = match command {
            CommandSpec::Argv(argv) => {
                let prog = argv.program.as_str();
                (prog == "sh" || prog == "bash" || prog == "/bin/sh" || prog == "/bin/bash")
                    && argv.args.iter().any(|a| a.as_str() == "-c")
            }
            CommandSpec::Shell(text) => {
                let s = text.as_str();
                s.contains("sh -c") || s.contains("bash -c")
            }
        };
        if bad {
            out.push(Diagnostic::new(
                RuleId::ShellCommand,
                FieldPath::root().field("tools").index(i).field("command"),
                format!(
                    "tool {} の command が sh/bash -c を含みます。シェル経由の実行は禁止です。",
                    tool.name
                ),
                "シェルを使わず、実行するプログラムと引数を配列で書いてください。",
            ));
        }
    }
    out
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
