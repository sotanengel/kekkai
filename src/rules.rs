//! Rules that run on a [`Manifest<Draft>`] and produce diagnostics.
//!
//! All rules run and all findings are returned; nothing stops at the first
//! finding. This version checks the schema-level parts of `HARNESS-E008`
//! (a required limit is missing) and `HARNESS-E011` (a command is a string).

use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::interpolation::{Piece, Text};
use crate::manifest::model::{CommandSpec, Draft, Manifest, ToolSource};
use crate::manifest::path::FieldPath;

/// Characters that make a command string depend on shell parsing, so that
/// splitting it on whitespace would change its meaning.
const SHELL_SYNTAX: &[char] = &[
    '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[', ']', '#', '~',
    '=', '%', '{', '}', '!', '\n',
];

/// The rules [`check`] runs, in ID order.
pub const IMPLEMENTED: &[RuleId] = &[RuleId::MissingLimit, RuleId::ShellCommand];

/// Runs every implemented rule and returns the findings in manifest order.
#[must_use]
pub fn check(manifest: &Manifest<Draft>) -> Vec<Diagnostic> {
    let mut findings = shell_commands(manifest);
    findings.extend(missing_limits(manifest));
    findings
}

/// `HARNESS-E011`: a tool command written as one string.
fn shell_commands(manifest: &Manifest<Draft>) -> Vec<Diagnostic> {
    manifest
        .tools
        .iter()
        .enumerate()
        .filter_map(|(index, tool)| {
            let (ToolSource::Mcp { command } | ToolSource::Local { command }) = &tool.source
            else {
                return None;
            };
            let CommandSpec::Shell(text) = command else {
                return None;
            };
            let path = FieldPath::root().field("tools").index(index).field("command");
            let message = format!(
                "tool {} の command が文字列 \"{text}\" です。文字列のコマンドはシェル経由で解釈され、引数の注入やコマンドの連結を許します。",
                tool.name
            );
            Some(Diagnostic::new(
                RuleId::ShellCommand,
                path,
                message,
                argv_fix(text),
            ))
        })
        .collect()
}

fn argv_fix(text: &Text) -> String {
    let has_shell_syntax = text.pieces().iter().any(|piece| match piece {
        Piece::Literal(literal) => literal.contains(SHELL_SYNTAX),
        Piece::Env(_) => false,
    });
    if has_shell_syntax {
        return format!(
            "\"{text}\" はシェルの構文を含むため自動では分割できません。シェルを使わずに済むよう、command: [\"プログラム\", \"引数1\", \"引数2\"] の形で1要素ずつ書き直してください。パイプやリダイレクトが必要なら、それを行うプログラムを用意してください。"
        );
    }
    let words: Vec<String> = text
        .as_str()
        .split_whitespace()
        .map(|word| format!("\"{word}\""))
        .collect();
    format!(
        "command: [{}] のように、プログラムと引数を配列で書いてください。",
        words.join(", ")
    )
}

/// `HARNESS-E008` as far as the schema can tell: a required limit is missing.
fn missing_limits(manifest: &Manifest<Draft>) -> Vec<Diagnostic> {
    let timeout = manifest.runtime.resources.timeout;
    let limits_path = FieldPath::root().field("limits");
    let Some(limits) = &manifest.limits else {
        return vec![Diagnostic::new(
            RuleId::MissingLimit,
            limits_path,
            "limits がありません。コストと時間の上限がないと、暴走したエージェントを止められません。",
            format!(
                "次を追加してください:\nlimits:\n  cost:\n    per_task_usd: 2.00\n  time:\n    per_task: {timeout}"
            ),
        )];
    };
    let mut findings = Vec::new();
    if limits.cost.per_task_usd.is_none() {
        findings.push(Diagnostic::new(
            RuleId::MissingLimit,
            limits_path.field("cost").field("per_task_usd"),
            "limits.cost.per_task_usd がありません。1タスクあたりのコスト上限は必須です。",
            "limits.cost に per_task_usd: 2.00 のように1タスクあたりの上限（米ドル）を追加してください。",
        ));
    }
    if limits.time.per_task.is_none() {
        findings.push(Diagnostic::new(
            RuleId::MissingLimit,
            limits_path.field("time").field("per_task"),
            "limits.time.per_task がありません。1タスクあたりの時間上限は必須です。",
            format!(
                "limits.time に per_task: {timeout} のように1タスクあたりの上限時間を追加してください。"
            ),
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::check;
    use crate::diagnostic::{RuleId, Severity};
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;

    const SAFE: &str = include_str!("../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../tests/fixtures/minimal.yaml");

    fn findings(text: &str) -> Vec<(RuleId, String)> {
        let parsed = parse_manifest(text).unwrap();
        check(&parsed.manifest)
            .into_iter()
            .map(|d| (d.rule, d.path.to_string()))
            .collect()
    }

    fn with_limits(limits: &str) -> String {
        let base = MINIMAL.split("limits:").next().unwrap();
        format!("{base}{limits}")
    }

    #[test]
    fn safe_and_minimal_examples_have_no_findings() {
        assert_eq!(findings(SAFE), []);
        assert_eq!(findings(MINIMAL), []);
    }

    #[test]
    fn broken_example_reports_both_schema_level_rules() {
        let parsed = parse_manifest(BROKEN).unwrap();
        let diagnostics = check(&parsed.manifest);
        let found: Vec<(RuleId, String)> = diagnostics
            .iter()
            .map(|d| (d.rule, d.path.to_string()))
            .collect();
        assert_eq!(
            found,
            [
                (RuleId::ShellCommand, "tools[0].command".to_owned()),
                (RuleId::MissingLimit, "limits".to_owned()),
            ]
        );
        assert!(diagnostics.iter().all(|d| d.severity == Severity::Error));
    }

    #[test]
    fn shell_command_names_the_string_and_suggests_an_argv() {
        let parsed = parse_manifest(BROKEN).unwrap();
        let diagnostic = check(&parsed.manifest)
            .into_iter()
            .find(|d| d.rule == RuleId::ShellCommand)
            .unwrap();
        assert_eq!(
            diagnostic.path,
            FieldPath::root().field("tools").index(0).field("command")
        );
        assert!(
            diagnostic.message.contains("mail-mcp --all"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("mail-reader"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.fix.contains(r#"command: ["mail-mcp", "--all"]"#),
            "{}",
            diagnostic.fix
        );
    }

    #[test]
    fn shell_command_with_shell_syntax_asks_for_a_manual_split() {
        let text = BROKEN.replace(
            r#"command: "mail-mcp --all""#,
            r#"command: "mail-mcp --all | tee log""#,
        );
        let parsed = parse_manifest(&text).unwrap();
        let diagnostic = check(&parsed.manifest)
            .into_iter()
            .find(|d| d.rule == RuleId::ShellCommand)
            .unwrap();
        assert!(diagnostic.fix.contains("シェル"), "{}", diagnostic.fix);
    }

    #[test]
    fn missing_limits_explains_both_required_values() {
        let parsed = parse_manifest(BROKEN).unwrap();
        let diagnostic = check(&parsed.manifest)
            .into_iter()
            .find(|d| d.rule == RuleId::MissingLimit)
            .unwrap();
        assert!(
            diagnostic.message.contains("limits"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.fix.contains("per_task_usd"),
            "{}",
            diagnostic.fix
        );
        assert!(
            diagnostic.fix.contains("per_task: 30m"),
            "time limit should follow runtime.resources.timeout: {}",
            diagnostic.fix
        );
    }

    #[test]
    fn each_missing_required_limit_is_reported_at_its_path() {
        assert_eq!(
            findings(&with_limits("limits: {}\n")),
            [
                (RuleId::MissingLimit, "limits.cost.per_task_usd".to_owned()),
                (RuleId::MissingLimit, "limits.time.per_task".to_owned()),
            ]
        );
        assert_eq!(
            findings(&with_limits(
                "limits:\n  cost:\n    per_day_usd: 5\n  time:\n    per_task: 1h\n"
            )),
            [(RuleId::MissingLimit, "limits.cost.per_task_usd".to_owned())]
        );
        assert_eq!(
            findings(&with_limits("limits:\n  cost:\n    per_task_usd: 1\n")),
            [(RuleId::MissingLimit, "limits.time.per_task".to_owned())]
        );
    }

    #[test]
    fn every_finding_has_a_message_and_a_fix() {
        let parsed = parse_manifest(BROKEN).unwrap();
        for diagnostic in check(&parsed.manifest) {
            assert!(!diagnostic.message.is_empty(), "{diagnostic:?}");
            assert!(!diagnostic.fix.is_empty(), "{diagnostic:?}");
        }
    }
}
