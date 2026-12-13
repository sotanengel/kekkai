//! `HARNESS-E011`: a tool command written as one string.

use super::Input;
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::interpolation::{Piece, Text};
use crate::manifest::model::{CommandSpec, ToolSource};
use crate::manifest::path::FieldPath;

/// Characters that make a command string depend on shell parsing, so that
/// splitting it on whitespace would change its meaning.
const SHELL_SYNTAX: &[char] = &[
    '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[', ']', '#', '~',
    '=', '%', '{', '}', '!', '\n',
];

pub(super) fn check(input: Input<'_>) -> Vec<Diagnostic> {
    input
        .manifest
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
