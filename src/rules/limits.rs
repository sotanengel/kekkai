//! `HARNESS-E008` as far as the schema can tell: a required limit is missing.

use super::Input;
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::path::FieldPath;

pub(super) fn check(input: Input<'_>) -> Vec<Diagnostic> {
    let manifest = input.manifest;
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
