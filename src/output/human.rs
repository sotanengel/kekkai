//! Human-readable output in the style of the design document (sections 5.6
//! and 6.2): the manifest and its hash first, then ID, place, reason, and
//! fix for every problem, then a one-line verdict.
//!
//! A run that succeeds prints to stdout; a run that fails prints to stderr.

use std::fmt::Write as _;
use std::path::Path;

use super::{Options, Rendered, Verbosity};
use crate::commands::validate::{Finding, Outcome, Place, Report};
use crate::diagnostic::{RuleId, Severity};
use crate::manifest::error::{Location, SchemaError};
use crate::names;

const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";

/// Where continuation lines of a reason or fix start, under its text.
const CONTINUATION: &str = "          ";

/// How many rule IDs share a line in the list of rules not run.
const IDS_PER_LINE: usize = 7;

/// Renders an `apply` report.
#[must_use]
pub fn apply(report: &crate::commands::apply::Report, options: Options) -> Rendered {
    use crate::commands::apply::Outcome;
    match &report.outcome {
        Outcome::Applied {
            version,
            release_dir,
        } => {
            if options.verbosity == Verbosity::Quiet {
                return Rendered::default();
            }
            Rendered {
                stdout: format!(
                    "{}: 版 v{version} を書き出しました（{}）。\n",
                    paint("apply成功", GREEN, options.color.stdout),
                    release_dir.display()
                ),
                ..Rendered::default()
            }
        }
        Outcome::CheckFailed { errors } => Rendered {
            stderr: format!(
                "{}: 検査エラーが {errors} 件あるため適用しません。先に {} plan を直してください。\n",
                paint("apply失敗", RED, options.color.stderr),
                names::COMMAND
            ),
            ..Rendered::default()
        },
        Outcome::VerifyRequired { missing } => Rendered {
            stderr: format!(
                "{}: 権限変更のため、先に {} verify（{}）を通してください。\n",
                paint("apply失敗", RED, options.color.stderr),
                names::COMMAND,
                missing.join(", ")
            ),
            ..Rendered::default()
        },
        // FIX-019: User declined confirmation
        Outcome::Declined => Rendered {
            stderr: format!(
                "{}: 適用がキャンセルされました。\n",
                paint("apply中止", YELLOW, options.color.stderr)
            ),
            ..Rendered::default()
        },
        // FIX-019: Non-TTY requires --auto-approve
        Outcome::RequiresAutoApprove => Rendered {
            stderr: format!(
                "{}: 非対話モードでは --auto-approve が必要です。\n",
                paint("apply失敗", RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
        Outcome::Invalid(err) => Rendered {
            stderr: format!(
                "{}: スキーマ違反のため適用できません。\n{}\n",
                paint("apply失敗", RED, options.color.stderr),
                err.reason
            ),
            ..Rendered::default()
        },
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                err.fix()
            ),
            ..Rendered::default()
        },
        // FIX-024: Include recovery guidance for BadState
        Outcome::BadState(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: .harness/state.json を直すか、削除してから再度 apply してください。\n",
                paint(names::COMMAND, RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
        Outcome::Io { path, err } => Rendered {
            stderr: format!(
                "{}: {} を書けません（{err}）。\n",
                paint(names::COMMAND, RED, options.color.stderr),
                path.display()
            ),
            ..Rendered::default()
        },
        Outcome::BackendRejected { message, fix } => Rendered {
            stderr: format!(
                "{}: {message}\n  修正: {fix}\n",
                paint(names::COMMAND, RED, options.color.stderr),
            ),
            ..Rendered::default()
        },
    }
}

/// Renders a `status` report.
#[must_use]
pub fn status(report: &crate::commands::status::Report, options: Options) -> Rendered {
    use crate::backend::Actual;
    use crate::commands::status::Outcome;
    use crate::state::DriftStatus;
    match &report.outcome {
        Outcome::Ready {
            version,
            manifest_hash,
            actual,
            drift_status,
        } => {
            if options.verbosity == Verbosity::Quiet {
                return Rendered::default();
            }
            let ver = version.map_or_else(|| "未適用".to_owned(), |v| format!("v{v}"));
            let hash = manifest_hash.as_deref().unwrap_or("-");
            let actual_line = match actual {
                Actual::NotApplied => "actual: 未適用".to_owned(),
                Actual::FileOnly => {
                    "actual: ファイル適用のみ（コンテナの実行状態は見ていない）".to_owned()
                }
                Actual::InSync => "actual: 同期".to_owned(),
                Actual::Drift { notes } => format!("actual: drift\n{}", notes.join("\n")),
            };
            // FIX-007: Report artifact drift
            let drift_line = match drift_status {
                DriftStatus::InSync | DriftStatus::Unknown => String::new(),
                DriftStatus::ReleaseMissing { version: v } => {
                    format!(
                        "\n{}: リリースディレクトリ .harness/releases/v{v} が見つかりません。再度 apply を実行してください。",
                        paint("drift", YELLOW, options.color.stdout)
                    )
                }
                DriftStatus::Drifted { notes } => {
                    format!(
                        "\n{}: リリースファイルが変更されています\n  {}",
                        paint("drift", YELLOW, options.color.stdout),
                        notes.join("\n  ")
                    )
                }
            };
            Rendered {
                stdout: format!("適用版: {ver}\nhash: {hash}\n{actual_line}{drift_line}\n"),
                ..Rendered::default()
            }
        }
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                err.fix()
            ),
            ..Rendered::default()
        },
        // FIX-024: Include recovery guidance for BadState
        Outcome::BadState(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: .harness/state.json を直すか、削除してから再度コマンドを実行してください。\n",
                paint(names::COMMAND, RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
    }
}

/// Renders a `rollback` report.
#[must_use]
pub fn rollback(report: &crate::commands::rollback::Report, options: Options) -> Rendered {
    use crate::commands::rollback::Outcome;
    match &report.outcome {
        Outcome::RolledBack {
            new_version,
            from_version: _,
        } => {
            if options.verbosity == Verbosity::Quiet {
                return Rendered::default();
            }
            Rendered {
                stdout: format!(
                    "{}: 版 v{new_version} としてロールバックを記録しました。\n",
                    paint("rollback成功", GREEN, options.color.stdout)
                ),
                ..Rendered::default()
            }
        }
        // FIX-008: NothingToDo should go to stderr (failure case)
        Outcome::NothingToDo { message } => Rendered {
            stderr: format!(
                "{}: {message}\n",
                paint("rollback失敗", RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                err.fix()
            ),
            ..Rendered::default()
        },
        // FIX-024: Include recovery guidance for BadState
        Outcome::BadState(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: .harness/state.json を直すか、削除してから再度 rollback してください。\n",
                paint(names::COMMAND, RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
    }
}

/// Renders a `verify` report.
#[must_use]
pub fn verify(report: &crate::commands::verify::Report, options: Options) -> Rendered {
    use crate::commands::verify::Outcome;
    match &report.outcome {
        Outcome::Done { result, log_path } => {
            if result.passed() {
                if options.verbosity == Verbosity::Quiet {
                    return Rendered::default();
                }
                let mut text = format!(
                    "{}: policy {}件、injection {}件",
                    paint("verify成功", GREEN, options.color.stdout),
                    result.policy_cases,
                    result.injection_cases,
                );
                if result.eval_ran {
                    text.push_str("、eval 実行");
                }
                text.push('\n');
                if options.verbosity == Verbosity::Verbose
                    && let Some(path) = log_path
                {
                    let _ = writeln!(text, "ログ: {}", path.display());
                }
                Rendered {
                    stdout: text,
                    ..Rendered::default()
                }
            } else {
                let mut text = format!(
                    "{}: {} 件失敗\n",
                    paint("verify失敗", RED, options.color.stderr),
                    result.failures.len()
                );
                for failure in &result.failures {
                    let _ = writeln!(
                        text,
                        "  [{}/{}] {}",
                        failure.suite, failure.case, failure.message
                    );
                }
                Rendered {
                    stderr: text,
                    ..Rendered::default()
                }
            }
        }
        Outcome::Invalid(err) => Rendered {
            stderr: format!(
                "{}: スキーマ違反のため検証できません。\n{}\n",
                paint("verify失敗", RED, options.color.stderr),
                err.reason
            ),
            ..Rendered::default()
        },
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                err.fix()
            ),
            ..Rendered::default()
        },
        Outcome::BadPlan { path, message } => Rendered {
            stderr: format!(
                "{}: --against-plan {} を使えません（{message}）。\n",
                paint(names::COMMAND, RED, options.color.stderr),
                path.display()
            ),
            ..Rendered::default()
        },
        Outcome::Io { path, err } => Rendered {
            stderr: format!(
                "{}: {} を扱えません（{err}）。\n",
                paint(names::COMMAND, RED, options.color.stderr),
                path.display()
            ),
            ..Rendered::default()
        },
        // FIX-023: Explicit eval request without eval defined
        Outcome::EvalNotDefined => Rendered {
            stderr: format!(
                "{}: evalが定義されていません。verification.eval を宣言に追加してください。\n",
                paint("verify失敗", RED, options.color.stderr),
            ),
            ..Rendered::default()
        },
    }
}

/// Renders an `init` report.
#[must_use]
pub fn init(report: &crate::commands::init::Report, options: Options) -> Rendered {
    use crate::commands::init::Outcome;
    match &report.outcome {
        Outcome::Created { root, created } => {
            if options.verbosity == Verbosity::Quiet {
                return Rendered::default();
            }
            let mut text = format!(
                "{}: {} に環境を生成しました。\n",
                paint("init成功", GREEN, options.color.stdout),
                root.display()
            );
            if options.verbosity == Verbosity::Verbose {
                for path in created {
                    let _ = writeln!(text, "  + {path}");
                }
            }
            let _ = writeln!(text, "次: cd {} && {} plan", root.display(), names::COMMAND);
            Rendered {
                stdout: text,
                ..Rendered::default()
            }
        }
        Outcome::Conflict { message, fix } => Rendered {
            stderr: format!(
                "{}: {message}\n  修正: {fix}\n",
                paint(names::COMMAND, RED, options.color.stderr),
            ),
            ..Rendered::default()
        },
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                err.fix()
            ),
            ..Rendered::default()
        },
        Outcome::Io { path, err } => Rendered {
            stderr: format!(
                "{}: {} を書けません（{err}）。\n  修正: 書き込み権限を確認してください。\n",
                paint(names::COMMAND, RED, options.color.stderr),
                path.display()
            ),
            ..Rendered::default()
        },
    }
}

/// Renders a `validate` report.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let file = report
        .file
        .as_deref()
        .unwrap_or_else(|| Path::new(names::MANIFEST_FILE));
    let file = file.display().to_string();
    let header = match report.hash {
        Some(hash) => format!("宣言: {file} (sha256:{}...)\n\n", hash.short()),
        None => format!("宣言: {file}\n\n"),
    };
    match &report.outcome {
        Outcome::Checked {
            findings,
            waived,
            rules,
        } => checked(&header, &file, findings, waived, rules, report, options),
        Outcome::Invalid(err) => {
            let paint_err = |text: &str| paint(text, RED, options.color.stderr);
            Rendered {
                stderr: format!(
                    "{header}{}:\n{}\n{}: スキーマ違反のため検査を中断しました。\n",
                    paint_err("スキーマ違反"),
                    schema_error(err, &file),
                    paint_err("validate失敗"),
                ),
                ..Rendered::default()
            }
        }
        Outcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                indent(&err.fix(), "        ")
            ),
            ..Rendered::default()
        },
    }
}

fn checked(
    header: &str,
    file: &str,
    findings: &[Finding],
    waived: &[Finding],
    rules: &[RuleId],
    report: &Report,
    options: Options,
) -> Rendered {
    let errors = report.errors();
    let warnings = report.warnings();
    let succeeded = errors == 0;
    let quiet = options.verbosity == Verbosity::Quiet;
    if succeeded && quiet {
        return Rendered::default();
    }
    let color = if succeeded {
        options.color.stdout
    } else {
        options.color.stderr
    };

    let mut text = header.to_owned();
    if errors > 0 {
        text.push_str(&section(findings, Severity::Error, file, color));
    }
    if warnings > 0 && !quiet {
        text.push_str(&section(findings, Severity::Warning, file, color));
    }
    if !waived.is_empty() && !quiet {
        text.push_str("waiver適用中:\n");
        for finding in waived {
            let diagnostic = &finding.diagnostic;
            let _ = write!(
                text,
                "  [{}] {}\n    場所: {}\n    理由: {}\n\n",
                diagnostic.rule,
                diagnostic.rule.title(),
                named_place(&finding.place, file),
                diagnostic.message
            );
        }
    }
    if options.verbosity == Verbosity::Verbose {
        text.push_str(&rule_list(findings, rules, color));
        text.push('\n');
    }
    if succeeded {
        let _ = writeln!(
            text,
            "{}: エラー 0、警告 {warnings}。",
            paint("validate成功", GREEN, color)
        );
        Rendered {
            stdout: text,
            ..Rendered::default()
        }
    } else {
        let _ = writeln!(
            text,
            "{}: エラー {errors}、警告 {warnings}。",
            paint("validate失敗", RED, color)
        );
        Rendered {
            stderr: text,
            ..Rendered::default()
        }
    }
}

/// The rules that ran with their verdicts, then the rules that did not run,
/// which are listed so that nobody takes their absence for a pass.
fn rule_list(findings: &[Finding], rules: &[RuleId], color: bool) -> String {
    let mut text = String::from("検査したルール:\n");
    for rule in rules {
        let found = findings
            .iter()
            .filter(|finding| finding.diagnostic.rule == *rule)
            .count();
        let (verdict, count) = if found == 0 {
            (paint("合格", GREEN, color), String::new())
        } else {
            (paint("検出", RED, color), format!("（{found}件）"))
        };
        let _ = writeln!(
            text,
            "  {verdict}  [{rule}] 検査内容: {}{count}",
            rule.title()
        );
    }
    let not_run: Vec<String> = RuleId::ALL
        .iter()
        .filter(|rule| !rules.contains(rule))
        .map(ToString::to_string)
        .collect();
    if !not_run.is_empty() {
        let lines: Vec<String> = not_run
            .chunks(IDS_PER_LINE)
            .map(|ids| ids.join(", "))
            .collect();
        let _ = writeln!(
            text,
            "validateの対象外のルール（検査していないため、合格とはみなしません）:\n  {}",
            lines.join(",\n  ")
        );
    }
    text
}

/// The findings of one severity under a heading, each followed by a blank line.
fn section(findings: &[Finding], severity: Severity, file: &str, color: bool) -> String {
    let (heading, code) = match severity {
        Severity::Error => ("検査エラー", RED),
        Severity::Warning => ("警告", YELLOW),
    };
    let mut text = format!("{heading}:\n");
    for finding in findings
        .iter()
        .filter(|finding| finding.diagnostic.severity == severity)
    {
        let diagnostic = &finding.diagnostic;
        let places: Vec<String> = std::iter::once(&finding.place)
            .chain(&finding.related)
            .map(|place| named_place(place, file))
            .collect();
        let _ = write!(
            text,
            "  {} {}\n    場所: {}\n    理由: {}\n    修正: {}\n\n",
            paint(&format!("[{}]", diagnostic.rule), code, color),
            diagnostic.rule.title(),
            places.join(", "),
            indent(&diagnostic.message, CONTINUATION),
            indent(&diagnostic.fix, CONTINUATION),
        );
    }
    text
}

fn schema_error(err: &SchemaError, file: &str) -> String {
    format!(
        "    場所: {}\n    理由: {}\n    修正: {}\n",
        place(
            &err.path.to_string(),
            err.path.is_root(),
            file,
            err.location
        ),
        indent(&err.reason, CONTINUATION),
        indent(&err.fix, CONTINUATION),
    )
}

fn named_place(target: &Place, file: &str) -> String {
    place(&target.label, target.path.is_root(), file, target.location)
}

/// `label (file:line:col)`, or just the file position for the whole document.
fn place(label: &str, is_root: bool, file: &str, location: Option<Location>) -> String {
    let position = match location {
        Some(location) => format!("{file}:{location}"),
        None => file.to_owned(),
    };
    if is_root {
        position
    } else {
        format!("{label} ({position})")
    }
}

/// Puts `prefix` before every line but the first.
fn indent(text: &str, prefix: &str) -> String {
    text.replace('\n', &format!("\n{prefix}"))
}

fn paint(text: &str, code: &str, enabled: bool) -> String {
    if enabled {
        format!("\u{1b}[{code}m{text}\u{1b}[0m")
    } else {
        text.to_owned()
    }
}

/// Renders a `plan` report (§5.6).
#[must_use]
#[allow(clippy::too_many_lines)] // Mirrors §5.6 section by section; splitting would obscure the layout.
pub fn plan(report: &crate::commands::plan::Report, options: Options) -> Rendered {
    use crate::commands::plan::{BoundaryStatus, ChangeKind, Outcome as PlanOutcome};

    let file = report
        .file
        .as_deref()
        .unwrap_or_else(|| Path::new(names::MANIFEST_FILE));
    let file = file.display().to_string();
    let header = match report.hash {
        Some(hash) => format!("宣言: {file} (sha256:{}...)\n", hash.short()),
        None => format!("宣言: {file}\n"),
    };

    match &report.outcome {
        PlanOutcome::Unloadable(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                indent(&err.fix(), "        ")
            ),
            ..Rendered::default()
        },
        PlanOutcome::BadState(err) => Rendered {
            stderr: format!(
                "{}: {err}\n  修正: .harness/state.json を直すか、削除してから再度 plan してください。\n",
                paint(names::COMMAND, RED, options.color.stderr)
            ),
            ..Rendered::default()
        },
        PlanOutcome::Invalid(err) => {
            let paint_err = |text: &str| paint(text, RED, options.color.stderr);
            Rendered {
                stderr: format!(
                    "{header}\n{}:\n{}\n{}: スキーマ違反のため検査を中断しました。applyは実行できません。\n",
                    paint_err("スキーマ違反"),
                    schema_error(err, &file),
                    paint_err("plan失敗"),
                ),
                ..Rendered::default()
            }
        }
        PlanOutcome::Planned(body) => {
            let errors = report.errors();
            let warnings = report.warnings();
            let succeeded = errors == 0;
            let quiet = options.verbosity == Verbosity::Quiet;
            if succeeded && quiet {
                return Rendered::default();
            }
            let color = if succeeded {
                options.color.stdout
            } else {
                options.color.stderr
            };

            let mut text = header;
            let version_line = match body.current_version {
                Some(current) => {
                    format!("適用版: v{current} -> v{}（予定）\n\n", body.next_version)
                }
                None => format!("適用版: （未適用） -> v{}（予定）\n\n", body.next_version),
            };
            text.push_str(&version_line);
            if !quiet {
                text.push_str("脅威範囲: shared-kernel。敵対的コードの escape は保証しない。\n\n");
            }

            let structural: Vec<_> = body
                .changes
                .iter()
                .filter(|c| {
                    matches!(
                        c.kind,
                        ChangeKind::Create | ChangeKind::Update | ChangeKind::Destroy
                    )
                })
                .collect();
            if !structural.is_empty() && !quiet {
                text.push_str("変更:\n");
                for change in &structural {
                    let mark = match change.kind {
                        ChangeKind::Create => "+",
                        ChangeKind::Destroy => "-",
                        ChangeKind::Update => "~",
                        _ => " ",
                    };
                    let _ = writeln!(text, "  {mark} {}", change.summary);
                }
                text.push('\n');
            }

            // FIX-026: Split permission increase and decrease headings
            let increases: Vec<_> = body
                .changes
                .iter()
                .filter(|c| c.kind == ChangeKind::PermissionIncrease)
                .collect();
            let decreases: Vec<_> = body
                .changes
                .iter()
                .filter(|c| c.kind == ChangeKind::PermissionDecrease)
                .collect();
            if !increases.is_empty() && !quiet {
                text.push_str("権限の追加:\n");
                for change in &increases {
                    let line = if change.summary.contains("approval-bypass:") {
                        paint(
                            &format!("  ! {}", change.summary.trim_start_matches("+ ")),
                            RED,
                            color,
                        )
                    } else {
                        format!("  {}", change.summary)
                    };
                    let _ = writeln!(text, "{line}");
                }
                text.push('\n');
            }
            if !decreases.is_empty() && !quiet {
                text.push_str("権限の削除:\n");
                for change in &decreases {
                    let _ = writeln!(text, "  {}", change.summary);
                }
                text.push('\n');
            }
            if !body.capability_diff.tool_identity.is_empty() && !quiet {
                text.push_str("tool実体の変更:\n");
                for change in &body.capability_diff.tool_identity {
                    let _ = writeln!(
                        text,
                        "  ~ {} （{} -> {}）",
                        change.name, change.from, change.to
                    );
                }
                text.push('\n');
            }

            if !body.drift.is_empty() && !quiet {
                text.push_str(&paint("drift:\n", YELLOW, color));
                for note in &body.drift {
                    let _ = writeln!(text, "  {note}");
                }
                text.push('\n');
            }

            if !quiet {
                let boundary = match body.boundary_check.status {
                    BoundaryStatus::NotConfigured => {
                        "boundary検査: 未設定（subset解析なし。HARNESS-W008）\n".to_owned()
                    }
                    BoundaryStatus::Pass => paint("boundary検査: 合格\n", GREEN, color),
                    BoundaryStatus::Fail => paint("boundary検査: 超過\n", RED, color),
                };
                text.push_str(&boundary);
            }

            if errors > 0 {
                text.push_str(&section(&body.findings, Severity::Error, &file, color));
            }
            if warnings > 0 && !quiet {
                text.push_str(&section(&body.findings, Severity::Warning, &file, color));
            }
            if options.verbosity == Verbosity::Verbose {
                text.push_str(&rule_list(&body.findings, body.rules, color));
                text.push('\n');
            }

            if !quiet {
                let _ = writeln!(text, "検査: エラー {errors}、警告 {warnings}");
                if body.capability_diff.has_permission_increase() && succeeded {
                    text.push_str(
                        "検証: 権限増分があるため、apply前に verify --suite injection が必要です\n\n",
                    );
                } else if body.capability_diff.requires_policy_for_identity() && succeeded {
                    text.push_str(
                        "検証: tool実体の変更があるため、apply前に verify --suite policy が必要です\n\n",
                    );
                } else {
                    text.push('\n');
                }
            }

            if succeeded {
                let _ = writeln!(
                    text,
                    "{}。適用するには {} apply を実行してください。",
                    paint("plan成功", GREEN, color),
                    names::COMMAND
                );
                Rendered {
                    stdout: text,
                    ..Rendered::default()
                }
            } else {
                let _ = writeln!(
                    text,
                    "{}: エラー {errors}、警告 {warnings}。applyは実行できません。",
                    paint("plan失敗", RED, color)
                );
                Rendered {
                    stderr: text,
                    ..Rendered::default()
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::validate;
    use crate::commands::validate::{Finding, Outcome, Place, Report, validate_bytes};
    use crate::diagnostic::{Diagnostic, RuleId};
    use crate::load::LoadError;
    use crate::manifest::error::Location;
    use crate::manifest::hash::ManifestHash;
    use crate::manifest::path::FieldPath;
    use crate::output::{Color, Options, Rendered, Verbosity};

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");

    fn render(text: &str, options: Options) -> Rendered {
        validate(
            &validate_bytes(PathBuf::from("harness.yaml"), text.as_bytes()),
            options,
        )
    }

    #[test]
    fn success_goes_to_stdout_and_starts_with_the_file_and_its_hash() {
        let out = render(SAFE, Options::default());
        assert_eq!(out.stderr, "");
        assert_eq!(
            out.stdout,
            "宣言: harness.yaml (sha256:5ded81922949...)\n\n警告:\n  [HARNESS-W001] credentialを環境変数で注入しています\n    場所: credentials[slack-bot-token].inject (harness.yaml:75:5)\n    理由: credential slack-bot-token の inject が env です。プロセス環境から読めます。\n    修正: base URL を向け替えられる SDK なら preset 付きの inject: egress-proxy を使い、向け替えできないツールはこの警告を受け入れてください。\n\n  [HARNESS-W021] observabilityが宣言されていません\n    場所: observability (harness.yaml)\n    理由: observability がありません。trace も監査記録も残りません。\n    修正: observability.traces.format: jsonl と observability.audit.sink: .harness/audit、include: [approvals, tool-calls, egress-denied] を宣言してください。\n\n  [HARNESS-W022] 承認の記録先が宣言されていません\n    場所: observability.audit.include (harness.yaml)\n    理由: 承認が有効ですが、observability.audit.include に approvals がありません。誰が何を承認したかが残りません。\n    修正: observability.audit.sink と include: [approvals] を宣言してください。\n\nvalidate成功: エラー 0、警告 3。\n"
        );
    }

    #[test]
    fn quiet_success_prints_nothing() {
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(render(SAFE, quiet), Rendered::default());
    }

    #[test]
    fn verbose_success_lists_the_passed_rules() {
        let verbose = Options {
            verbosity: Verbosity::Verbose,
            ..Options::default()
        };
        let out = render(SAFE, verbose);
        assert!(out.stdout.contains("[HARNESS-E008]"), "{}", out.stdout);
        assert!(out.stdout.contains("[HARNESS-E011]"), "{}", out.stdout);
        assert!(out.stdout.contains("合格"), "{}", out.stdout);
    }

    #[test]
    fn findings_show_id_place_reason_and_fix_on_stderr() {
        let out = render(BROKEN, Options::default());
        assert_eq!(out.stdout, "");
        let err = &out.stderr;
        assert!(err.contains("harness.yaml"), "{err}");
        assert!(err.contains("[HARNESS-E011]"), "{err}");
        assert!(
            err.contains("場所: tools[mail-reader].command (harness.yaml:25:5)"),
            "{err}"
        );
        assert!(err.contains("[HARNESS-E008]"), "{err}");
        assert!(err.contains("場所: limits (harness.yaml)"), "{err}");
        assert!(err.contains("理由: "), "{err}");
        assert!(err.contains("修正: "), "{err}");
        assert!(err.contains("エラー 10、警告 9"), "{err}");
        assert!(err.contains("[HARNESS-W022]"), "{err}");
        assert!(err.contains("[HARNESS-E005]"), "{err}");
        assert!(err.contains("[HARNESS-E006]"), "{err}");
        assert!(err.contains("[HARNESS-W008]"), "{err}");
        let e006 = err.find("[HARNESS-E006]").unwrap();
        let e011 = err.find("[HARNESS-E011]").unwrap();
        let e008 = err.find("[HARNESS-E008]").unwrap();
        assert!(
            e006 < e011 && e011 < e008,
            "findings must keep manifest order: {err}"
        );
    }

    #[test]
    fn multi_line_text_stays_indented_under_its_label() {
        let out = render(BROKEN, Options::default());
        for line in out.stderr.lines().filter(|line| !line.is_empty()) {
            assert!(
                !line.starts_with("limits:") && !line.starts_with("  cost:"),
                "continuation lines must be indented: {line:?}\n{}",
                out.stderr
            );
        }
        assert!(
            out.stderr.contains("\n          limits:\n"),
            "{}",
            out.stderr
        );
    }

    #[test]
    fn quiet_still_prints_errors() {
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        let out = render(BROKEN, quiet);
        assert!(out.stderr.contains("[HARNESS-E011]"), "{}", out.stderr);
    }

    #[test]
    fn a_schema_violation_shows_place_reason_and_fix() {
        let text = SAFE.replace("    input_trust: trusted", "    input_trsut: trusted");
        let out = render(&text, Options::default());
        assert_eq!(out.stdout, "");
        let err = &out.stderr;
        assert!(err.contains("スキーマ違反"), "{err}");
        assert!(
            err.contains("場所: tools[0].input_trsut (harness.yaml:47:5)"),
            "{err}"
        );
        assert!(err.contains("理由: "), "{err}");
        assert!(err.contains("修正: "), "{err}");
        assert!(err.contains("input_trust"), "{err}");
    }

    #[test]
    fn a_root_level_violation_names_the_file() {
        let out = render("- a\n", Options::default());
        assert!(
            out.stderr.contains("場所: harness.yaml:1:1"),
            "{}",
            out.stderr
        );
    }

    #[test]
    fn a_missing_file_shows_the_cause_and_the_next_step() {
        let report = Report {
            file: None,
            hash: None,
            outcome: Outcome::Unloadable(LoadError::NotFound {
                searched_from: PathBuf::from("/work/agent"),
            }),
        };
        let out = validate(&report, Options::default());
        assert_eq!(out.stdout, "");
        assert!(out.stderr.contains("harness.yaml"), "{}", out.stderr);
        assert!(out.stderr.contains("/work/agent"), "{}", out.stderr);
        assert!(out.stderr.contains("--file"), "{}", out.stderr);
    }

    #[test]
    fn an_unreadable_file_shows_the_os_error() {
        let report = Report {
            file: Some(PathBuf::from("x.yaml")),
            hash: None,
            outcome: Outcome::Unloadable(LoadError::Unreadable {
                path: Path::new("x.yaml").to_path_buf(),
                source: io::Error::from(io::ErrorKind::PermissionDenied),
            }),
        };
        let out = validate(&report, Options::default());
        assert!(out.stderr.contains("x.yaml"), "{}", out.stderr);
        assert!(out.stderr.contains("permission denied"), "{}", out.stderr);
    }

    #[test]
    fn color_is_used_only_where_allowed() {
        let plain = render(BROKEN, Options::default());
        assert!(!plain.stderr.contains('\u{1b}'), "{}", plain.stderr);

        let colored = render(
            BROKEN,
            Options {
                color: Color {
                    stdout: false,
                    stderr: true,
                },
                ..Options::default()
            },
        );
        assert!(colored.stderr.contains("\u{1b}[31m"), "{}", colored.stderr);

        let stdout_only = render(
            BROKEN,
            Options {
                color: Color {
                    stdout: true,
                    stderr: false,
                },
                ..Options::default()
            },
        );
        assert!(
            !stdout_only.stderr.contains('\u{1b}'),
            "{}",
            stdout_only.stderr
        );

        let success = render(
            SAFE,
            Options {
                color: Color {
                    stdout: true,
                    stderr: false,
                },
                ..Options::default()
            },
        );
        assert!(success.stdout.contains("\u{1b}[32m"), "{}", success.stdout);
    }

    fn place(path: &str, label: &str, location: Option<Location>) -> Place {
        Place {
            path: FieldPath::parse(path).unwrap(),
            label: label.to_owned(),
            location,
        }
    }

    fn report_of(rule: RuleId, related: Vec<Place>) -> Report {
        let path = FieldPath::parse("tools[0].input_trust").unwrap();
        Report {
            file: Some(PathBuf::from("harness.yaml")),
            hash: Some(ManifestHash::of(b"abc")),
            outcome: Outcome::Checked {
                findings: vec![Finding {
                    diagnostic: Diagnostic::new(rule, path, "理由の文", "修正の文")
                        .with_related(related.iter().map(|p| p.path.clone())),
                    place: place(
                        "tools[0].input_trust",
                        "tools[a].input_trust",
                        Some(Location { line: 3, column: 5 }),
                    ),
                    related,
                }],
                waived: Vec::new(),
                rules: &[RuleId::MissingLimit],
            },
        }
    }

    #[test]
    fn related_places_follow_the_main_place() {
        let report = report_of(
            RuleId::UntrustedReaderWithExternalSender,
            vec![
                place(
                    "tools[1]",
                    "tools[b]",
                    Some(Location { line: 9, column: 5 }),
                ),
                place("tools[2].approval", "tools[c].approval", None),
            ],
        );
        let out = validate(&report, Options::default());
        assert!(
            out.stderr.contains(
                "    場所: tools[a].input_trust (harness.yaml:3:5), tools[b] (harness.yaml:9:5), tools[c].approval (harness.yaml)\n"
            ),
            "{}",
            out.stderr
        );
    }

    #[test]
    fn warnings_alone_go_to_stdout_and_quiet_hides_them() {
        let report = report_of(RuleId::LatestImageTag, vec![]);
        let out = validate(&report, Options::default());
        assert_eq!(out.stderr, "");
        assert_eq!(
            out.stdout,
            "宣言: harness.yaml (sha256:ba7816bf8f01...)\n\n警告:\n  [HARNESS-W003] イメージのタグがlatestです\n    場所: tools[a].input_trust (harness.yaml:3:5)\n    理由: 理由の文\n    修正: 修正の文\n\nvalidate成功: エラー 0、警告 1。\n"
        );
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(validate(&report, quiet), Rendered::default());
    }
}
