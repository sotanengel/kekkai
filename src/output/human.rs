//! Human-readable output in the style of the design document (sections 5.6
//! and 6.2): ID, place, reason, and fix for every problem.

use std::fmt::Write as _;
use std::path::Path;

use super::{Options, Rendered, Verbosity};
use crate::commands::validate::{Finding, Outcome, Report};
use crate::diagnostic::{RuleId, Severity};
use crate::manifest::error::{Location, SchemaError};
use crate::manifest::path::FieldPath;
use crate::names;

const RED: &str = "31";
const GREEN: &str = "32";
const YELLOW: &str = "33";

/// Where continuation lines of a reason or fix start, under its text.
const CONTINUATION: &str = "          ";

/// Renders a `validate` report.
///
/// Success goes to stdout as one line; problems go to stderr.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let file = report
        .file
        .as_deref()
        .unwrap_or_else(|| Path::new(names::MANIFEST_FILE));
    let file = file.display().to_string();
    let mut out = Rendered::default();
    match &report.outcome {
        Outcome::Checked { findings, rules } => {
            checked(&mut out, &file, findings, rules, report, options);
        }
        Outcome::Invalid(err) => {
            let paint_err = |text: &str| paint(text, RED, options.color.stderr);
            let _ = write!(
                out.stderr,
                "宣言: {file}\n\n{}:\n{}\n{}: スキーマ違反のため検査を中断しました。\n",
                paint_err("スキーマ違反"),
                schema_error(err, &file),
                paint_err("validate失敗"),
            );
        }
        Outcome::Unloadable(err) => {
            let _ = write!(
                out.stderr,
                "{}: {err}\n  修正: {}\n",
                paint(names::COMMAND, RED, options.color.stderr),
                indent(&err.fix(), "        ")
            );
        }
    }
    out
}

fn checked(
    out: &mut Rendered,
    file: &str,
    findings: &[Finding],
    rules: &[RuleId],
    report: &Report,
    options: Options,
) {
    let errors = report.errors();
    let warnings = report.warnings();
    let quiet = options.verbosity == Verbosity::Quiet;
    let rule_list = |color: bool| {
        let mut text = String::from("検査したルール:\n");
        for rule in rules {
            let failed = findings.iter().any(|f| f.diagnostic.rule == *rule);
            let verdict = if failed {
                paint("不合格", RED, color)
            } else {
                paint("合格", GREEN, color)
            };
            let _ = writeln!(text, "  [{rule}] {}: {verdict}", rule.title());
        }
        text
    };

    if errors == 0 {
        if !quiet {
            let _ = writeln!(
                out.stdout,
                "{}: {file}（エラー 0、警告 {warnings}）",
                paint("validate成功", GREEN, options.color.stdout)
            );
            if options.verbosity == Verbosity::Verbose {
                out.stdout.push_str(&rule_list(options.color.stdout));
            }
            if warnings > 0 {
                let _ = write!(
                    out.stderr,
                    "宣言: {file}\n\n{}",
                    section(findings, Severity::Warning, file, options.color.stderr)
                );
            }
        }
        return;
    }

    let color = options.color.stderr;
    let _ = write!(
        out.stderr,
        "宣言: {file}\n\n{}",
        section(findings, Severity::Error, file, color)
    );
    if warnings > 0 && !quiet {
        out.stderr
            .push_str(&section(findings, Severity::Warning, file, color));
    }
    if options.verbosity == Verbosity::Verbose {
        out.stderr.push_str(&rule_list(color));
        out.stderr.push('\n');
    }
    let _ = writeln!(
        out.stderr,
        "{}: エラー {errors}、警告 {warnings}。",
        paint("validate失敗", RED, color)
    );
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
        let _ = write!(
            text,
            "  {} {}\n    場所: {}\n    理由: {}\n    修正: {}\n\n",
            paint(&format!("[{}]", diagnostic.rule), code, color),
            diagnostic.rule.title(),
            place(&diagnostic.path, file, finding.place.location),
            indent(&diagnostic.message, CONTINUATION),
            indent(&diagnostic.fix, CONTINUATION),
        );
    }
    text
}

fn schema_error(err: &SchemaError, file: &str) -> String {
    format!(
        "    場所: {}\n    理由: {}\n    修正: {}\n",
        place(&err.path, file, err.location),
        indent(&err.reason, CONTINUATION),
        indent(&err.fix, CONTINUATION),
    )
}

/// `path (file:line:col)`, or just the file position for the whole document.
fn place(path: &FieldPath, file: &str, location: Option<Location>) -> String {
    let position = match location {
        Some(location) => format!("{file}:{location}"),
        None => file.to_owned(),
    };
    if path.is_root() {
        position
    } else {
        format!("{path} ({position})")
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
            "宣言: harness.yaml (sha256:7ef3ec8a17e2...)\n\nvalidate成功: エラー 0、警告 0。\n"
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
        assert!(err.contains("エラー 2、警告 0"), "{err}");
        let e011 = err.find("[HARNESS-E011]").unwrap();
        let e008 = err.find("[HARNESS-E008]").unwrap();
        assert!(e011 < e008, "findings must keep manifest order: {err}");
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
            err.contains("場所: tools[0].input_trsut (harness.yaml:46:5)"),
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
