//! Human-readable output in the style of the design document (sections 5.6
//! and 6.2): ID, place, reason, and fix for every problem.

use super::{Options, Rendered};
use crate::commands::validate::Report;

/// Renders a `validate` report.
///
/// Success goes to stdout as one line; problems go to stderr.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let _ = (report, options);
    Rendered::default()
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::path::{Path, PathBuf};

    use super::validate;
    use crate::commands::validate::{Outcome, Report, validate_bytes};
    use crate::load::LoadError;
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
    fn success_is_one_line_naming_the_file() {
        let out = render(SAFE, Options::default());
        assert_eq!(out.stderr, "");
        assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
        assert!(out.stdout.ends_with('\n'), "{}", out.stdout);
        assert!(out.stdout.contains("harness.yaml"), "{}", out.stdout);
        assert!(out.stdout.contains("成功"), "{}", out.stdout);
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
            err.contains("場所: tools[0].command (harness.yaml:25:5)"),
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
}
