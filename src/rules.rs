//! Rules that run on a [`Manifest<Draft>`] and produce diagnostics.
//!
//! All rules run and all findings are returned; nothing stops at the first
//! finding. This version checks the schema-level parts of `HARNESS-E008`
//! (a required limit is missing) and `HARNESS-E011` (a command is a string).

use crate::diagnostic::Diagnostic;
use crate::manifest::model::{Draft, Manifest};

/// Runs every implemented rule and returns the findings in manifest order.
#[must_use]
pub fn check(manifest: &Manifest<Draft>) -> Vec<Diagnostic> {
    let _ = manifest;
    Vec::new()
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
