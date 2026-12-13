//! Rules that run on a [`Manifest<Draft>`] and produce diagnostics.
//!
//! Rules run in [`Stage`] order (design document section 6.3), and within
//! a stage in the order of [`RULES`]. Every rule runs and every finding is
//! returned; nothing stops at the first finding.
//!
//! Name references (`HARNESS-E009`) are checked first. A rule that follows
//! a reference looks it up through [`References`] and skips a broken one,
//! which E009 has already reported; it never treats a skipped link as safe.
//! Rules that need more than that, such as dropping a finding that only
//! exists because of a broken reference, are given a later stage.
//!
//! This version checks name references (`HARNESS-E009`) and the
//! schema-level parts of `HARNESS-E008` (a required limit is missing) and
//! `HARNESS-E011` (a command is a string).

mod limits;
mod references;
mod shell;

pub use self::references::{BrokenReference, References, Site};
use crate::diagnostic::{Diagnostic, RuleId};
use crate::manifest::model::{Draft, Manifest};

/// When a rule runs. Stages run in declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Name references (`HARNESS-E009`). Runs before everything else
    /// because checks on a broken reference produce false findings.
    References,
    /// Pattern lint: checks of the manifest's own shape.
    Lint,
}

/// What every rule reads.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    /// The manifest under check.
    pub manifest: &'a Manifest<Draft>,
    /// The declared names and the broken references.
    pub references: &'a References<'a>,
}

/// One rule: its ID, its stage, and the check itself.
#[derive(Debug, Clone, Copy)]
pub struct Rule {
    /// The rule.
    pub id: RuleId,
    /// When it runs.
    pub stage: Stage,
    check: fn(Input<'_>) -> Vec<Diagnostic>,
}

/// Every rule [`check`] runs, in execution order.
pub const RULES: &[Rule] = &[
    Rule {
        id: RuleId::BrokenReference,
        stage: Stage::References,
        check: references::check,
    },
    Rule {
        id: RuleId::ShellCommand,
        stage: Stage::Lint,
        check: shell::check,
    },
    Rule {
        id: RuleId::MissingLimit,
        stage: Stage::Lint,
        check: limits::check,
    },
];

/// The rules [`check`] runs, in ID order.
pub const IMPLEMENTED: &[RuleId] = &[
    RuleId::MissingLimit,
    RuleId::BrokenReference,
    RuleId::ShellCommand,
];

/// Runs every rule in execution order and returns all findings in that
/// order.
#[must_use]
pub fn check(manifest: &Manifest<Draft>) -> Vec<Diagnostic> {
    let references = References::resolve(manifest);
    let input = Input {
        manifest,
        references: &references,
    };
    RULES.iter().flat_map(|rule| (rule.check)(input)).collect()
}

#[cfg(test)]
mod tests {
    use super::{IMPLEMENTED, RULES, References, Stage, check};
    use crate::diagnostic::{Diagnostic, RuleId, Severity};
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;
    use crate::manifest::values::Name;

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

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

    // --- Rule order -----------------------------------------------------------

    #[test]
    fn references_run_before_every_other_rule() {
        let first_lint = RULES
            .iter()
            .position(|rule| rule.stage == Stage::Lint)
            .unwrap();
        assert!(
            RULES[..first_lint]
                .iter()
                .all(|rule| rule.stage == Stage::References),
            "{RULES:?}"
        );
        assert!(
            RULES[first_lint..]
                .iter()
                .all(|rule| rule.stage == Stage::Lint),
            "{RULES:?}"
        );
        assert_eq!(
            RULES
                .iter()
                .filter(|rule| rule.stage == Stage::References)
                .map(|rule| rule.id)
                .collect::<Vec<_>>(),
            [RuleId::BrokenReference]
        );
    }

    #[test]
    fn implemented_lists_every_registered_rule_in_id_order() {
        let mut registered: Vec<RuleId> = RULES.iter().map(|rule| rule.id).collect();
        registered.sort();
        assert_eq!(registered, IMPLEMENTED);
        assert!(IMPLEMENTED.contains(&RuleId::BrokenReference));
    }

    // --- HARNESS-E009 ---------------------------------------------------------

    fn diagnostics(text: &str) -> Vec<Diagnostic> {
        check(&parse_manifest(text).unwrap().manifest)
    }

    fn broken_references(text: &str) -> Vec<Diagnostic> {
        diagnostics(text)
            .into_iter()
            .filter(|d| d.rule == RuleId::BrokenReference)
            .collect()
    }

    fn replace(text: &str, from: &str, to: &str) -> String {
        assert!(text.contains(from), "fixture lacks {from:?}");
        text.replacen(from, to, 1)
    }

    /// One kind of name reference: a broken variant and a resolving variant.
    struct ReferenceCase {
        kind: &'static str,
        broken: String,
        path: &'static str,
        resolving: String,
    }

    fn reference_cases() -> Vec<ReferenceCase> {
        vec![
            ReferenceCase {
                kind: "model.credential",
                broken: replace(
                    SAFE,
                    "  credential: anthropic-api-key",
                    "  credential: anthropic-key",
                ),
                path: "model.credential",
                // Renaming the declaration and the reference together resolves.
                resolving: replace(
                    &replace(
                        SAFE,
                        "  credential: anthropic-api-key",
                        "  credential: anthropic-key",
                    ),
                    "  - name: anthropic-api-key",
                    "  - name: anthropic-key",
                ),
            },
            ReferenceCase {
                kind: "tools[].credentials[]",
                broken: replace(
                    SAFE,
                    "    credentials: [slack-bot-token]",
                    "    credentials: [slack-bot-tokn]",
                ),
                path: "tools[1].credentials[0]",
                resolving: replace(
                    &replace(
                        SAFE,
                        "    credentials: [slack-bot-token]",
                        "    credentials: [slack-bot-tokn]",
                    ),
                    "  - name: slack-bot-token",
                    "  - name: slack-bot-tokn",
                ),
            },
            ReferenceCase {
                kind: "runtime.network.egress[].purpose",
                broken: replace(
                    SAFE,
                    "        purpose: tool:slack-draft",
                    "        purpose: tool:slack-drafts",
                ),
                path: "runtime.network.egress[1].purpose",
                resolving: replace(
                    &replace(
                        SAFE,
                        "        purpose: tool:slack-draft",
                        "        purpose: tool:slack-drafts",
                    ),
                    "  - name: slack-draft",
                    "  - name: slack-drafts",
                ),
            },
        ]
    }

    #[test]
    fn e009_fires_on_each_broken_reference_kind_and_not_on_its_resolving_pair() {
        for case in reference_cases() {
            let found: Vec<String> = broken_references(&case.broken)
                .iter()
                .map(|d| d.path.to_string())
                .collect();
            assert_eq!(found, [case.path], "{}", case.kind);
            assert_eq!(findings(&case.resolving), [], "{}", case.kind);
        }
    }

    #[test]
    fn e009_is_an_error() {
        for case in reference_cases() {
            let found = broken_references(&case.broken);
            assert!(!found.is_empty(), "{}", case.kind);
            for diagnostic in found {
                assert_eq!(diagnostic.severity, Severity::Error, "{}", case.kind);
            }
        }
    }

    #[test]
    fn e009_names_the_reference_the_declared_names_and_the_likely_intent() {
        let [diagnostic] = broken_references(&reference_cases()[0].broken)
            .try_into()
            .unwrap();
        for expected in [
            "model.credential",
            "anthropic-key",
            "anthropic-api-key, slack-bot-token",
        ] {
            assert!(
                diagnostic.message.contains(expected),
                "missing {expected:?}: {}",
                diagnostic.message
            );
        }
        assert!(
            diagnostic.fix.contains("credential: anthropic-api-key"),
            "{}",
            diagnostic.fix
        );
        assert!(diagnostic.fix.contains("書き間違い"), "{}", diagnostic.fix);
    }

    #[test]
    fn e009_for_a_tool_credential_rewrites_only_the_broken_element() {
        let text = replace(
            SAFE,
            "    credentials: [slack-bot-token]",
            "    credentials: [anthropic-api-key, slack-bot-tokn]",
        );
        let [diagnostic] = broken_references(&text).try_into().unwrap();
        assert_eq!(diagnostic.path.to_string(), "tools[1].credentials[1]");
        assert!(
            diagnostic.message.contains("slack-draft"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.message.contains("slack-bot-tokn"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic
                .fix
                .contains("credentials: [anthropic-api-key, slack-bot-token]"),
            "{}",
            diagnostic.fix
        );
    }

    #[test]
    fn e009_for_a_purpose_suggests_the_declared_tool() {
        let [diagnostic] = broken_references(&reference_cases()[2].broken)
            .try_into()
            .unwrap();
        for expected in ["tool:slack-drafts", "doc-search, slack-draft"] {
            assert!(
                diagnostic.message.contains(expected),
                "missing {expected:?}: {}",
                diagnostic.message
            );
        }
        assert!(
            diagnostic.fix.contains("purpose: tool:slack-draft"),
            "{}",
            diagnostic.fix
        );
    }

    #[test]
    fn e009_without_any_declaration_shows_one_to_add() {
        let text = format!(
            "{MINIMAL}tools:\n  - name: gh\n    source: mcp\n    command: [gh-mcp]\n    credentials: [gh-token]\n"
        );
        let [diagnostic] = broken_references(&text).try_into().unwrap();
        assert_eq!(diagnostic.path.to_string(), "tools[0].credentials[0]");
        assert!(
            diagnostic.message.contains("gh-token"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic
                .message
                .contains("credential が1つも宣言されていません"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic
                .fix
                .contains("credentials:\n  - name: gh-token\n    source: env\n    env: GH_TOKEN\n"),
            "{}",
            diagnostic.fix
        );

        let text = MINIMAL.replace(
            "    timeout: 30m\n",
            "    timeout: 30m\n  network:\n    egress:\n      - host: example.com\n        purpose: tool:web-fetch\n",
        );
        let [diagnostic] = broken_references(&text).try_into().unwrap();
        assert_eq!(
            diagnostic.path.to_string(),
            "runtime.network.egress[0].purpose"
        );
        assert!(
            diagnostic
                .message
                .contains("tool が1つも宣言されていません"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.fix.contains("- name: web-fetch"),
            "{}",
            diagnostic.fix
        );
        assert!(
            diagnostic.fix.contains("runtime.network.egress[0] を削除"),
            "{}",
            diagnostic.fix
        );
    }

    #[test]
    fn e009_does_not_resolve_a_tool_purpose_against_credential_names() {
        let text = replace(
            SAFE,
            "        purpose: tool:slack-draft",
            "        purpose: tool:slack-bot-token",
        );
        let found: Vec<String> = broken_references(&text)
            .iter()
            .map(|d| d.path.to_string())
            .collect();
        assert_eq!(found, ["runtime.network.egress[1].purpose"]);
    }

    #[test]
    fn e009_reports_every_broken_reference_of_a_manifest() {
        let text = replace(
            &replace(
                &replace(
                    &replace(
                        SAFE,
                        "  credential: anthropic-api-key",
                        "  credential: ghost-key",
                    ),
                    "    credentials: []",
                    "    credentials: [ghost-a, ghost-b]",
                ),
                "    credentials: [slack-bot-token]",
                "    credentials: [slack-token]",
            ),
            "        purpose: tool:slack-draft",
            "        purpose: tool:slack",
        );
        let found: Vec<String> = broken_references(&text)
            .iter()
            .map(|d| d.path.to_string())
            .collect();
        assert_eq!(
            found,
            [
                "model.credential",
                "tools[0].credentials[0]",
                "tools[0].credentials[1]",
                "tools[1].credentials[0]",
                "runtime.network.egress[1].purpose",
            ]
        );
    }

    #[test]
    fn e009_is_reported_together_with_e008_and_e011() {
        let text = replace(
            BROKEN,
            "  credential: openai-key",
            "  credential: openai-kye",
        );
        assert_eq!(
            findings(&text),
            [
                (RuleId::BrokenReference, "model.credential".to_owned()),
                (RuleId::ShellCommand, "tools[0].command".to_owned()),
                (RuleId::MissingLimit, "limits".to_owned()),
            ]
        );
    }

    #[test]
    fn every_reference_of_the_broken_example_resolves() {
        assert!(broken_references(BROKEN).is_empty());
    }

    // --- Lookups for rules that follow references --------------------------------

    fn name(text: &str) -> Name {
        Name::parse(text).unwrap()
    }

    #[test]
    fn references_look_up_declared_names() {
        let parsed = parse_manifest(SAFE).unwrap();
        let references = References::resolve(&parsed.manifest);
        let (index, tool) = references.tool(&name("slack-draft")).unwrap();
        assert_eq!((index, tool.name.as_str()), (1, "slack-draft"));
        let (index, credential) = references.credential(&name("slack-bot-token")).unwrap();
        assert_eq!((index, credential.name.as_str()), (1, "slack-bot-token"));
        assert!(references.tool(&name("slack-bot-token")).is_none());
        assert!(references.credential(&name("nope")).is_none());
        assert!(!references.is_broken(&FieldPath::parse("model.credential").unwrap()));
    }

    #[test]
    fn references_mark_broken_paths() {
        let parsed = parse_manifest(&reference_cases()[1].broken).unwrap();
        let references = References::resolve(&parsed.manifest);
        assert!(references.is_broken(&FieldPath::parse("tools[1].credentials[0]").unwrap()));
        assert!(!references.is_broken(&FieldPath::parse("model.credential").unwrap()));
    }
}
