//! `kekkai validate`: schema checks only.
//!
//! Reads the manifest file and nothing else: no Docker, no network, no
//! environment variable values, and no files the manifest refers to.

use std::io;
use std::path::{Path, PathBuf};

use crate::diagnostic::{Diagnostic, RuleId, Severity};
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::manifest::error::{Location, SchemaError};
use crate::{discover, manifest, rules};

/// A rule finding with its position in the manifest, when known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The finding.
    pub diagnostic: Diagnostic,
    /// Where the field (or its nearest present ancestor) is.
    pub location: Option<Location>,
}

/// What validation found.
#[derive(Debug)]
pub enum Outcome {
    /// The schema accepted the manifest and the rules ran.
    Checked {
        /// Findings in manifest order.
        findings: Vec<Finding>,
        /// Every rule that ran, whether or not it found anything.
        rules: &'static [RuleId],
    },
    /// A structural schema violation stopped validation.
    Invalid(SchemaError),
    /// The manifest file could not be read.
    Unloadable(LoadError),
}

/// The result of one `kekkai validate`.
#[derive(Debug)]
pub struct Report {
    /// The manifest file, when one was located.
    pub file: Option<PathBuf>,
    /// What was found.
    pub outcome: Outcome,
}

impl Report {
    /// Number of findings with error severity.
    #[must_use]
    pub fn errors(&self) -> usize {
        self.count(Severity::Error)
    }

    /// Number of findings with warning severity.
    #[must_use]
    pub fn warnings(&self) -> usize {
        self.count(Severity::Warning)
    }

    fn count(&self, severity: Severity) -> usize {
        match &self.outcome {
            Outcome::Checked { findings, .. } => findings
                .iter()
                .filter(|finding| finding.diagnostic.severity == severity)
                .count(),
            Outcome::Invalid(_) | Outcome::Unloadable(_) => 0,
        }
    }

    /// The exit code: 0 without errors, 1 with rule errors, 2 when the
    /// manifest is missing, unreadable, or structurally invalid.
    #[must_use]
    pub fn exit(&self) -> Exit {
        match &self.outcome {
            Outcome::Checked { .. } if self.errors() > 0 => Exit::Failure,
            Outcome::Checked { .. } => Exit::Success,
            Outcome::Invalid(_) | Outcome::Unloadable(_) => Exit::Usage,
        }
    }
}

/// Validates manifest bytes already read from `file`.
#[must_use]
pub fn validate_bytes(file: PathBuf, bytes: &[u8]) -> Report {
    let outcome = match manifest::parse_manifest_bytes(bytes) {
        Ok(parsed) => {
            let mut findings: Vec<Finding> = rules::check(&parsed.manifest)
                .into_iter()
                .map(|diagnostic| Finding {
                    location: parsed.source_map.locate(&diagnostic.path),
                    diagnostic,
                })
                .collect();
            // Manifest order; findings about absent sections go last. The
            // sort is stable, so execution order breaks ties.
            findings.sort_by_key(|finding| (finding.location.is_none(), finding.location));
            Outcome::Checked {
                findings,
                rules: rules::IMPLEMENTED,
            }
        }
        Err(err) => Outcome::Invalid(err),
    };
    Report {
        file: Some(file),
        outcome,
    }
}

/// Locates, reads, and validates the manifest.
///
/// `file` is `--file`; `cwd` is the working directory, used to resolve a
/// relative `--file` and as the start of the search without one.
#[must_use]
pub fn run(file: Option<&Path>, cwd: &io::Result<PathBuf>) -> Report {
    match load::locate(file, cwd).and_then(|path| load::read(&path).map(|bytes| (path, bytes))) {
        Ok((path, bytes)) => {
            // Name the file as the user wrote it, or relative to where the search began.
            let shown = match (file, cwd) {
                (Some(file), _) => file.to_path_buf(),
                (None, Ok(cwd)) => discover::relative_to(cwd, &path),
                (None, Err(_)) => path,
            };
            validate_bytes(shown, &bytes)
        }
        Err(err) => Report {
            file: file.map(Path::to_path_buf),
            outcome: Outcome::Unloadable(err),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Outcome, validate_bytes};
    use crate::diagnostic::RuleId;
    use crate::exit_code::Exit;
    use crate::manifest::error::{Location, SchemaErrorKind};

    const SAFE: &str = include_str!("../../tests/fixtures/safe.yaml");
    const BROKEN: &str = include_str!("../../tests/fixtures/broken.yaml");
    const MINIMAL: &str = include_str!("../../tests/fixtures/minimal.yaml");

    fn file() -> PathBuf {
        PathBuf::from("harness.yaml")
    }

    #[test]
    fn valid_manifests_pass_with_every_implemented_rule_run() {
        for text in [SAFE, MINIMAL] {
            let report = validate_bytes(file(), text.as_bytes());
            assert_eq!(report.exit(), Exit::Success);
            assert_eq!(report.errors(), 0);
            let Outcome::Checked { findings, rules } = &report.outcome else {
                panic!("{:?}", report.outcome);
            };
            assert!(findings.is_empty(), "{findings:?}");
            assert!(rules.contains(&RuleId::MissingLimit), "{rules:?}");
            assert!(rules.contains(&RuleId::ShellCommand), "{rules:?}");
        }
    }

    #[test]
    fn broken_example_fails_with_located_findings() {
        let report = validate_bytes(file(), BROKEN.as_bytes());
        assert_eq!(report.exit(), Exit::Failure);
        assert_eq!(report.errors(), 2);
        assert_eq!(report.warnings(), 0);
        let Outcome::Checked { findings, .. } = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        let located: Vec<(RuleId, Option<Location>)> = findings
            .iter()
            .map(|f| (f.diagnostic.rule, f.location))
            .collect();
        assert_eq!(
            located,
            [
                (
                    RuleId::ShellCommand,
                    Some(Location {
                        line: 25,
                        column: 5
                    })
                ),
                (RuleId::MissingLimit, None),
            ]
        );
    }

    #[test]
    fn findings_follow_manifest_order_across_stages() {
        let text = SAFE
            .replacen("  credential: anthropic-api-key", "  credential: ghost", 1)
            .replacen(
                r#"    command: ["doc-search-mcp", "--readonly"]"#,
                r#"    command: "doc-search-mcp --readonly""#,
                1,
            )
            .replacen(
                "    credentials: [slack-bot-token]",
                "    credentials: [ghost]",
                1,
            );
        let report = validate_bytes(file(), text.as_bytes());
        let Outcome::Checked { findings, .. } = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        let found: Vec<(RuleId, String)> = findings
            .iter()
            .map(|f| (f.diagnostic.rule, f.diagnostic.path.to_string()))
            .collect();
        assert_eq!(
            found,
            [
                (RuleId::BrokenReference, "model.credential".to_owned()),
                (RuleId::ShellCommand, "tools[0].command".to_owned()),
                (
                    RuleId::BrokenReference,
                    "tools[1].credentials[0]".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn a_structural_violation_is_a_usage_level_failure() {
        let text = SAFE.replace("    input_trust: trusted", "    input_trsut: trusted");
        let report = validate_bytes(file(), text.as_bytes());
        assert_eq!(report.exit(), Exit::Usage);
        let Outcome::Invalid(err) = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        assert_eq!(err.kind, SchemaErrorKind::UnknownField);
    }

    #[test]
    fn unreadable_bytes_are_a_usage_level_failure() {
        let report = validate_bytes(file(), b"\xff");
        assert_eq!(report.exit(), Exit::Usage);
        assert!(matches!(report.outcome, Outcome::Invalid(_)));
    }
}
