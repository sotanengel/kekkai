//! `kekkai validate`: schema checks and the same in-manifest lint as `plan`.
//!
//! Reads the manifest file. Mount rules may stat paths next to that file so
//! symlinks can be judged. It does not start Docker, open the network, or
//! read environment variable values.

use std::io;
use std::path::{Path, PathBuf};

use crate::diagnostic::{Diagnostic, RuleId, Severity};
use crate::exit_code::Exit;
use crate::load::{self, LoadError};
use crate::manifest::ParsedManifest;
use crate::manifest::error::{Location, SchemaError};
use crate::manifest::hash::ManifestHash;
use crate::manifest::path::FieldPath;
use crate::{discover, manifest, rules};

/// A field a finding points at, ready for output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The canonical indexed path, as in JSON output and waivers.
    pub path: FieldPath,
    /// The path for people, with named elements shown by name.
    pub label: String,
    /// Where the field (or its nearest present ancestor) is.
    pub location: Option<Location>,
}

/// A rule finding with the places it points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The finding.
    pub diagnostic: Diagnostic,
    /// The field at fault.
    pub place: Place,
    /// The other fields the finding involves.
    pub related: Vec<Place>,
}

/// What validation found.
#[derive(Debug)]
pub enum Outcome {
    /// The schema accepted the manifest and the rules ran.
    Checked {
        /// Findings in manifest order (active + waiver errors).
        findings: Vec<Finding>,
        /// Findings suppressed by a valid waiver (still shown).
        waived: Vec<Finding>,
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
    /// The hash of the bytes read, when the file could be read.
    pub hash: Option<ManifestHash>,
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
            // Waived findings do not count toward the exit code.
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
    validate_at(file, bytes, None)
}

fn validate_at(file: PathBuf, bytes: &[u8], base_dir: Option<&Path>) -> Report {
    let outcome = match manifest::parse_manifest_bytes(bytes) {
        Ok(parsed) => {
            let checked = match base_dir {
                Some(dir) => rules::check_in(&parsed.manifest, dir),
                None => rules::check(&parsed.manifest),
            };
            let mut findings: Vec<Finding> = checked
                .findings
                .into_iter()
                .map(|diagnostic| finding(&parsed, diagnostic))
                .collect();
            let mut waived: Vec<Finding> = checked
                .waived
                .into_iter()
                .map(|w| finding(&parsed, w.diagnostic))
                .collect();
            // Manifest order; findings about absent sections go last. The
            // sort is stable, so execution order breaks ties.
            findings
                .sort_by_key(|finding| (finding.place.location.is_none(), finding.place.location));
            waived
                .sort_by_key(|finding| (finding.place.location.is_none(), finding.place.location));
            Outcome::Checked {
                findings,
                waived,
                rules: checked.rules,
            }
        }
        Err(err) => Outcome::Invalid(err),
    };
    Report {
        file: Some(file),
        hash: Some(ManifestHash::of(bytes)),
        outcome,
    }
}

/// Resolves the places a diagnostic points at.
fn finding(parsed: &ParsedManifest, diagnostic: Diagnostic) -> Finding {
    let place = |path: &FieldPath| Place {
        path: path.clone(),
        label: path.to_named_string(|section, index| element_name(parsed, section, index)),
        location: parsed.source_map.locate(path),
    };
    Finding {
        place: place(&diagnostic.path),
        related: diagnostic.related.iter().map(place).collect(),
        diagnostic,
    }
}

/// The name of element `index` of the top-level array `section`, for the
/// arrays whose elements have names.
fn element_name(parsed: &ParsedManifest, section: &str, index: usize) -> Option<String> {
    let manifest = &parsed.manifest;
    let name = match section {
        "tools" => &manifest.tools.get(index)?.name,
        "credentials" => &manifest.credentials.get(index)?.name,
        _ => return None,
    };
    Some(name.to_string())
}

/// Locates, reads, and validates the manifest.
///
/// `file` is `--file`; `cwd` is the working directory, used to resolve a
/// relative `--file` and as the start of the search without one.
#[must_use]
pub fn run(file: Option<&Path>, cwd: &io::Result<PathBuf>) -> Report {
    match load::locate(file, cwd).and_then(|path| load::read(&path).map(|bytes| (path, bytes))) {
        Ok((path, bytes)) => {
            let base_dir = path.parent().map(Path::to_path_buf);
            // Name the file as the user wrote it, or relative to where the search began.
            let shown = match (file, cwd) {
                (Some(file), _) => file.to_path_buf(),
                (None, Ok(cwd)) => discover::relative_to(cwd, &path),
                (None, Err(_)) => path,
            };
            validate_at(shown, &bytes, base_dir.as_deref())
        }
        Err(err) => Report {
            file: file.map(Path::to_path_buf),
            hash: None,
            outcome: Outcome::Unloadable(err),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{Outcome, Place, finding, validate_bytes};
    use crate::diagnostic::{Diagnostic, RuleId, Severity};
    use crate::exit_code::Exit;
    use crate::manifest::error::{Location, SchemaErrorKind};
    use crate::manifest::hash::ManifestHash;
    use crate::manifest::parse_manifest;
    use crate::manifest::path::FieldPath;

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
            let Outcome::Checked {
                findings,
                waived,
                rules,
            } = &report.outcome
            else {
                panic!("{:?}", report.outcome);
            };
            assert!(
                findings
                    .iter()
                    .all(|f| f.diagnostic.severity == Severity::Warning),
                "{findings:?}"
            );
            assert!(waived.is_empty(), "{waived:?}");
            assert!(rules.contains(&RuleId::MissingLimit), "{rules:?}");
            assert!(rules.contains(&RuleId::ShellCommand), "{rules:?}");
            assert!(rules.contains(&RuleId::BoundaryNotConfigured), "{rules:?}");
        }
    }

    #[test]
    fn broken_example_fails_with_located_findings() {
        let report = validate_bytes(file(), BROKEN.as_bytes());
        assert_eq!(report.exit(), Exit::Failure);
        assert!(report.errors() >= 2, "errors={}", report.errors());
        let Outcome::Checked { findings, .. } = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        let rules: Vec<RuleId> = findings.iter().map(|f| f.diagnostic.rule).collect();
        assert!(
            rules.contains(&RuleId::ShellCommand),
            "missing ShellCommand in {rules:?}"
        );
        assert!(
            rules.contains(&RuleId::MissingLimit),
            "missing MissingLimit in {rules:?}"
        );
        let shell = findings
            .iter()
            .find(|f| f.diagnostic.rule == RuleId::ShellCommand)
            .unwrap();
        assert_eq!(
            shell.place.location,
            Some(Location {
                line: 25,
                column: 5
            })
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
                    RuleId::ModelCredentialOnTool,
                    "tools[1].credentials".to_owned()
                ),
                (
                    RuleId::BrokenReference,
                    "tools[1].credentials[0]".to_owned()
                ),
                (
                    RuleId::UnusedOrMisusedCredential,
                    "credentials[0].name".to_owned()
                ),
                (
                    RuleId::UnusedOrMisusedCredential,
                    "credentials[1].name".to_owned()
                ),
                (
                    RuleId::CredentialInjectedAsEnv,
                    "credentials[1].inject".to_owned()
                ),
                (RuleId::ObservabilityMissing, "observability".to_owned()),
                (
                    RuleId::ApprovalAuditMissing,
                    "observability.audit.include".to_owned()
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

    #[test]
    fn the_report_carries_the_hash_of_the_bytes_read() {
        for text in [SAFE, BROKEN, "apiVersion: harness/v2\n"] {
            let report = validate_bytes(file(), text.as_bytes());
            assert_eq!(report.hash, Some(ManifestHash::of(text.as_bytes())));
        }
        let report = validate_bytes(file(), b"\xff");
        assert_eq!(report.hash, Some(ManifestHash::of(b"\xff")));
    }

    #[test]
    fn places_name_tools_and_credentials_for_people() {
        let report = validate_bytes(file(), BROKEN.as_bytes());
        let Outcome::Checked { findings, .. } = &report.outcome else {
            panic!("{:?}", report.outcome);
        };
        let shell = findings
            .iter()
            .find(|f| f.diagnostic.rule == RuleId::ShellCommand)
            .expect("shell finding");
        assert_eq!(shell.place.label, "tools[mail-reader].command");
        assert_eq!(shell.place.path.to_string(), "tools[0].command");
        let limits = findings
            .iter()
            .find(|f| f.diagnostic.rule == RuleId::MissingLimit)
            .expect("limits finding");
        assert_eq!(limits.place.label, "limits");
    }

    #[test]
    fn related_fields_are_located_and_named() {
        let parsed = parse_manifest(SAFE).unwrap();
        let tools = FieldPath::root().field("tools");
        let diagnostic = Diagnostic::new(
            RuleId::UntrustedReaderWithExternalSender,
            tools.index(0).field("input_trust"),
            "m",
            "f",
        )
        .with_related([
            tools.index(1),
            FieldPath::root().field("credentials").index(1),
        ]);
        let found = finding(&parsed, diagnostic);
        assert_eq!(found.place.label, "tools[doc-search].input_trust");
        assert_eq!(
            found.related,
            [
                Place {
                    path: tools.index(1),
                    label: "tools[slack-draft]".to_owned(),
                    location: Some(Location {
                        line: 49,
                        column: 5
                    }),
                },
                Place {
                    path: FieldPath::root().field("credentials").index(1),
                    label: "credentials[slack-bot-token]".to_owned(),
                    location: Some(Location {
                        line: 69,
                        column: 5
                    }),
                },
            ]
        );
    }
}
