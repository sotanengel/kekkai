//! Machine-readable output (design document section 2.5).
//!
//! The document always goes to stdout as one JSON object followed by a
//! newline, and never mixes with human text. It carries
//! `"schema_version": 1`; adding fields is compatible, removing or changing
//! them is not.

use std::fmt::Write as _;

use super::{Options, Rendered, Verbosity};
use crate::commands::validate::{Finding, Outcome, Report};
use crate::diagnostic::RuleId;
use crate::manifest::error::Location;
use crate::manifest::path::FieldPath;
use crate::names;

/// Version of the JSON documents this module writes.
pub const SCHEMA_VERSION: u32 = 1;

/// Renders a `validate` report.
///
/// `--quiet` suppresses the document only when validation passed.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let (status, rules, findings): (&str, &[RuleId], &[Finding]) = match &report.outcome {
        Outcome::Checked { findings, rules } if report.errors() > 0 => ("fail", rules, findings),
        Outcome::Checked { findings, rules } => ("pass", rules, findings),
        Outcome::Invalid(_) => ("invalid", &[], &[]),
        Outcome::Unloadable(_) => ("error", &[], &[]),
    };
    if status == "pass" && options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }

    let mut fields = vec![
        ("schema_version", SCHEMA_VERSION.to_string()),
        ("command", string("validate")),
        (
            "manifest",
            report
                .file
                .as_ref()
                .map_or_else(null, |file| string(&file.display().to_string())),
        ),
        ("status", string(status)),
        (
            "rules",
            array(rules.iter().map(|rule| string(&rule.to_string()))),
        ),
        ("checks", array(findings.iter().map(check))),
        (
            "summary",
            object(&[
                ("errors", report.errors().to_string()),
                ("warnings", report.warnings().to_string()),
            ]),
        ),
    ];
    match &report.outcome {
        Outcome::Checked { .. } => {}
        Outcome::Invalid(err) => fields.push((
            "error",
            object(&[
                ("kind", string(err.kind.as_str())),
                ("path", string(&err.path.to_string())),
                ("location", location(err.location)),
                ("message", string(&err.reason)),
                ("fix", string(&err.fix)),
            ]),
        )),
        Outcome::Unloadable(err) => fields.push((
            "error",
            object(&[
                ("kind", string(err.kind())),
                ("path", null()),
                ("location", null()),
                ("message", string(&err.to_string())),
                ("fix", string(&err.fix())),
            ]),
        )),
    }
    document(&object(&fields))
}

/// Renders `kekkai version`.
#[must_use]
pub fn version(options: Options) -> Rendered {
    if options.verbosity == Verbosity::Quiet {
        return Rendered::default();
    }
    document(&object(&[
        ("schema_version", SCHEMA_VERSION.to_string()),
        ("command", string("version")),
        ("name", string(names::COMMAND)),
        ("version", string(env!("CARGO_PKG_VERSION"))),
    ]))
}

/// A JSON string literal for `text`.
#[must_use]
pub fn string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn check(finding: &Finding) -> String {
    let diagnostic = &finding.diagnostic;
    object(&[
        ("rule", string(&diagnostic.rule.to_string())),
        ("severity", string(diagnostic.severity.as_str())),
        ("path", path(&diagnostic.path)),
        ("location", location(finding.place.location)),
        ("message", string(&diagnostic.message)),
        ("fix", string(&diagnostic.fix)),
    ])
}

fn path(path: &FieldPath) -> String {
    string(&path.to_string())
}

fn location(location: Option<Location>) -> String {
    location.map_or_else(null, |location| {
        object(&[
            ("line", location.line.to_string()),
            ("column", location.column.to_string()),
        ])
    })
}

fn null() -> String {
    "null".to_owned()
}

/// An object from keys and already-encoded values, in order.
fn object(fields: &[(&str, String)]) -> String {
    let members: Vec<String> = fields
        .iter()
        .map(|(key, value)| format!("{}:{value}", string(key)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// An array of already-encoded values.
fn array(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

fn document(json: &str) -> Rendered {
    Rendered {
        stdout: format!("{json}\n"),
        ..Rendered::default()
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{string, validate, version};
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

    /// Parses stdout as exactly one JSON document followed by a newline.
    fn document(out: &Rendered) -> Value {
        assert_eq!(out.stderr, "", "JSON output must not write to stderr");
        assert!(out.stdout.ends_with('\n'), "{}", out.stdout);
        assert_eq!(out.stdout.lines().count(), 1, "{}", out.stdout);
        serde_json::from_str(&out.stdout).unwrap()
    }

    #[test]
    fn strings_are_escaped() {
        for text in [
            "",
            "plain",
            "quote \" and backslash \\",
            "line\nbreak\r\ttab",
            "control \u{0} \u{1} \u{1f} \u{7f} \u{85}",
            "日本語と絵文字 🦀",
            "\u{2028}\u{2029}",
        ] {
            let encoded = string(text);
            let decoded: String = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, text, "{encoded}");
            assert!(!encoded.chars().any(char::is_control), "{encoded:?}");
        }
    }

    #[test]
    fn a_passing_manifest() {
        let doc = document(&render(SAFE, Options::default()));
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["command"], "validate");
        assert_eq!(doc["manifest"], "harness.yaml");
        assert_eq!(
            doc["manifest_hash"],
            "sha256:7ef3ec8a17e24492027ddf9e8afd5a30f4d1fef42117b35f1e4c168fb1601729"
        );
        assert_eq!(doc["status"], "pass");
        assert_eq!(doc["checks"], json!([]));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 0}));
        assert_eq!(
            doc["rules"],
            json!(["HARNESS-E008", "HARNESS-E009", "HARNESS-E011"])
        );
        assert!(doc.get("error").is_none(), "{doc}");
    }

    #[test]
    fn a_manifest_with_findings() {
        let doc = document(&render(BROKEN, Options::default()));
        assert_eq!(doc["status"], "fail");
        assert_eq!(doc["summary"], json!({"errors": 2, "warnings": 0}));
        let checks = doc["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0]["rule"], "HARNESS-E011");
        assert_eq!(checks[0]["severity"], "error");
        assert_eq!(checks[0]["path"], "tools[0].command");
        assert_eq!(checks[0]["location"], json!({"line": 25, "column": 5}));
        assert!(
            checks[0]["message"]
                .as_str()
                .unwrap()
                .contains("mail-mcp --all")
        );
        assert!(!checks[0]["fix"].as_str().unwrap().is_empty());
        assert_eq!(checks[1]["rule"], "HARNESS-E008");
        assert_eq!(checks[1]["path"], "limits");
        assert_eq!(checks[1]["location"], Value::Null);
        assert!(checks[1]["fix"].as_str().unwrap().contains('\n'));
    }

    #[test]
    fn a_schema_violation() {
        let text = SAFE.replace("    input_trust: trusted", "    input_trsut: trusted");
        let doc = document(&render(&text, Options::default()));
        assert_eq!(doc["status"], "invalid");
        assert_eq!(doc["checks"], json!([]));
        let error = &doc["error"];
        assert_eq!(error["kind"], "unknown_field");
        assert_eq!(error["path"], "tools[0].input_trsut");
        assert_eq!(error["location"], json!({"line": 46, "column": 5}));
        assert!(error["message"].as_str().unwrap().contains("input_trsut"));
        assert!(error["fix"].as_str().unwrap().contains("input_trust"));
    }

    #[test]
    fn a_file_that_cannot_be_loaded() {
        let report = Report {
            file: None,
            hash: None,
            outcome: Outcome::Unloadable(LoadError::NotFound {
                searched_from: PathBuf::from("/work/agent"),
            }),
        };
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["status"], "error");
        assert_eq!(doc["manifest"], Value::Null);
        assert_eq!(doc["error"]["kind"], "not_found");
        assert_eq!(doc["error"]["path"], Value::Null);
        assert_eq!(doc["error"]["location"], Value::Null);
        assert!(
            doc["error"]["message"]
                .as_str()
                .unwrap()
                .contains("/work/agent")
        );
        assert!(doc["error"]["fix"].as_str().unwrap().contains("--file"));
    }

    #[test]
    fn quiet_suppresses_only_success() {
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(render(SAFE, quiet), Rendered::default());
        assert_eq!(document(&render(BROKEN, quiet))["status"], "fail");
    }

    #[test]
    fn color_never_reaches_json() {
        let colored = Options {
            color: Color {
                stdout: true,
                stderr: true,
            },
            ..Options::default()
        };
        let out = render(BROKEN, colored);
        assert!(!out.stdout.contains('\u{1b}'), "{}", out.stdout);
        document(&out);
    }

    #[test]
    fn version_document() {
        let doc = document(&version(Options::default()));
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["command"], "version");
        assert_eq!(doc["name"], "kekkai");
        assert_eq!(doc["version"], env!("CARGO_PKG_VERSION"));
    }

    fn place(path: &str, label: &str, location: Option<Location>) -> Place {
        Place {
            path: FieldPath::parse(path).unwrap(),
            label: label.to_owned(),
            location,
        }
    }

    fn at(line: usize, column: usize) -> Location {
        Location { line, column }
    }

    /// A checked report holding exactly `findings`.
    fn report_of(findings: Vec<Finding>) -> Report {
        Report {
            file: Some(PathBuf::from("harness.yaml")),
            hash: Some(ManifestHash::of(b"abc")),
            outcome: Outcome::Checked {
                findings,
                rules: &[RuleId::MissingLimit],
            },
        }
    }

    fn finding(rule: RuleId, message: &str, fix: &str, related: Vec<Place>) -> Finding {
        let path = FieldPath::parse("tools[0].input_trust").unwrap();
        Finding {
            diagnostic: Diagnostic::new(rule, path.clone(), message, fix)
                .with_related(related.iter().map(|place| place.path.clone())),
            place: place(
                "tools[0].input_trust",
                "tools[a].input_trust",
                Some(at(3, 5)),
            ),
            related,
        }
    }

    #[test]
    fn every_check_has_the_required_fields() {
        let doc = document(&render(BROKEN, Options::default()));
        for check in doc["checks"].as_array().unwrap() {
            for field in ["rule", "severity", "path", "message", "fix"] {
                assert!(check[field].is_string(), "{field}: {check}");
            }
            assert_eq!(check["related"], json!([]), "{check}");
        }
        assert_eq!(
            doc["manifest_hash"],
            "sha256:df7a1c6726260f80ec12b947893093c5026164b070a635388229ad7bbf3a4596"
        );
    }

    #[test]
    fn related_fields_appear_beside_the_main_path() {
        let report = report_of(vec![finding(
            RuleId::UntrustedReaderWithExternalSender,
            "m",
            "f",
            vec![
                place("tools[1]", "tools[b]", Some(at(9, 5))),
                place("tools[2].approval", "tools[c].approval", None),
            ],
        )]);
        let doc = document(&validate(&report, Options::default()));
        let check = &doc["checks"][0];
        assert_eq!(check["path"], "tools[0].input_trust");
        assert_eq!(check["location"], json!({"line": 3, "column": 5}));
        assert_eq!(
            check["related"],
            json!([
                {"path": "tools[1]", "location": {"line": 9, "column": 5}},
                {"path": "tools[2].approval", "location": null},
            ])
        );
    }

    #[test]
    fn plan_only_fields_are_absent() {
        let mut texts = vec![
            render(SAFE, Options::default()).stdout,
            render(BROKEN, Options::default()).stdout,
        ];
        texts.push(render("apiVersion: harness/v2\n", Options::default()).stdout);
        for text in texts {
            for field in [
                "changes",
                "capability_diff",
                "boundary_check",
                "permission_increases",
            ] {
                assert!(!text.contains(&format!("\"{field}\"")), "{field}: {text}");
            }
        }
    }

    #[test]
    fn keys_come_in_a_fixed_order() {
        let out = render(BROKEN, Options::default()).stdout;
        let order = [
            "\"schema_version\":",
            "\"command\":",
            "\"manifest\":",
            "\"manifest_hash\":",
            "\"status\":",
            "\"rules\":",
            "\"checks\":",
            "\"summary\":",
        ];
        let positions: Vec<usize> = order
            .iter()
            .map(|key| out.find(key).unwrap_or_else(|| panic!("{key}: {out}")))
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out}");
        let check_order = [
            "\"rule\":",
            "\"severity\":",
            "\"path\":",
            "\"location\":",
            "\"related\":",
            "\"message\":",
            "\"fix\":",
        ];
        let first_check = &out[out.find("\"checks\":").unwrap()..];
        let positions: Vec<usize> = check_order
            .iter()
            .map(|key| first_check.find(key).unwrap())
            .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{out}");
    }

    #[test]
    fn special_characters_survive() {
        let nasty = "quote \" backslash \\ newline \n tab \t nul \u{0} esc \u{1b} del \u{7f} 日本語 🦀 \u{2028}";
        let mut report = report_of(vec![finding(RuleId::MissingLimit, nasty, nasty, vec![])]);
        report.file = Some(PathBuf::from(format!("dir/{nasty}.yaml")));
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["manifest"], format!("dir/{nasty}.yaml"));
        assert_eq!(doc["checks"][0]["message"], nasty);
        assert_eq!(doc["checks"][0]["fix"], nasty);

        let text = BROKEN.replace(
            r#"command: "mail-mcp --all""#,
            r#"command: "mail \"mcp\" \\ \t 日本語""#,
        );
        let doc = document(&render(&text, Options::default()));
        assert!(
            doc["checks"][0]["message"]
                .as_str()
                .unwrap()
                .contains("mail \"mcp\" \\ \t 日本語"),
            "{doc}"
        );
    }

    #[test]
    fn invalid_and_unreadable_manifests_still_carry_their_hash() {
        let doc = document(&render("apiVersion: harness/v2\n", Options::default()));
        assert_eq!(
            doc["manifest_hash"],
            ManifestHash::of(b"apiVersion: harness/v2\n").to_string()
        );
        let doc = document(&render("\u{feff}\u{0}", Options::default()));
        assert!(doc["manifest_hash"].is_string(), "{doc}");
    }

    #[test]
    fn a_file_that_cannot_be_loaded_has_no_hash() {
        let report = Report {
            file: None,
            hash: None,
            outcome: Outcome::Unloadable(LoadError::NotFound {
                searched_from: PathBuf::from("/work"),
            }),
        };
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["manifest_hash"], Value::Null);
        assert_eq!(doc["checks"], json!([]));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 0}));
    }

    #[test]
    fn quiet_prints_nothing_for_warnings_only() {
        let report = report_of(vec![finding(RuleId::LatestImageTag, "m", "f", vec![])]);
        assert_eq!(report.exit(), crate::exit_code::Exit::Success);
        let quiet = Options {
            verbosity: Verbosity::Quiet,
            ..Options::default()
        };
        assert_eq!(validate(&report, quiet), Rendered::default());
        let doc = document(&validate(&report, Options::default()));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 1}));
        assert_eq!(doc["checks"][0]["severity"], "warning");
    }
}
