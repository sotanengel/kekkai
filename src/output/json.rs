//! Machine-readable output (design document section 2.5).
//!
//! The document always goes to stdout as one JSON object followed by a
//! newline, and never mixes with human text. It carries
//! `"schema_version": 1`; adding fields is compatible, removing or changing
//! them is not.

use super::{Options, Rendered};
use crate::commands::validate::Report;

/// Version of the JSON documents this module writes.
pub const SCHEMA_VERSION: u32 = 1;

/// Renders a `validate` report.
#[must_use]
pub fn validate(report: &Report, options: Options) -> Rendered {
    let _ = (report, options, SCHEMA_VERSION);
    Rendered::default()
}

/// Renders `kekkai version`.
#[must_use]
pub fn version(options: Options) -> Rendered {
    let _ = options;
    Rendered::default()
}

/// A JSON string literal for `text`.
#[must_use]
pub fn string(text: &str) -> String {
    text.to_owned()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::{string, validate, version};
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
        assert_eq!(doc["status"], "pass");
        assert_eq!(doc["checks"], json!([]));
        assert_eq!(doc["summary"], json!({"errors": 0, "warnings": 0}));
        assert_eq!(doc["rules"], json!(["HARNESS-E008", "HARNESS-E011"]));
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
}
