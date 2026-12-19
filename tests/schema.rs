//! JSON Schema publication: generated files, fixture validation, init modelines.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;
use kekkai::manifest::yaml::{self, Node, Resolved, Value};
use serde_json::{Map, Number, Value as Json};

const HARNESS_SCHEMA_PATH: &str = "schemas/harness.schema.json";
const BOUNDARY_SCHEMA_PATH: &str = "schemas/boundary.schema.json";
const HARNESS_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/harness.schema.json";
const BOUNDARY_SCHEMA_URL: &str =
    "https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/boundary.schema.json";
const HARNESS_MODELINE: &str = "# yaml-language-server: $schema=https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/harness.schema.json";
const BOUNDARY_MODELINE: &str = "# yaml-language-server: $schema=https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/boundary.schema.json";

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read_repo(relative: &str) -> String {
    fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|err| panic!("{relative} must exist: {err}"))
}

fn yaml_to_json(text: &str) -> Json {
    let node = yaml::parse(text).unwrap_or_else(|err| panic!("YAML must parse: {err:?}"));
    node_to_json(&node)
}

fn node_to_json(node: &Node) -> Json {
    match &node.value {
        Value::Scalar(scalar) => match scalar.resolve() {
            Resolved::Null => Json::Null,
            Resolved::Bool(value) => Json::Bool(value),
            Resolved::Int(Some(value)) => Json::Number(value.into()),
            Resolved::Int(None) => Json::String(scalar.text.clone()),
            Resolved::Float(value) => Json::Number(
                Number::from_f64(value).unwrap_or_else(|| panic!("non-finite YAML float {value}")),
            ),
            Resolved::Str(text) => Json::String(text.to_owned()),
        },
        Value::Sequence(items) => Json::Array(items.iter().map(node_to_json).collect()),
        Value::Mapping(entries) => {
            let mut map = Map::new();
            for entry in entries {
                map.insert(entry.key.clone(), node_to_json(&entry.value));
            }
            Json::Object(map)
        }
    }
}

fn load_schema(relative: &str) -> Json {
    serde_json::from_str(&read_repo(relative)).unwrap_or_else(|err| {
        panic!("{relative} must be JSON: {err}");
    })
}

fn validator(schema: &Json) -> jsonschema::Validator {
    jsonschema::draft202012::options()
        .build(schema)
        .unwrap_or_else(|err| panic!("schema must compile: {err}"))
}

fn assert_valid(schema: &Json, yaml: &str, label: &str) {
    let instance = yaml_to_json(yaml);
    let validator = validator(schema);
    if let Err(error) = validator.validate(&instance) {
        panic!("{label} must pass the JSON Schema: {error}");
    }
}

fn assert_invalid(schema: &Json, yaml: &str, label: &str) {
    let instance = yaml_to_json(yaml);
    let validator = validator(schema);
    assert!(
        !validator.is_valid(&instance),
        "{label} must fail the JSON Schema"
    );
}

fn maybe_update(relative: &str, generated: &str) -> String {
    let path = repo_path(relative);
    if std::env::var_os("KEKKAI_UPDATE_SCHEMA").is_some() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, generated).unwrap();
        return generated.to_owned();
    }
    read_repo(relative)
}

fn declaration_yamls() -> Vec<(String, String, bool)> {
    let mut files = vec![
        (
            "tests/fixtures/safe.yaml".to_owned(),
            read_repo("tests/fixtures/safe.yaml"),
            true,
        ),
        (
            "tests/fixtures/minimal.yaml".to_owned(),
            read_repo("tests/fixtures/minimal.yaml"),
            true,
        ),
        (
            "tests/fixtures/broken.yaml".to_owned(),
            read_repo("tests/fixtures/broken.yaml"),
            true,
        ),
        (
            "tests/fixtures/boundary.yaml".to_owned(),
            read_repo("tests/fixtures/boundary.yaml"),
            false,
        ),
    ];
    let examples = repo_path("examples");
    if examples.is_dir() {
        collect_yaml(&examples, &mut files);
    }
    files
}

fn collect_yaml(dir: &Path, files: &mut Vec<(String, String, bool)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_yaml(&path, files);
            continue;
        }
        if path.extension().and_then(|ext| ext.to_str()) != Some("yaml") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let relative = path
            .strip_prefix(env!("CARGO_MANIFEST_DIR"))
            .unwrap()
            .display()
            .to_string();
        let is_harness = text.contains("kind: AgentEnvironment");
        files.push((relative, text, is_harness));
    }
}

#[test]
fn committed_schemas_match_generator() {
    let harness = kekkai::schema::harness_schema_pretty();
    let boundary = kekkai::schema::boundary_schema_pretty();
    let committed_harness = maybe_update(HARNESS_SCHEMA_PATH, &harness);
    let committed_boundary = maybe_update(BOUNDARY_SCHEMA_PATH, &boundary);
    assert_eq!(
        committed_harness, harness,
        "schemas/harness.schema.json drifted; regenerate with KEKKAI_UPDATE_SCHEMA=1"
    );
    assert_eq!(
        committed_boundary, boundary,
        "schemas/boundary.schema.json drifted; regenerate with KEKKAI_UPDATE_SCHEMA=1"
    );
}

#[test]
fn generated_schemas_are_draft_2020_12_with_ids() {
    let harness = load_schema(HARNESS_SCHEMA_PATH);
    let boundary = load_schema(BOUNDARY_SCHEMA_PATH);
    assert_eq!(
        harness["$schema"].as_str(),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(
        boundary["$schema"].as_str(),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(harness["$id"].as_str(), Some(HARNESS_SCHEMA_URL));
    assert_eq!(boundary["$id"].as_str(), Some(BOUNDARY_SCHEMA_URL));
    assert_eq!(harness["additionalProperties"], Json::Bool(false));
    assert_eq!(boundary["additionalProperties"], Json::Bool(false));
}

#[test]
fn fixtures_and_examples_pass_generated_schema() {
    let harness = load_schema(HARNESS_SCHEMA_PATH);
    let boundary = load_schema(BOUNDARY_SCHEMA_PATH);
    for (label, text, is_harness) in declaration_yamls() {
        if is_harness {
            assert_valid(&harness, &text, &label);
        } else {
            assert_valid(&boundary, &text, &label);
        }
    }
}

#[test]
fn unknown_fields_fail_the_schema() {
    let harness = load_schema(HARNESS_SCHEMA_PATH);
    let boundary = load_schema(BOUNDARY_SCHEMA_PATH);
    let safe = read_repo("tests/fixtures/safe.yaml");
    let unknown_top = format!("{safe}unknown_top: true\n");
    assert_invalid(&harness, &unknown_top, "unknown top-level field");
    let typo = safe.replacen("    input_trust: trusted", "    input_trsut: trusted", 1);
    assert_invalid(&harness, &typo, "misspelled tools.input_trust");

    let boundary_text = read_repo("tests/fixtures/boundary.yaml");
    let unknown_boundary = format!("{boundary_text}extra: 1\n");
    assert_invalid(&boundary, &unknown_boundary, "unknown boundary field");
}

#[test]
fn schema_rejects_wrong_types_enums_and_forbidden_fields() {
    let harness = load_schema(HARNESS_SCHEMA_PATH);
    let safe = read_repo("tests/fixtures/safe.yaml");
    assert_invalid(
        &harness,
        &safe.replacen("    cpu: \"1\"", "    cpu: 1", 1),
        "unquoted cpu",
    );
    assert_invalid(
        &harness,
        &safe.replacen("  provider: anthropic", "  provider: anthropicc", 1),
        "unknown provider",
    );
    let endpoint = safe.replacen(
        "  credential: anthropic-api-key",
        "  credential: anthropic-api-key\n  endpoint: https://example.invalid/v1",
        1,
    );
    assert_invalid(&harness, &endpoint, "endpoint without custom provider");
}

#[test]
fn schema_still_allows_rule_checked_drafts() {
    let harness = load_schema(HARNESS_SCHEMA_PATH);
    let minimal = read_repo("tests/fixtures/minimal.yaml");
    let without_limits = minimal
        .lines()
        .take_while(|line| *line != "limits:")
        .collect::<Vec<_>>()
        .join("\n");
    assert_valid(
        &harness,
        &without_limits,
        "missing limits stays a later rule (HARNESS-E008)",
    );

    let shell = format!(
        "{}\ntools:\n  - name: mail-mcp\n    source: mcp\n    command: \"mail-mcp --all\"\n",
        read_repo("tests/fixtures/minimal.yaml")
    );
    assert_valid(
        &harness,
        &shell,
        "shell command stays a later rule (HARNESS-E011)",
    );
}

#[test]
fn init_writes_schema_modelines() {
    let dir = tempfile_dir();
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    let harness = fs::read_to_string(dir.join("harness.yaml")).unwrap();
    let boundary = fs::read_to_string(dir.join("boundary.yaml")).unwrap();
    assert_eq!(
        harness.lines().next(),
        Some(HARNESS_MODELINE),
        "init harness.yaml must start with the yaml-language-server modeline"
    );
    assert_eq!(
        boundary.lines().next(),
        Some(BOUNDARY_MODELINE),
        "init boundary.yaml must start with the yaml-language-server modeline"
    );
    let harness_schema = load_schema(HARNESS_SCHEMA_PATH);
    let boundary_schema = load_schema(BOUNDARY_SCHEMA_PATH);
    assert_valid(&harness_schema, &harness, "init harness.yaml");
    assert_valid(&boundary_schema, &boundary, "init boundary.yaml");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn readme_points_at_published_schema() {
    let readme = read_repo("README.md");
    assert!(
        readme.contains("schemas/harness.schema.json"),
        "README must name the published harness schema"
    );
    assert!(
        readme.contains("schemas/boundary.schema.json"),
        "README must name the published boundary schema"
    );
    assert!(
        readme.contains("yaml-language-server"),
        "README must mention the editor modeline"
    );
    assert!(
        readme.contains("kekkai validate") || readme.contains("`validate`"),
        "README must say validate/plan remain the authority"
    );
}

#[test]
fn boundary_unknown_fields_are_rejected_by_parser() {
    let text = format!(
        "{}\nnot_a_field: true\n",
        read_repo("tests/fixtures/boundary.yaml")
    );
    let err = kekkai::boundary::parse(&text).unwrap_err();
    assert_eq!(
        err.kind,
        kekkai::manifest::error::SchemaErrorKind::UnknownField
    );
}

fn tempfile_dir() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kekkai-schema-{}-{}",
        std::process::id(),
        N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}
