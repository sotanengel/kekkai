//! End-to-end tests of `kekkai validate` and the common flags.
//!
//! Tests never change this process's working directory or environment:
//! child processes get theirs through `current_dir` and `env`, and in-process
//! runs get an injected [`Context`].

// Test code may abort on setup failures; the deny lints in Cargo.toml target
// the shipped binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::ffi::OsString;
use std::path::Path;

use assert_cmd::Command;
use assert_cmd::assert::Assert;
use assert_cmd::cargo::cargo_bin_cmd;
use kekkai::app::{Context, run};
use kekkai::exit_code::Exit;
use serde_json::Value;

use common::{BROKEN, MINIMAL, SAFE, TempDir};

const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

/// `kekkai` run in `dir` with no `NO_COLOR` inherited from the test runner.
fn kekkai_in(dir: &Path) -> Command {
    let mut cmd = cargo_bin_cmd!("kekkai");
    cmd.current_dir(dir).env_remove("NO_COLOR");
    cmd
}

fn stdout_of(assert: &Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn stderr_of(assert: &Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

/// Validates `text` written as `harness.yaml` in a fresh directory.
fn validate_text(text: &str, extra: &[&str]) -> Assert {
    let dir = TempDir::new();
    dir.write("harness.yaml", text);
    kekkai_in(dir.path()).arg("validate").args(extra).assert()
}

// --- Results and exit codes -------------------------------------------------

#[test]
fn safe_example_passes_naming_the_file_and_its_hash_first() {
    let assert = validate_text(SAFE, &[]).success().stderr("");
    let stdout = stdout_of(&assert);
    assert_eq!(
        stdout.lines().next(),
        Some("宣言: harness.yaml (sha256:5ded81922949...)"),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("validate成功: エラー 0、警告 3。\n"),
        "{stdout}"
    );
}

#[test]
fn minimal_manifest_passes() {
    validate_text(MINIMAL, &[]).success().stderr("");
}

fn manifest_mounting(workspace: &str, mounts: &str) -> String {
    format!(
        r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: mounts
model:
  provider: local
  name: llama-3
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  filesystem:
    workspace:
      path: {workspace}
      mode: read-write
    mounts:
{mounts}limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
"
    )
}

#[test]
fn system_directories_and_symlink_mounts_are_e006() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new();
    dir.dir(".harness");
    symlink("/etc", dir.path().join("link-etc")).unwrap();
    symlink(dir.path().join(".harness"), dir.path().join("link-harness")).unwrap();
    symlink("/var/run/docker.sock", dir.path().join("link-sock")).unwrap();
    symlink("/etc", dir.path().join("workspace")).unwrap();

    let mounts = r"      - path: ./link-etc
        mode: read-write
      - path: ./link-harness
        mode: read-only
      - path: ./link-sock
        mode: read-only
      - path: /proc
        mode: read-only
      - path: /sys
        mode: read-only
      - path: /dev
        mode: read-only
      - path: /run
        mode: read-only
      - path: /root
        mode: read-only
      - path: /var
        mode: read-only
      - path: /usr
        mode: read-only
      - path: /bin
        mode: read-only
";
    let text = manifest_mounting("./workspace", mounts);
    dir.write("harness.yaml", &text);
    let assert = kekkai_in(dir.path())
        .arg("validate")
        .assert()
        .code(EXIT_FAILURE);
    let stderr = stderr_of(&assert);
    let count = stderr.matches("[HARNESS-E006]").count();
    assert!(
        count >= 12,
        "expected E006 for symlink /etc, .harness, docker.sock, workspace symlink, and system dirs, got {count}:\n{stderr}"
    );
}

#[test]
fn broken_example_reports_e011_and_e008_with_exit_1() {
    let assert = validate_text(BROKEN, &[]).code(EXIT_FAILURE).stdout("");
    let stderr = stderr_of(&assert);
    for expected in [
        "[HARNESS-E011]",
        "[HARNESS-E008]",
        "tools[mail-reader].command (harness.yaml:25:5)",
        "場所: ",
        "理由: ",
        "修正: ",
    ] {
        assert!(stderr.contains(expected), "missing {expected:?}:\n{stderr}");
    }
}

#[test]
fn structural_violations_exit_2_with_their_location() {
    let cases: &[(&str, &str, &str, &str)] = &[
        // (description, from, to, expected place)
        (
            "unknown top-level field",
            "kind: AgentEnvironment\n",
            "kind: AgentEnvironment\nextra: 1\n",
            "extra (harness.yaml:3:1)",
        ),
        (
            "unknown nested field",
            "    input_trust: trusted",
            "    input_trsut: trusted",
            "tools[0].input_trsut (harness.yaml:47:5)",
        ),
        (
            "unknown field under resources",
            "    timeout: 30m",
            "    timeout: 30m\n    gpus: 1",
            "runtime.resources.gpus",
        ),
        (
            "duplicate key",
            "  name: doc-summarizer\n",
            "  name: doc-summarizer\n  name: other\n",
            "metadata.name",
        ),
        (
            "value outside an enum",
            "  backend: docker",
            "  backend: podman",
            "runtime.backend (harness.yaml:",
        ),
        (
            "type mismatch",
            "      irreversible: false",
            "      irreversible: no",
            "tools[0].permissions.irreversible (harness.yaml:",
        ),
        (
            "format error",
            "    memory: 2Gi",
            "    memory: 2GB",
            "runtime.resources.memory (harness.yaml:",
        ),
        (
            "missing conditional field",
            "    env: ANTHROPIC_API_KEY\n",
            "",
            "credentials[0].env (harness.yaml:",
        ),
        (
            "apiVersion mismatch",
            "apiVersion: harness/v1",
            "apiVersion: harness/v2",
            "apiVersion (harness.yaml:1:",
        ),
        (
            "kind mismatch",
            "kind: AgentEnvironment",
            "kind: Agent",
            "kind (harness.yaml:2:",
        ),
        (
            "bad interpolation",
            "  description: 社内文書検索と要約。外部送信は承認必須。",
            "  description: ${HOME}",
            "metadata.description (harness.yaml:",
        ),
    ];
    for (what, from, to, place) in cases {
        assert!(SAFE.contains(from), "{what}: fixture lacks {from:?}");
        let assert = validate_text(&SAFE.replacen(from, to, 1), &[])
            .code(EXIT_USAGE)
            .stdout("");
        let stderr = stderr_of(&assert);
        assert!(
            stderr.contains(&format!("場所: {place}")),
            "{what}: expected place {place:?}:\n{stderr}"
        );
        assert!(stderr.contains("理由: "), "{what}:\n{stderr}");
        assert!(stderr.contains("修正: "), "{what}:\n{stderr}");
    }
}

#[test]
fn duplicate_tool_and_credential_names_exit_2() {
    for (from, to, place) in [
        (
            "  - name: slack-draft",
            "  - name: doc-search",
            "tools[1].name (harness.yaml:49:5)",
        ),
        (
            "  - name: slack-bot-token",
            "  - name: anthropic-api-key",
            "credentials[1].name (harness.yaml:69:5)",
        ),
    ] {
        let text = SAFE.replacen(from, to, 1);
        let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_USAGE).stdout(""));
        assert!(stderr.contains(&format!("場所: {place}")), "{stderr}");
        assert!(stderr.contains("一意"), "{stderr}");

        let doc = json_of(
            &validate_text(&text, &["--format", "json"])
                .code(EXIT_USAGE)
                .stderr(""),
        );
        assert_eq!(doc["status"], "invalid");
        assert_eq!(doc["error"]["kind"], "duplicate_name");
        assert_eq!(doc["checks"], serde_json::json!([]));
    }
}

#[test]
fn a_broken_reference_exits_1_with_e009() {
    let text = SAFE.replacen(
        "  credential: anthropic-api-key",
        "  credential: anthropic-key",
        1,
    );
    let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_FAILURE).stdout(""));
    for expected in [
        "[HARNESS-E009]",
        "model.credential (harness.yaml:11:3)",
        "anthropic-key",
        "credential: anthropic-api-key",
    ] {
        assert!(stderr.contains(expected), "missing {expected:?}:\n{stderr}");
    }
}

#[test]
fn m1_acceptance_safe_passes_and_broken_reports_schema_level_errors_only() {
    let doc = json_of(&validate_text(SAFE, &["--format", "json"]).success());
    assert_eq!(doc["summary"]["errors"], 0);
    assert_eq!(doc["summary"]["warnings"], 3);
    let rules: Vec<&str> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["rule"].as_str().unwrap())
        .collect();
    assert_eq!(rules, ["HARNESS-W001", "HARNESS-W021", "HARNESS-W022"]);

    let doc = json_of(&validate_text(BROKEN, &["--format", "json"]).code(EXIT_FAILURE));
    let rules: Vec<&str> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"HARNESS-E008"), "{rules:?}");
    assert!(rules.contains(&"HARNESS-E011"), "{rules:?}");
    assert!(!rules.contains(&"HARNESS-E009"), "{rules:?}");
    assert!(
        doc["rules"]
            .as_array()
            .unwrap()
            .contains(&Value::from("HARNESS-E009")),
        "E009 must have run: {doc}"
    );
}

#[test]
fn quoted_values_are_set_off_from_the_following_particle() {
    let text = SAFE.replacen("      irreversible: false", "      irreversible: \"no\"", 1);
    let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_USAGE));
    assert!(
        stderr.contains("文字列 \"no\" が書かれています"),
        "{stderr}"
    );

    let text = SAFE.replacen(
        "kind: AgentEnvironment\n",
        "kind: AgentEnvironment\nextra: 1\n",
        1,
    );
    let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_USAGE));
    assert!(stderr.contains("最上位に書けるフィールド"), "{stderr}");

    let text = SAFE.replacen("    input_trust: trusted", "    input_trsut: trusted", 1);
    let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_USAGE));
    assert!(stderr.contains("tools[0] に書けるフィールド"), "{stderr}");
}

#[test]
fn yaml_1_1_words_stay_strings() {
    let text = MINIMAL.replace("  name: minimal-agent", "  name: \"no\"\n  description: on");
    validate_text(&text, &[]).success();
    let text = MINIMAL.replace("  name: minimal-agent", "  name: no");
    validate_text(&text, &[]).success();
}

#[test]
fn validate_does_not_read_environment_values_or_referenced_files() {
    let text = MINIMAL.replace("  name: llama-3", "  name: ${env:KEKKAI_TEST_SURELY_UNSET}");
    let dir = TempDir::new();
    dir.write(
        "harness.yaml",
        format!("{text}boundary:\n  ref: ./no-such-boundary.yaml\n"),
    );
    kekkai_in(dir.path())
        .env_remove("KEKKAI_TEST_SURELY_UNSET")
        .arg("validate")
        .assert()
        .success()
        .stderr("");
}

#[test]
fn a_file_over_one_mebibyte_is_rejected() {
    let mut text = MINIMAL.to_owned();
    text.push_str(&"#".repeat(1 << 20));
    let stderr = stderr_of(&validate_text(&text, &[]).code(EXIT_USAGE));
    assert!(stderr.contains("1 MiB"), "{stderr}");
}

#[test]
fn a_file_that_is_not_utf8_is_rejected() {
    let dir = TempDir::new();
    let mut bytes = MINIMAL.as_bytes().to_vec();
    bytes.extend_from_slice(b"# \xff\n");
    dir.write("harness.yaml", bytes);
    let assert = kekkai_in(dir.path())
        .arg("validate")
        .assert()
        .code(EXIT_USAGE);
    assert!(stderr_of(&assert).contains("UTF-8"));
}

// --- Finding the manifest ---------------------------------------------------

#[test]
fn the_manifest_is_found_in_a_parent_directory() {
    let dir = TempDir::new();
    dir.write("harness.yaml", MINIMAL);
    let nested = dir.dir("src/deep");
    let assert = kekkai_in(&nested).arg("validate").assert().success();
    let stdout = stdout_of(&assert);
    assert!(stdout.contains(" ../../harness.yaml"), "{stdout}");
}

#[test]
fn the_nearest_manifest_wins() {
    let dir = TempDir::new();
    dir.write("harness.yaml", BROKEN);
    dir.write("agent/harness.yaml", MINIMAL);
    let nested = dir.dir("agent/src");
    kekkai_in(&nested).arg("validate").assert().success();
}

#[test]
fn a_directory_named_like_the_manifest_is_skipped() {
    let dir = TempDir::new();
    dir.write("harness.yaml", MINIMAL);
    dir.dir("agent/harness.yaml");
    let nested = dir.dir("agent");
    kekkai_in(&nested).arg("validate").assert().success();
}

#[test]
fn file_flag_is_resolved_against_the_working_directory() {
    let dir = TempDir::new();
    dir.write("conf/agent.yaml", BROKEN);
    let assert = kekkai_in(dir.path())
        .args(["validate", "--file", "conf/agent.yaml"])
        .assert()
        .code(EXIT_FAILURE);
    assert!(stderr_of(&assert).contains("conf/agent.yaml:25:5"));
}

#[test]
fn file_flag_overrides_discovery() {
    let dir = TempDir::new();
    dir.write("harness.yaml", BROKEN);
    let other = dir.write("other.yaml", MINIMAL);
    kekkai_in(dir.path())
        .args(["validate", "--file"])
        .arg(&other)
        .assert()
        .success();
}

#[test]
fn a_missing_file_flag_path_exits_2() {
    let dir = TempDir::new();
    let assert = kekkai_in(dir.path())
        .args(["validate", "--file", "nope.yaml"])
        .assert()
        .code(EXIT_USAGE)
        .stdout("");
    assert!(stderr_of(&assert).contains("nope.yaml"));
}

#[test]
fn a_directory_given_as_file_exits_2() {
    let dir = TempDir::new();
    dir.dir("conf");
    kekkai_in(dir.path())
        .args(["validate", "--file", "conf"])
        .assert()
        .code(EXIT_USAGE)
        .stdout("");
}

#[cfg(unix)]
#[test]
fn an_unreadable_file_exits_2() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new();
    let path = dir.write("harness.yaml", MINIMAL);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&path).is_ok() {
        // Running as root: permissions do not apply, so there is nothing to test.
        return;
    }
    let assert = kekkai_in(dir.path())
        .arg("validate")
        .assert()
        .code(EXIT_USAGE)
        .stdout("");
    assert!(stderr_of(&assert).contains("harness.yaml"));
}

#[test]
fn no_manifest_up_to_the_root_exits_2_in_process() {
    // The search walks the real ancestors of the temp dir; the pure search
    // in `discover` covers the not-found case without that dependency.
    let dir = TempDir::new();
    let missing = dir.path().join("gone");
    let ancestors_have_one = missing
        .ancestors()
        .any(|ancestor| ancestor.join("harness.yaml").is_file());
    if ancestors_have_one {
        return;
    }
    let (exit, stdout, stderr) = run_in(&missing, &["validate"], None);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(stdout, "");
    assert!(stderr.contains("harness.yaml"), "{stderr}");
    assert!(stderr.contains("--file"), "{stderr}");
}

// --- Common flags -----------------------------------------------------------

#[test]
fn quiet_prints_nothing_on_success() {
    validate_text(SAFE, &["--quiet"])
        .success()
        .stdout("")
        .stderr("");
}

#[test]
fn quiet_still_prints_errors() {
    let assert = validate_text(BROKEN, &["--quiet"]).code(EXIT_FAILURE);
    assert!(stderr_of(&assert).contains("[HARNESS-E011]"));
}

#[test]
fn verbose_lists_passed_rules() {
    let assert = validate_text(SAFE, &["--verbose"]).success();
    let stdout = stdout_of(&assert);
    assert!(stdout.contains("[HARNESS-E008]"), "{stdout}");
    assert!(stdout.contains("[HARNESS-E011]"), "{stdout}");
}

#[test]
fn quiet_and_verbose_together_are_a_usage_error() {
    let assert = validate_text(SAFE, &["--quiet", "--verbose"])
        .code(EXIT_USAGE)
        .stdout("");
    let stderr = stderr_of(&assert);
    assert!(stderr.contains("--quiet"), "{stderr}");
    assert!(stderr.contains("--verbose"), "{stderr}");
}

#[test]
fn common_flags_are_accepted_before_the_subcommand() {
    let dir = TempDir::new();
    dir.write("harness.yaml", BROKEN);
    kekkai_in(dir.path())
        .args(["--quiet", "--no-color", "--format", "human", "validate"])
        .assert()
        .code(EXIT_FAILURE);
}

#[test]
fn an_unknown_format_is_a_usage_error() {
    let assert = validate_text(SAFE, &["--format", "xml"])
        .code(EXIT_USAGE)
        .stdout("");
    assert!(stderr_of(&assert).contains("xml"));
}

#[test]
fn no_color_flag_and_variable_are_accepted_and_pipes_get_no_color() {
    for (flag, env) in [(None, None), (Some("--no-color"), None), (None, Some("1"))] {
        let dir = TempDir::new();
        dir.write("harness.yaml", BROKEN);
        let mut cmd = kekkai_in(dir.path());
        cmd.arg("validate").args(flag);
        if let Some(value) = env {
            cmd.env("NO_COLOR", value);
        }
        let assert = cmd.assert().code(EXIT_FAILURE);
        assert!(!stderr_of(&assert).contains('\u{1b}'));
    }
}

/// Runs in-process with an injected working directory and terminal state.
fn run_in(cwd: &Path, args: &[&str], no_color: Option<&str>) -> (Exit, String, String) {
    run_with(
        &Context {
            cwd: Ok(cwd.to_path_buf()),
            no_color_env: no_color.map(OsString::from),
            stdout_is_terminal: true,
            stderr_is_terminal: true,
            stdin_is_terminal: true,
        },
        args,
    )
}

fn run_with(context: &Context, args: &[&str]) -> (Exit, String, String) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let command_line = std::iter::once("kekkai").chain(args.iter().copied());
    let exit = run(command_line, context, &mut stdout, &mut stderr);
    (
        exit,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn a_terminal_gets_color_unless_opted_out() {
    let dir = TempDir::new();
    dir.write("harness.yaml", BROKEN);
    let (exit, _, stderr) = run_in(dir.path(), &["validate"], None);
    assert_eq!(exit, Exit::Failure);
    assert!(stderr.contains('\u{1b}'), "{stderr}");

    let (_, _, stderr) = run_in(dir.path(), &["validate", "--no-color"], None);
    assert!(!stderr.contains('\u{1b}'), "{stderr}");

    let (_, _, stderr) = run_in(dir.path(), &["validate"], Some("1"));
    assert!(!stderr.contains('\u{1b}'), "{stderr}");
}

#[test]
fn an_unknown_working_directory_still_allows_file() {
    let dir = TempDir::new();
    let manifest = dir.write("harness.yaml", MINIMAL);
    let context = || Context {
        cwd: Err(std::io::Error::other("injected")),
        no_color_env: None,
        stdout_is_terminal: false,
        stderr_is_terminal: false,
        stdin_is_terminal: false,
    };
    let (exit, _, stderr) = run_with(&context(), &["validate"]);
    assert_eq!(exit, Exit::Usage);
    assert!(stderr.contains("injected"), "{stderr}");

    let file = manifest.to_str().unwrap();
    let (exit, stdout, _) = run_with(&context(), &["validate", "--file", file]);
    assert_eq!(exit, Exit::Success);
    assert!(stdout.contains(file), "{stdout}");
}

// --- JSON ------------------------------------------------------------------

fn json_of(assert: &Assert) -> Value {
    let stdout = stdout_of(assert);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    serde_json::from_str(&stdout).unwrap_or_else(|err| panic!("{err}: {stdout}"))
}

#[test]
fn json_for_each_outcome_is_one_document_on_stdout() {
    let cases: &[(&str, i32, &str)] = &[
        (SAFE, 0, "pass"),
        (BROKEN, EXIT_FAILURE, "fail"),
        ("apiVersion: harness/v2\n", EXIT_USAGE, "invalid"),
    ];
    for (text, code, status) in cases {
        let assert = validate_text(text, &["--format", "json"])
            .code(*code)
            .stderr("");
        let doc = json_of(&assert);
        assert_eq!(doc["schema_version"], 1);
        assert_eq!(doc["command"], "validate");
        assert_eq!(doc["status"], *status);
        assert!(doc["manifest_hash"].is_string(), "{doc}");
        assert!(doc["checks"].is_array(), "{doc}");
        assert!(doc["summary"]["errors"].is_u64(), "{doc}");
        assert!(doc["summary"]["warnings"].is_u64(), "{doc}");
    }
}

#[test]
fn json_manifest_hash_is_the_sha256_of_the_file() {
    let doc = json_of(&validate_text(MINIMAL, &["--format", "json"]).success());
    assert_eq!(
        doc["manifest_hash"],
        "sha256:09c316a2dcace726a23c29df650434380969d7b1a5d591fe043ff1f5b5493b57"
    );
}

#[test]
fn json_for_a_missing_file_is_still_json() {
    let dir = TempDir::new();
    let assert = kekkai_in(dir.path())
        .args(["validate", "--format", "json", "--file", "nope.yaml"])
        .assert()
        .code(EXIT_USAGE)
        .stderr("");
    let doc = json_of(&assert);
    assert_eq!(doc["status"], "error");
    assert_eq!(doc["manifest_hash"], Value::Null);
    assert_eq!(doc["error"]["kind"], "missing");
}

#[test]
fn json_findings_carry_rule_path_and_location() {
    let doc = json_of(&validate_text(BROKEN, &["--format", "json"]).code(EXIT_FAILURE));
    let rules: Vec<&str> = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|check| check["rule"].as_str().unwrap())
        .collect();
    assert!(rules.contains(&"HARNESS-E011"), "{rules:?}");
    assert!(rules.contains(&"HARNESS-E008"), "{rules:?}");
    assert!(rules.contains(&"HARNESS-E002"), "{rules:?}");
    assert!(rules.contains(&"HARNESS-W008"), "{rules:?}");
    let shell = doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["rule"] == "HARNESS-E011")
        .expect("E011");
    assert_eq!(shell["path"], "tools[0].command");
    assert_eq!(
        shell["location"],
        serde_json::json!({"line": 25, "column": 5})
    );
}

#[test]
fn version_honours_the_common_flags() {
    let dir = TempDir::new();
    let assert = kekkai_in(dir.path())
        .args(["version", "--format", "json"])
        .assert()
        .success()
        .stderr("");
    assert_eq!(json_of(&assert)["version"], env!("CARGO_PKG_VERSION"));
    kekkai_in(dir.path())
        .args(["version", "--quiet"])
        .assert()
        .success()
        .stdout("");
}

// --- Help text --------------------------------------------------------------

#[test]
fn help_describes_subcommands_and_flags_in_japanese() {
    let dir = TempDir::new();
    let top = stdout_of(&kekkai_in(dir.path()).arg("--help").assert().success());
    assert!(
        top.contains("宣言の構文・スキーマ検査と lint（plan と同じ宣言内ルール）を行う"),
        "{top}"
    );
    assert!(top.contains("バージョン表示"), "{top}");

    let sub = stdout_of(
        &kekkai_in(dir.path())
            .args(["validate", "--help"])
            .assert()
            .success(),
    );
    for flag in ["--file", "--format", "--no-color", "--quiet", "--verbose"] {
        assert!(sub.contains(flag), "{flag}: {sub}");
    }
    assert!(sub.contains("宣言ファイルのパス"), "{sub}");
    assert!(sub.contains("NO_COLOR"), "{sub}");
}
