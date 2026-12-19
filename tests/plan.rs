//! End-to-end tests for `kekkai plan`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

const MINIMAL: &str = include_str!("fixtures/minimal.yaml");
const SAFE: &str = include_str!("fixtures/safe.yaml");
const BOUNDARY: &str = include_str!("fixtures/boundary.yaml");
const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn temp_project() -> (PathBuf, PathBuf) {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kekkai-plan-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("harness.yaml");
    fs::write(&file, MINIMAL).unwrap();
    (dir, file)
}

#[test]
fn plan_succeeds_for_minimal_manifest() {
    let (dir, file) = temp_project();
    let assert = kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(stdout.contains("plan成功"), "stdout was: {stdout}");
    assert!(
        stdout.contains("fs:./workspace:read-write"),
        "stdout was: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_detailed_exitcode_is_two_when_there_are_changes() {
    let (dir, file) = temp_project();
    kekkai()
        .args(["plan", "--detailed-exitcode", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .code(EXIT_USAGE);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_with_boundary_passes_for_safe_manifest() {
    let (dir, _) = temp_project();
    fs::write(dir.join("harness.yaml"), SAFE).unwrap();
    fs::write(dir.join("boundary.yaml"), BOUNDARY).unwrap();
    let assert = kekkai()
        .args(["plan", "--file", "harness.yaml", "--format", "json"])
        .current_dir(&dir)
        .assert()
        .success();
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert_eq!(doc["boundary_check"]["status"], "pass");
    assert_eq!(doc["summary"]["errors"], 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_reports_e013_when_egress_exceeds_boundary() {
    let (dir, _) = temp_project();
    let text = SAFE.replacen(
        "      - host: slack.com\n        port: 443\n        purpose: tool:slack-draft\n",
        "      - host: slack.com\n        port: 443\n        purpose: tool:slack-draft\n      - host: evil.example\n        port: 443\n        purpose: model-api\n",
        1,
    );
    fs::write(dir.join("harness.yaml"), text).unwrap();
    fs::write(dir.join("boundary.yaml"), BOUNDARY).unwrap();
    let assert = kekkai()
        .args(["plan", "--file", "harness.yaml", "--format", "json"])
        .current_dir(&dir)
        .assert()
        .code(EXIT_FAILURE);
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert_eq!(doc["boundary_check"]["status"], "fail");
    let checks = doc["checks"].as_array().unwrap();
    assert!(checks.iter().any(|c| c["rule"] == "HARNESS-E013"), "{doc}");
    assert!(
        doc["boundary_check"]["counterexamples"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c.as_str().unwrap().contains("evil.example")),
        "{doc}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_out_writes_json() {
    let (dir, file) = temp_project();
    let out = dir.join("saved-plan.json");
    kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .arg("--out")
        .arg(&out)
        .current_dir(&dir)
        .assert()
        .success();
    let text = fs::read_to_string(&out).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["command"], "plan");
    assert_eq!(doc["schema_version"], 1);
    assert!(
        doc["manifest_hash"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );
    let _ = fs::remove_dir_all(&dir);
}

fn write_and_plan(text: &str) -> (PathBuf, assert_cmd::assert::Assert) {
    let (dir, file) = temp_project();
    fs::write(&file, text).unwrap();
    let assert = kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .arg("--format")
        .arg("json")
        .current_dir(&dir)
        .assert();
    (dir, assert)
}

#[test]
fn plan_stops_for_gemini_cli_preset() {
    let text = r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: gemini-agent
model:
  provider: local
  name: gemini
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
credentials:
  - name: gemini-key
    source: env
    env: GEMINI_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: gemini-cli
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
";
    let (dir, assert) = write_and_plan(text);
    let assert = assert.code(EXIT_FAILURE);
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert!(
        doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["rule"] == "HARNESS-E017"),
        "{doc}"
    );
    assert!(!dir.join(".harness/releases").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_warns_when_claude_code_lacks_direct_anthropic_egress() {
    let text = r"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: claude-agent
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: ghcr.io/example/agent-runtime:1.4.0
  resources:
    timeout: 30m
  network:
    egress:
      - host: example.com
        port: 443
        purpose: model-api
credentials:
  - name: anthropic-api-key
    source: env
    env: ANTHROPIC_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: claude-code
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
";
    let (dir, assert) = write_and_plan(text);
    let assert = assert.success();
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert_eq!(doc["summary"]["errors"], 0);
    assert!(
        doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["rule"] == "HARNESS-W020"),
        "{doc}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_warns_w023_only_when_hostname_egress_skips_the_filter() {
    let off = MINIMAL.replace(
        "    timeout: 30m\n",
        "    timeout: 30m\n  network:\n    egress:\n      - host: api.example.com\n        port: 443\n        purpose: model-api\n    dns_filter:\n      enabled: false\n",
    );
    let (dir, file) = temp_project();
    fs::write(&file, &off).unwrap();
    let assert = kekkai()
        .args(["plan", "--format", "json", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .success();
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert_eq!(doc["summary"]["errors"], 0);
    assert!(
        doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["rule"] == "HARNESS-W023"),
        "{doc}"
    );
    let _ = fs::remove_dir_all(&dir);

    let on = MINIMAL.replace(
        "    timeout: 30m\n",
        "    timeout: 30m\n  network:\n    egress:\n      - host: api.example.com\n        port: 443\n        purpose: model-api\n",
    );
    let (dir, file) = temp_project();
    fs::write(&file, &on).unwrap();
    let assert = kekkai()
        .args(["plan", "--format", "json", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .success();
    let doc: serde_json::Value = serde_json::from_slice(&assert.get_output().stdout).unwrap();
    assert!(
        !doc["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|check| check["rule"] == "HARNESS-W023"),
        "{doc}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_shows_an_unbound_package_change() {
    let (dir, file) = temp_project();
    let release = dir.join(".harness/releases/v1");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("manifest.snapshot.yaml"), MINIMAL).unwrap();
    fs::write(
        dir.join(".harness/state.json"),
        r#"{
  "schema_version": 1,
  "current_version": 1,
  "releases": [{
    "version": 1,
    "applied_at": "2026-12-19T00:00:00Z",
    "manifest_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "backend": "docker",
    "capabilities": []
  }]
}
"#,
    )
    .unwrap();
    let next = MINIMAL.replace(
        "    timeout: 30m\n",
        "    timeout: 30m\n  network:\n    dns_filter:\n      unbound: 9.9.9-testpin\n",
    );
    fs::write(&file, next).unwrap();
    let assert = kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        stdout.contains("dns-filter の Unbound 版が 1.26.3-0+deb13u1 から 9.9.9-testpin に変わる"),
        "{stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_shows_a_dns_filter_address_change() {
    let (dir, file) = temp_project();
    let release = dir.join(".harness/releases/v1");
    fs::create_dir_all(&release).unwrap();
    fs::write(release.join("manifest.snapshot.yaml"), MINIMAL).unwrap();
    fs::write(
        dir.join(".harness/state.json"),
        r#"{
  "schema_version": 1,
  "current_version": 1,
  "releases": [{
    "version": 1,
    "applied_at": "2026-12-19T00:00:00Z",
    "manifest_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "backend": "docker",
    "capabilities": []
  }]
}
"#,
    )
    .unwrap();
    let next = MINIMAL.replace(
        "    timeout: 30m\n",
        "    timeout: 30m\n  network:\n    dns_filter:\n      subnet: 10.66.20.0/24\n      unbound_address: 10.66.20.53\n      proxy_address: 10.66.20.10\n",
    );
    fs::write(&file, next).unwrap();
    let assert = kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&assert.get_output().stdout);
    assert!(
        stdout.contains("dns-filter の内部アドレスが 172.31.210.0/24 unbound 172.31.210.53 proxy 172.31.210.10 から 10.66.20.0/24 unbound 10.66.20.53 proxy 10.66.20.10 に変わる"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("dns-filter の Unbound 版が"),
        "an address change must not look like a package change: {stdout}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_rejects_a_public_dns_filter_subnet() {
    let (dir, file) = temp_project();
    let next = MINIMAL.replace(
        "    timeout: 30m\n",
        "    timeout: 30m\n  network:\n    dns_filter:\n      subnet: 8.8.8.0/24\n",
    );
    fs::write(&file, next).unwrap();
    let assert = kekkai()
        .args(["plan", "--file"])
        .arg(&file)
        .current_dir(&dir)
        .assert()
        .code(EXIT_USAGE);
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr);
    assert!(
        stderr.contains("RFC1918"),
        "a public subnet must be a plan error, got {stderr}"
    );
    let _ = fs::remove_dir_all(&dir);
}
