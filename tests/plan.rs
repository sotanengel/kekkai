//! End-to-end tests for `kekkai plan`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

const MINIMAL: &str = include_str!("fixtures/minimal.yaml");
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
