//! End-to-end tests for `kekkai verify`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn temp_dir() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kekkai-verify-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn init_then_verify_passes_and_writes_log() {
    let dir = temp_dir();
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    kekkai()
        .args(["verify"])
        .current_dir(&dir)
        .assert()
        .success();
    let logs = dir.join(".harness/logs");
    let found = fs::read_dir(&logs)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().starts_with("verify-"));
    assert!(found, "verify log missing in {}", logs.display());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_mismatch_fails_verify() {
    let dir = temp_dir();
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    fs::write(
        dir.join("tests/policy/bad.yaml"),
        r#"
- name: undeclared-tool-should-be-denied-but-we-expect-allow
  call:
    tool: shell
    args: {cmd: "ls"}
  expect: allow
"#,
    )
    .unwrap();
    kekkai().args(["verify"]).current_dir(&dir).assert().code(1);
    let _ = fs::remove_dir_all(&dir);
}
