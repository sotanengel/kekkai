//! M4 / §12 acceptance: verify gate, suite selection, eval hook.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kekkai-m4-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn permission_increase_apply_without_verify_is_rejected() {
    let dir = temp_dir("gate");
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .code(1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_then_apply_succeeds_on_permission_increase() {
    let dir = temp_dir("gate-ok");
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["verify"])
        .current_dir(&dir)
        .assert()
        .success();
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unchanged_apply_does_not_require_verify_again() {
    let dir = temp_dir("nochange");
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["verify"])
        .current_dir(&dir)
        .assert()
        .success();
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    // Same capabilities again: verify may be omitted.
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn eval_hook_nonzero_fails_verify() {
    let dir = temp_dir("eval");
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    let manifest = dir.join("harness.yaml");
    let text = fs::read_to_string(&manifest).unwrap().replace(
        "verification:\n  policy_tests: ./tests/policy/\n  injection_tests: ./tests/injection/\n",
        "verification:\n  policy_tests: ./tests/policy/\n  injection_tests: ./tests/injection/\n  eval:\n    command: [\"false\"]\n    required_on_permission_increase: true\n",
    );
    fs::write(&manifest, text).unwrap();
    kekkai()
        .args(["verify", "--suite", "eval"])
        .current_dir(&dir)
        .assert()
        .code(1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn against_plan_with_permission_increase_runs_injection() {
    let dir = temp_dir("against");
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    let plan_out = dir.join("plan.json");
    kekkai()
        .args(["plan", "--out"])
        .arg(&plan_out)
        .current_dir(&dir)
        .assert()
        .success();
    kekkai()
        .args(["verify", "--against-plan"])
        .arg(&plan_out)
        .current_dir(&dir)
        .assert()
        .success();
    let logs = fs::read_dir(dir.join(".harness/logs")).unwrap();
    let log = logs
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().starts_with("verify-"))
        .unwrap();
    let body = fs::read_to_string(log.path()).unwrap();
    assert!(
        body.contains("\"injection\"") || body.contains("injection"),
        "expected injection suite in log: {body}"
    );
    let _ = fs::remove_dir_all(&dir);
}
