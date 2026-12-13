//! End-to-end apply / status / rollback.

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
        "kekkai-apply-cli-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn init_apply_status_rollback_round_trip() {
    let dir = temp_dir();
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
    assert!(
        dir.join(".harness/releases/v1/docker-compose.yaml")
            .is_file()
    );
    assert!(dir.join(".harness/state.json").is_file());

    let status = kekkai()
        .args(["status"])
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&status.get_output().stdout);
    assert!(stdout.contains("v1"), "{stdout}");

    // Second apply creates v2, then rollback to v1.
    kekkai()
        .args(["apply", "--auto-approve"])
        .current_dir(&dir)
        .assert()
        .success();
    kekkai()
        .args(["rollback"])
        .current_dir(&dir)
        .assert()
        .success();
    let status = kekkai()
        .args(["status"])
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&status.get_output().stdout);
    assert!(stdout.contains("v1"), "{stdout}");

    let _ = fs::remove_dir_all(&dir);
}
