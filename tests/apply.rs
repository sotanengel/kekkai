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
fn apply_rejects_backend_other_than_docker() {
    let dir = temp_dir();
    kekkai().args(["init"]).current_dir(&dir).assert().success();
    kekkai()
        .args(["apply", "--auto-approve", "--backend", "podman"])
        .current_dir(&dir)
        .assert()
        .code(2);
    assert!(
        !dir.join(".harness/state.json").exists(),
        "rejected apply must not advance a release"
    );
    let _ = fs::remove_dir_all(&dir);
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
    assert!(stdout.contains("ファイル適用のみ"), "{stdout}");
    let json = kekkai()
        .args(["status", "--format", "json"])
        .current_dir(&dir)
        .assert()
        .success();
    let body = String::from_utf8_lossy(&json.get_output().stdout);
    assert!(body.contains("\"actual\":\"file_only\""), "{body}");

    // Second apply creates v2, then rollback creates v3 with v1's content (FIX-008).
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
    // FIX-008: Rollback now creates a new version (v3) that copies v1's artifacts
    assert!(
        dir.join(".harness/releases/v3/docker-compose.yaml")
            .is_file(),
        "rollback must create a new release directory"
    );
    let status = kekkai()
        .args(["status"])
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&status.get_output().stdout);
    // After rollback from v2 to v1 content, current version is v3
    assert!(stdout.contains("v3"), "{stdout}");

    let _ = fs::remove_dir_all(&dir);
}

/// FIX-008: Rollback to nonexistent version must fail with exit code 1.
#[test]
fn rollback_to_nonexistent_version_fails() {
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

    // Try to rollback to version 99 (doesn't exist)
    kekkai()
        .args(["rollback", "--to", "99"])
        .current_dir(&dir)
        .assert()
        .code(1); // Exit code 1, not 0

    // Try to rollback to version 0 (doesn't exist)
    kekkai()
        .args(["rollback", "--to", "0"])
        .current_dir(&dir)
        .assert()
        .code(1);

    let _ = fs::remove_dir_all(&dir);
}

/// FIX-008: Rollback when there's no previous version must fail.
#[test]
fn rollback_no_previous_version_fails() {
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

    // Only v1 exists, no previous version to rollback to
    kekkai()
        .args(["rollback"])
        .current_dir(&dir)
        .assert()
        .code(1);

    let _ = fs::remove_dir_all(&dir);
}

/// FIX-007: Drift detection reports when release directory is missing.
#[test]
fn status_reports_missing_release_directory() {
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

    // Delete the release directory
    fs::remove_dir_all(dir.join(".harness/releases/v1")).unwrap();

    let status = kekkai()
        .args(["status"])
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&status.get_output().stdout);
    assert!(
        stdout.contains("drift") || stdout.contains("見つかりません"),
        "status should report missing release directory: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// FIX-007: Drift detection reports when artifact files are modified.
#[test]
fn status_reports_modified_artifacts() {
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

    // Modify an artifact file
    let compose_path = dir.join(".harness/releases/v1/docker-compose.yaml");
    let original = fs::read_to_string(&compose_path).unwrap();
    fs::write(&compose_path, format!("{original}\n# tampered")).unwrap();

    let status = kekkai()
        .args(["status"])
        .current_dir(&dir)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&status.get_output().stdout);
    assert!(
        stdout.contains("drift") || stdout.contains("変更されています"),
        "status should report modified artifact: {stdout}"
    );

    let _ = fs::remove_dir_all(&dir);
}
