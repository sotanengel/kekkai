//! End-to-end tests for `kekkai init`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use assert_cmd::Command;
use assert_cmd::cargo::cargo_bin_cmd;

const EXIT_USAGE: i32 = 2;

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn temp_dir() -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "kekkai-init-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn init_creates_layout_and_plan_succeeds() {
    let dir = temp_dir();
    kekkai().args(["init"]).current_dir(&dir).assert().success();

    for path in [
        "harness.yaml",
        "boundary.yaml",
        "README.harness.md",
        ".gitignore",
        "workspace",
        "tests/policy/example.yaml",
        "tests/injection/example.yaml",
        ".harness",
    ] {
        assert!(dir.join(path).exists(), "missing {path}");
    }

    kekkai()
        .args(["plan", "--file", "harness.yaml"])
        .current_dir(&dir)
        .assert()
        .success();

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn init_rejects_backend_other_than_docker() {
    for backend in ["podman", ""] {
        let dir = temp_dir();
        kekkai()
            .args(["init", "--backend", backend])
            .current_dir(&dir)
            .assert()
            .code(EXIT_USAGE);
        assert!(
            !dir.join("harness.yaml").exists(),
            "invalid backend must not write a manifest"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn init_refuses_existing_manifest() {
    let dir = temp_dir();
    fs::write(dir.join("harness.yaml"), "already\n").unwrap();
    kekkai()
        .args(["init"])
        .current_dir(&dir)
        .assert()
        .code(EXIT_USAGE);
    let _ = fs::remove_dir_all(&dir);
}
