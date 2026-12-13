//! End-to-end tests that run the real `kekkai` binary.
//!
//! Exit codes follow the design document (section 2.4):
//! `0` = success, `1` = failure, `2` = usage error.

// Test code may abort on setup failures; the deny lints in Cargo.toml target
// the shipped binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use assert_cmd::Command;
use assert_cmd::assert::Assert;
use assert_cmd::cargo::cargo_bin_cmd;

/// What `kekkai version` and `kekkai --version` must print.
const VERSION_LINE: &str = concat!("kekkai ", env!("CARGO_PKG_VERSION"), "\n");

const EXIT_FAILURE: i32 = 1;
const EXIT_USAGE: i32 = 2;

fn kekkai() -> Command {
    cargo_bin_cmd!("kekkai")
}

fn stdout_of(assert: &Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stdout).into_owned()
}

fn stderr_of(assert: &Assert) -> String {
    String::from_utf8_lossy(&assert.get_output().stderr).into_owned()
}

#[test]
fn version_subcommand_prints_name_and_version() {
    kekkai()
        .arg("version")
        .assert()
        .success()
        .stdout(VERSION_LINE)
        .stderr("");
}

#[test]
fn long_version_flag_prints_name_and_version() {
    kekkai()
        .arg("--version")
        .assert()
        .success()
        .stdout(VERSION_LINE)
        .stderr("");
}

#[test]
fn short_version_flag_prints_name_and_version() {
    kekkai()
        .arg("-V")
        .assert()
        .success()
        .stdout(VERSION_LINE)
        .stderr("");
}

#[test]
fn help_flag_prints_usage_to_stdout() {
    let assert = kekkai().arg("--help").assert().success().stderr("");

    let stdout = stdout_of(&assert);
    assert!(stdout.contains("Usage:"), "stdout was: {stdout}");
    assert!(stdout.contains("version"), "stdout was: {stdout}");
}

#[test]
fn no_subcommand_prints_help_to_stderr_as_usage_error() {
    let assert = kekkai().assert().code(EXIT_USAGE).stdout("");

    let stderr = stderr_of(&assert);
    assert!(stderr.contains("Usage:"), "stderr was: {stderr}");
    assert!(stderr.contains("version"), "stderr was: {stderr}");
}

#[test]
fn unknown_subcommand_is_usage_error() {
    let assert = kekkai()
        .arg("no-such-command")
        .assert()
        .code(EXIT_USAGE)
        .stdout("");

    let stderr = stderr_of(&assert);
    assert!(stderr.contains("no-such-command"), "stderr was: {stderr}");
}

#[test]
fn unknown_flag_is_usage_error() {
    let assert = kekkai()
        .arg("--no-such-flag")
        .assert()
        .code(EXIT_USAGE)
        .stdout("");

    let stderr = stderr_of(&assert);
    assert!(stderr.contains("--no-such-flag"), "stderr was: {stderr}");
}

#[test]
fn unexpected_argument_to_version_is_usage_error() {
    let assert = kekkai()
        .args(["version", "extra"])
        .assert()
        .code(EXIT_USAGE)
        .stdout("");

    let stderr = stderr_of(&assert);
    assert!(stderr.contains("extra"), "stderr was: {stderr}");
}

/// Writing to a pipe whose reader is gone must be reported, not panic.
#[cfg(unix)]
#[test]
fn closed_stdout_is_reported_as_failure_without_panic() {
    use std::process::Stdio;

    for args in [&["version"][..], &["--version"], &["--help"]] {
        let (reader, writer) = std::io::pipe().expect("failed to create a pipe");
        drop(reader);

        let output = std::process::Command::new(env!("CARGO_BIN_EXE_kekkai"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .expect("failed to run kekkai");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(EXIT_FAILURE),
            "args: {args:?}, stderr was: {stderr}"
        );
        assert!(
            stderr.contains("failed to write to stdout"),
            "args: {args:?}, stderr was: {stderr}"
        );
        assert!(
            !stderr.contains("panicked"),
            "args: {args:?}, stderr was: {stderr}"
        );
    }
}
