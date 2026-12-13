//! Whole-output snapshots of `kekkai validate` (design document sections
//! 2.5, 5.6, and 6.2).
//!
//! Each case runs in-process with an injected working directory, no
//! terminal, and no `NO_COLOR`, so the output depends only on the manifest:
//! the file is found in the working directory and shown as `harness.yaml`,
//! and its hash is a fixed function of the fixture bytes.
//!
//! The expected text lives in `tests/snapshots/<case>.txt`. To record new
//! output after an intended change, run the tests with
//! `KEKKAI_UPDATE_SNAPSHOTS=1` and review the diff of those files.

// Test code may abort on setup failures; the deny lints in Cargo.toml target
// the shipped binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

// Not every helper is used by this test binary.
#[allow(dead_code)]
mod common;

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use kekkai::app::{Context, run};

use common::{BROKEN, SAFE, TempDir};

/// The safe example with three broken references, one of each kind.
fn broken_references() -> String {
    SAFE.replacen(
        "  credential: anthropic-api-key",
        "  credential: anthropic-key",
        1,
    )
    .replacen("    credentials: []", "    credentials: [github-pat]", 1)
    .replacen("purpose: tool:slack-draft", "purpose: tool:slak-draft", 1)
}

fn unknown_field() -> String {
    SAFE.replacen("    input_trust: trusted", "    input_trsut: trusted", 1)
}

/// Runs `kekkai <args>` against `manifest` and describes everything it did.
fn transcript(manifest: &str, args: &[&str]) -> String {
    let dir = TempDir::new();
    dir.write("harness.yaml", manifest);
    let context = Context {
        cwd: Ok(dir.path().to_path_buf()),
        no_color_env: None,
        stdout_is_terminal: false,
        stderr_is_terminal: false,
        stdin_is_terminal: false,
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let command_line = std::iter::once("kekkai").chain(args.iter().copied());
    let exit = run(command_line, &context, &mut stdout, &mut stderr);
    let mut text = format!("$ kekkai {}\nexit: {}\n", args.join(" "), exit.code());
    for (name, bytes) in [("stdout", stdout), ("stderr", stderr)] {
        let _ = write!(
            text,
            "--- {name} ---\n{}",
            String::from_utf8(bytes).unwrap()
        );
    }
    text
}

/// Compares `actual` with the recorded snapshot `name`.
fn assert_snapshot(name: &str, actual: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(format!("{name}.txt"));
    if std::env::var_os("KEKKAI_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "cannot read snapshot {} ({err}); run with KEKKAI_UPDATE_SNAPSHOTS=1 to record it",
            path.display()
        )
    });
    if expected == actual {
        return;
    }
    let mut diff = String::new();
    let (expected_lines, actual_lines): (Vec<&str>, Vec<&str>) =
        (expected.lines().collect(), actual.lines().collect());
    for i in 0..expected_lines.len().max(actual_lines.len()) {
        let (e, a) = (expected_lines.get(i), actual_lines.get(i));
        if e != a {
            let _ = writeln!(diff, "line {}:", i + 1);
            if let Some(e) = e {
                let _ = writeln!(diff, "  - {e}");
            }
            if let Some(a) = a {
                let _ = writeln!(diff, "  + {a}");
            }
        }
    }
    if diff.is_empty() {
        diff.push_str("(only line endings or the final newline differ)\n");
    }
    panic!(
        "snapshot {} differs:\n{diff}\nactual output:\n{actual}",
        path.display()
    );
}

#[test]
fn human_safe() {
    assert_snapshot("human_safe", &transcript(SAFE, &["validate"]));
}

#[test]
fn human_safe_verbose() {
    assert_snapshot(
        "human_safe_verbose",
        &transcript(SAFE, &["validate", "--verbose"]),
    );
}

#[test]
fn human_safe_quiet() {
    assert_snapshot(
        "human_safe_quiet",
        &transcript(SAFE, &["validate", "--quiet"]),
    );
}

#[test]
fn human_broken() {
    assert_snapshot("human_broken", &transcript(BROKEN, &["validate"]));
}

#[test]
fn human_broken_verbose() {
    assert_snapshot(
        "human_broken_verbose",
        &transcript(BROKEN, &["validate", "--verbose"]),
    );
}

#[test]
fn human_broken_quiet() {
    assert_snapshot(
        "human_broken_quiet",
        &transcript(BROKEN, &["validate", "--quiet"]),
    );
}

#[test]
fn human_broken_references() {
    assert_snapshot(
        "human_broken_references",
        &transcript(&broken_references(), &["validate"]),
    );
}

#[test]
fn human_schema_violation() {
    assert_snapshot(
        "human_schema_violation",
        &transcript(&unknown_field(), &["validate"]),
    );
}

#[test]
fn json_safe() {
    assert_snapshot(
        "json_safe",
        &transcript(SAFE, &["validate", "--format", "json"]),
    );
}

#[test]
fn json_broken_references() {
    assert_snapshot(
        "json_broken_references",
        &transcript(&broken_references(), &["validate", "--format", "json"]),
    );
}
