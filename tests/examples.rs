//! Use-case examples under `examples/`: validate, plan, and plan snapshots.
//!
//! Schema validation of these YAML files is already covered by
//! `tests/schema.rs` (`declaration_yamls` walks `examples/`). This file
//! checks that each example still plans, and pins the human plan output
//! so a silent widening or narrowing of the allowed set shows up as a
//! snapshot diff.
//!
//! After an intended change to an example, regenerate the snapshots with
//! `KEKKAI_UPDATE_SNAPSHOTS=1 cargo test --test examples` and review the
//! diff of `tests/snapshots/examples_*.txt`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod common;

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use kekkai::app::{Context, run};

use common::TempDir;

const HARNESS_MODELINE: &str = "# yaml-language-server: $schema=https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/harness.schema.json";
const BOUNDARY_MODELINE: &str = "# yaml-language-server: $schema=https://raw.githubusercontent.com/sotanengel/kekkai/main/schemas/boundary.schema.json";

const EXAMPLES: &[&str] = &[
    "minimal",
    "coding-agent",
    "internal-api",
    "scheduled-job",
    "with-boundary",
];

fn repo_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn example_dir(name: &str) -> PathBuf {
    repo_path("examples").join(name)
}

fn copy_example(name: &str) -> TempDir {
    let dir = TempDir::new();
    let source = example_dir(name);
    assert!(
        source.is_dir(),
        "examples/{name}/ must exist so plan can run against a committed declaration"
    );
    copy_tree(&source, dir.path());
    dir
}

fn copy_tree(from: &Path, to: &Path) {
    for entry in fs::read_dir(from).unwrap_or_else(|err| panic!("{}: {err}", from.display())) {
        let entry = entry.unwrap();
        let dest = to.join(entry.file_name());
        if entry.path().is_dir() {
            fs::create_dir_all(&dest).unwrap();
            copy_tree(&entry.path(), &dest);
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
}

fn transcript(dir: &TempDir, args: &[&str]) -> (u8, String) {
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
    (exit.code(), text)
}

fn assert_snapshot(name: &str, actual: &str) {
    let path = repo_path("tests/snapshots").join(format!("{name}.txt"));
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
    assert_eq!(
        expected,
        actual,
        "snapshot {} drifted; regenerate with KEKKAI_UPDATE_SNAPSHOTS=1 cargo test --test examples",
        path.display()
    );
}

#[test]
fn examples_directory_lists_the_five_use_cases() {
    let root = repo_path("examples");
    assert!(root.is_dir(), "examples/ must exist");
    let mut names: Vec<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut expected: Vec<&str> = EXAMPLES.to_vec();
    expected.sort_unstable();
    assert_eq!(names, expected, "examples/ must contain the five use cases");
}

#[test]
fn each_example_has_declaration_readme_and_schema_modeline() {
    for name in EXAMPLES {
        let dir = example_dir(name);
        let harness = fs::read_to_string(dir.join("harness.yaml"))
            .unwrap_or_else(|err| panic!("examples/{name}/harness.yaml: {err}"));
        assert_eq!(
            harness.lines().next(),
            Some(HARNESS_MODELINE),
            "examples/{name}/harness.yaml must start with the yaml-language-server modeline"
        );
        let readme = fs::read_to_string(dir.join("README.md"))
            .unwrap_or_else(|err| panic!("examples/{name}/README.md: {err}"));
        assert!(
            readme.contains("Allows") || readme.contains("allows"),
            "examples/{name}/README.md must say what the declaration allows"
        );
        assert!(
            readme.contains("Does not allow") || readme.contains("does not allow"),
            "examples/{name}/README.md must say what the declaration does not allow"
        );
        let boundary = dir.join("boundary.yaml");
        if boundary.is_file() {
            let text = fs::read_to_string(&boundary).unwrap();
            assert_eq!(
                text.lines().next(),
                Some(BOUNDARY_MODELINE),
                "examples/{name}/boundary.yaml must start with the yaml-language-server modeline"
            );
        }
        for yaml_name in ["harness.yaml", "boundary.yaml"] {
            let path = dir.join(yaml_name);
            if !path.is_file() {
                continue;
            }
            let text = fs::read_to_string(&path).unwrap();
            for needle in ["sk-", "AKIA", "ghp_", "xoxb-", "BEGIN PRIVATE"] {
                assert!(
                    !text.contains(needle),
                    "examples/{name}/{yaml_name} must not contain credential-like text {needle}"
                );
            }
        }
    }
}

#[test]
fn each_example_validates_and_plans() {
    for name in EXAMPLES {
        let dir = copy_example(name);
        let (validate_code, validate_out) = transcript(&dir, &["validate"]);
        assert_eq!(
            validate_code, 0,
            "examples/{name} must validate:\n{validate_out}"
        );
        let (plan_code, plan_out) = transcript(&dir, &["plan"]);
        assert_eq!(plan_code, 0, "examples/{name} must plan:\n{plan_out}");
        assert!(
            plan_out.contains("plan成功") || plan_out.contains("plan succeeded"),
            "examples/{name} plan output must report success:\n{plan_out}"
        );
    }
}

#[test]
fn example_plan_outputs_match_snapshots() {
    for name in EXAMPLES {
        let dir = copy_example(name);
        let (_, plan_out) = transcript(&dir, &["plan"]);
        assert_snapshot(&format!("examples_{name}_plan"), &plan_out);
    }
}

#[test]
fn readme_links_to_examples_without_copying_declarations() {
    let readme = fs::read_to_string(repo_path("README.md")).unwrap();
    assert!(
        readme.contains("examples/"),
        "README must link to examples/"
    );
    for name in EXAMPLES {
        let harness =
            fs::read_to_string(example_dir(name).join("harness.yaml")).unwrap_or_default();
        let body: String = harness
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        if body.len() > 80 {
            assert!(
                !readme.contains(&body),
                "README must not copy examples/{name}/harness.yaml"
            );
        }
    }
}
