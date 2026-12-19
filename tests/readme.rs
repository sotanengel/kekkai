//! README install instructions. The opening philosophy must stay intact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;

fn readme() -> String {
    fs::read_to_string("README.md").expect("README.md must exist")
}

fn docs_markdown() -> Vec<(String, String)> {
    let mut files = Vec::new();
    let docs = Path::new("docs");
    assert!(docs.is_dir(), "docs/ must exist");
    for entry in fs::read_dir(docs).expect("docs/ must be readable") {
        let path = entry.expect("docs entry must be readable").path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
            let name = path.display().to_string();
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|err| panic!("{name} must be readable: {err}"));
            files.push((name, text));
        }
    }
    assert!(!files.is_empty(), "docs/ must contain markdown files");
    files
}

fn short_brew_formula_commands(text: &str) -> Vec<&'static str> {
    const SHORT: &[&str] = &[
        "brew upgrade kekkai",
        "brew install kekkai",
        "brew uninstall kekkai",
        "brew test kekkai",
        "brew reinstall kekkai",
    ];
    SHORT
        .iter()
        .copied()
        .filter(|command| text.contains(command))
        .collect()
}

fn formula() -> String {
    fs::read_to_string("Formula/kekkai.rb")
        .unwrap_or_else(|err| panic!("Formula/kekkai.rb must exist: {err}"))
}

fn formula_sha256_is_placeholder(text: &str) -> bool {
    text.contains("sha256 \"0000000000000000000000000000000000000000000000000000000000000000\"")
}

#[test]
fn readme_keeps_the_opening_philosophy() {
    let text = readme();
    assert!(text.starts_with("# kekkai\n"));
    assert!(text.contains(
        "Declare the environment an AI agent runs in. kekkai checks the\ndeclaration before anything runs, then generates the environment\nthat enforces it."
    ));
}

#[test]
fn readme_documents_homebrew_install() {
    let text = readme();
    assert!(
        text.contains("brew tap sotanengel/kekkai https://github.com/sotanengel/kekkai"),
        "README must tap this repository by explicit URL"
    );
    assert!(
        text.contains("brew install sotanengel/kekkai/kekkai"),
        "README must install the fully qualified formula name"
    );
    assert!(
        text.contains("brew upgrade sotanengel/kekkai/kekkai"),
        "README must upgrade the fully qualified formula name"
    );
    assert!(
        !text.contains("brew upgrade kekkai"),
        "README must not keep the short brew upgrade name"
    );
    assert!(text.contains("macOS"));
    assert!(text.contains("Linux"));
    assert!(
        text.contains("few minutes") || text.contains("数分"),
        "README must say the source build takes a few minutes"
    );
    assert!(
        !text.contains("cargo install"),
        "crates.io / cargo install is out of scope for this distribution"
    );

    let preparing = text.contains("準備中") || text.to_lowercase().contains("not yet available");
    if formula_sha256_is_placeholder(&formula()) {
        assert!(
            preparing,
            "README Install must say Homebrew is not ready until the tag, release assets, and real sha256 exist"
        );
    } else {
        assert!(
            !preparing,
            "README must drop the preparing notice once Formula sha256 is a real digest"
        );
    }
}

#[test]
fn readme_install_is_available_after_v0_1_0_release() {
    let text = readme();
    assert!(
        !text.contains("準備中"),
        "README must drop the preparing notice after v0.1.0 is released"
    );
    assert!(
        !text.to_lowercase().contains("not yet available"),
        "README must drop the not-yet-available notice after v0.1.0 is released"
    );
}

#[test]
fn readme_and_docs_use_fully_qualified_brew_formula_commands() {
    let mut targets = vec![("README.md".to_string(), readme())];
    targets.extend(docs_markdown());

    for (name, text) in &targets {
        let short = short_brew_formula_commands(text);
        assert!(
            short.is_empty(),
            "{name} must not use short Homebrew formula names: {short:?}"
        );
        assert!(
            !text.contains("brew trust sotanengel/kekkai"),
            "{name} must not tell users to trust the whole tap"
        );
    }
}
