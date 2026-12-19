//! README install instructions. The opening philosophy must stay intact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

fn readme() -> String {
    fs::read_to_string("README.md").expect("README.md must exist")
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
    assert!(text.contains("brew upgrade kekkai"));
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
