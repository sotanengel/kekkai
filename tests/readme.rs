//! README install instructions. The opening philosophy must stay intact.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

fn readme() -> String {
    fs::read_to_string("README.md").expect("README.md must exist")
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
    assert!(text.contains("brew tap sotanengel/kekkai"));
    assert!(text.contains("brew install kekkai"));
    assert!(text.contains("brew upgrade kekkai"));
    assert!(text.contains("macOS"));
    assert!(text.contains("Linux"));
    assert!(
        text.contains("few minutes") || text.contains("数分"),
        "README must say the source build takes a few minutes"
    );
    assert!(
        text.contains("brew trust --formula sotanengel/kekkai/kekkai"),
        "README must document Homebrew tap trust for the unofficial tap"
    );
    assert!(
        !text.contains("cargo install"),
        "crates.io / cargo install is out of scope for this distribution"
    );
}
