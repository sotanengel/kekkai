//! Homebrew Formula draft guards. The tap repository is created later.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

fn formula() -> String {
    fs::read_to_string("packaging/homebrew/Formula/kekkai.rb")
        .unwrap_or_else(|err| panic!("Formula draft must exist: {err}"))
}

#[test]
fn formula_declares_identity_license_and_source_build() {
    let text = formula();
    assert!(text.contains("class Kekkai < Formula"));
    assert!(
        text.contains("desc "),
        "Formula must have a one-line description"
    );
    assert!(text.contains("homepage \"https://github.com/sotanengel/kekkai\""));
    assert!(text.contains("license \"Apache-2.0\""));
    assert!(text.contains("depends_on \"rust\" => :build"));
    assert!(text.contains("deny_network_access!"));
    assert!(text.contains("std_cargo_fetch_args"));
    assert!(text.contains("std_cargo_args"));
    assert!(
        text.contains("releases/download/"),
        "Formula url must point at the release source tarball, not GitHub's auto archive"
    );
    assert!(
        text.contains("-src.tar.gz"),
        "Formula url must name the git-archive source tarball"
    );
    assert!(
        !text.contains("/archive/"),
        "Formula must not use GitHub's auto-generated archive URL"
    );
    assert!(text.contains("sha256 "));
}

#[test]
fn formula_test_block_checks_version_and_minimal_plan() {
    let text = formula();
    assert!(text.contains("test do"));
    assert!(text.contains("kekkai --version") || text.contains("kekkai\", \"--version"));
    assert!(
        text.contains(env!("CARGO_PKG_VERSION")),
        "Formula test must expect the crate version"
    );
    assert!(text.contains("kekkai plan") || text.contains("kekkai\", \"plan"));
    assert!(
        text.contains("apiVersion: harness/v1"),
        "Formula test must embed a minimal declaration"
    );
    assert!(text.contains("kind: AgentEnvironment"));
    assert!(text.contains("name: minimal-agent"));
    assert!(
        !text.contains("tests/fixtures"),
        "Formula test must not depend on repository fixture files"
    );
}

#[test]
fn tap_readme_draft_explains_install() {
    let text = fs::read_to_string("packaging/homebrew/README.md")
        .unwrap_or_else(|err| panic!("tap README draft must exist: {err}"));
    assert!(text.contains("brew tap sotanengel/kekkai"));
    assert!(text.contains("brew install kekkai"));
    assert!(text.contains("brew upgrade kekkai"));
}
