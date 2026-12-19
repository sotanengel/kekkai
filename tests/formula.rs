//! Homebrew Formula guards. The formula lives in this repository.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;

fn formula() -> String {
    fs::read_to_string("Formula/kekkai.rb")
        .unwrap_or_else(|err| panic!("Formula/kekkai.rb must exist: {err}"))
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
fn formula_sha256_is_the_published_v0_1_1_digest() {
    let text = formula();
    assert!(
        text.contains(
            "url \"https://github.com/sotanengel/kekkai/releases/download/v0.1.1/kekkai-0.1.1-src.tar.gz\""
        ),
        "Formula url must stay the release source tarball"
    );
    assert!(
        !text.contains(
            "sha256 \"0000000000000000000000000000000000000000000000000000000000000000\""
        ),
        "Formula sha256 must not remain the zero placeholder after the release digest is known"
    );
    assert!(
        text.contains(
            "sha256 \"fc0ce6b118a825926ae84c297ae6f4b07540438f87af37a31cd5b82485b4d738\""
        ),
        "Formula sha256 must match the published kekkai-0.1.1-src.tar.gz digest"
    );
}

#[test]
fn formula_test_block_checks_version_and_minimal_plan() {
    let text = formula();
    assert!(text.contains("test do"));
    assert!(text.contains("kekkai --version") || text.contains("kekkai\", \"--version"));
    let test_block = text
        .split("test do")
        .nth(1)
        .expect("Formula must have a test block");
    assert!(
        test_block.contains("version.to_s"),
        "Formula test block must compare kekkai --version with Homebrew's version.to_s"
    );
    assert!(
        !test_block.contains(env!("CARGO_PKG_VERSION")),
        "Formula test block must not hardcode the crate version"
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
fn formula_lives_at_repository_root_not_packaging_draft() {
    assert!(
        Path::new("Formula/kekkai.rb").is_file(),
        "Homebrew reads Formula/ at the tapped repository root"
    );
    assert!(
        !Path::new("packaging/homebrew").exists(),
        "the packaging/homebrew draft layout must not remain after the in-repo move"
    );
    assert!(
        !Path::new("packaging/homebrew/Formula/kekkai.rb").exists(),
        "the old Formula draft path must be gone"
    );
}
