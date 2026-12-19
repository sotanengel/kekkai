//! Release workflow and procedure guards.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("{path} must exist: {err}"))
}

#[test]
fn release_workflow_runs_only_on_version_tags() {
    let text = read(".github/workflows/release.yml");
    assert!(
        text.contains("tags:"),
        "release.yml must trigger on tag pushes"
    );
    assert!(
        text.contains("- \"v*\"") || text.contains("- 'v*'") || text.contains("- v*"),
        "release.yml must trigger on tags matching v*"
    );
    assert!(
        !text.contains("pull_request:"),
        "release.yml must not run on pull requests"
    );
    assert!(
        !text.contains("branches:"),
        "release.yml must not run on branch pushes"
    );
}

#[test]
fn release_workflow_minimizes_permissions_and_pins_checkout() {
    let text = read(".github/workflows/release.yml");
    assert!(
        text.contains("permissions: {}"),
        "release.yml must start from empty permissions"
    );
    assert!(
        text.contains("contents: write"),
        "the release job needs contents: write to create a GitHub Release"
    );
    assert!(
        text.contains("persist-credentials: false"),
        "checkout must set persist-credentials: false"
    );
    assert!(
        text.contains("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"),
        "checkout must stay SHA-pinned like the other workflows"
    );
    let write_count = text.matches("contents: write").count();
    assert_eq!(
        write_count, 1,
        "contents: write must be granted to the release job only"
    );
}

#[test]
fn release_workflow_refuses_a_tag_that_does_not_match_cargo_version() {
    let text = read(".github/workflows/release.yml");
    assert!(
        text.contains("Cargo.toml"),
        "release.yml must read the crate version from Cargo.toml"
    );
    assert!(
        text.contains("GITHUB_REF_NAME") || text.contains("github.ref_name"),
        "release.yml must compare the pushed tag with the crate version"
    );
}

#[test]
fn release_workflow_reruns_fmt_clippy_and_test_before_publishing() {
    let text = read(".github/workflows/release.yml");
    assert!(text.contains("cargo fmt --all --check"));
    assert!(text.contains("cargo clippy --all-targets --all-features --locked -- -D warnings"));
    assert!(text.contains("cargo test --all-features --locked"));
}

#[test]
fn release_workflow_publishes_a_git_archive_tarball_and_sha256() {
    let text = read(".github/workflows/release.yml");
    assert!(
        text.contains("git archive"),
        "the source tarball must be produced with git archive so its bytes stay stable"
    );
    assert!(
        text.contains("-src.tar.gz"),
        "the release asset name must be the source tarball"
    );
    assert!(
        text.contains("sha256"),
        "the release must publish a sha256 checksum"
    );
    assert!(
        text.contains("gh release create"),
        "the release must be created with the runner's gh, not a third-party action"
    );
    assert!(
        text.contains("--draft"),
        "the release must be created as a draft before assets are attached"
    );
    assert!(
        text.contains("--verify-tag"),
        "gh release create must refuse to invent a missing tag"
    );
    assert!(
        text.contains("--draft=false") || text.contains("draft=false"),
        "the draft must be published after assets are attached"
    );
}

#[test]
fn release_docs_require_green_main_ci_and_describe_in_repo_formula_updates() {
    let text = read("docs/release.md");
    assert!(
        text.contains("main") && (text.contains("CI") || text.contains("ci")),
        "docs/release.md must require green main CI before tagging"
    );
    assert!(
        text.contains("v0.1.0") || text.contains("v` +") || text.contains("`v`"),
        "docs/release.md must describe the v-prefixed tag form"
    );
    assert!(
        text.contains("Formula/kekkai.rb"),
        "docs/release.md must say the Formula is updated in this repository"
    );
    assert!(
        !text.contains("packaging/homebrew"),
        "docs/release.md must not point at the old packaging draft path"
    );
    assert!(
        text.contains("sha256"),
        "docs/release.md must keep checksum verification"
    );
    assert!(
        text.contains("shasum") || text.contains("sha256sum"),
        "docs/release.md must give a command that compares the release digest with the Formula"
    );
    assert!(
        text.contains("準備中"),
        "docs/release.md must describe when the README preparing notice is removed"
    );
    assert!(
        !text.contains("homebrew-kekkai"),
        "docs/release.md must not describe a separate tap repository"
    );
    assert!(
        !text.to_lowercase().contains("ghp_"),
        "docs/release.md must not contain a token"
    );
}

#[test]
fn release_docs_require_owner_approval_before_tag_push() {
    let text = read("docs/release.md");
    assert!(
        text.contains("承認"),
        "docs/release.md must require owner approval before a tag push"
    );
    assert!(
        text.contains("エージェント") && text.contains("タグ"),
        "docs/release.md must describe that an agent may push the tag after approval"
    );
    assert!(
        !text.contains("タグは人間が切る"),
        "docs/release.md must not keep the pre-approval rule that only a human cuts the tag"
    );
    assert!(
        !text.contains("エージェントが初回タグを勝手に push しない"),
        "docs/release.md must replace the pre-approval agent-tag prohibition with the approved procedure"
    );
    assert!(
        text.contains("git tag -a"),
        "docs/release.md must show an annotated tag, not a lightweight tag"
    );
}

#[test]
fn release_docs_explain_why_cargo_install_git_is_not_offered() {
    let text = read("docs/release.md");
    assert!(
        text.contains("cargo install --git"),
        "docs/release.md must name the cargo install --git path that is not offered"
    );
    assert!(
        text.contains("併記しない") || text.contains("案内しない"),
        "docs/release.md must record that cargo install --git is not offered"
    );
    assert!(
        text.contains("版") && (text.contains("固定") || text.contains("sha256")),
        "docs/release.md must explain that the offered path pins a version or checksum"
    );
    assert!(
        !text.contains("cargo install --git https://github.com/sotanengel/kekkai"),
        "docs/release.md must not publish cargo install --git as an install command"
    );

    let readme = read("README.md");
    assert!(
        !readme.contains("cargo install --git"),
        "README must not offer cargo install --git"
    );
}
