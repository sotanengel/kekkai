//! Guards for the repository agent instructions.

use std::fs;

#[test]
fn agents_md_matches_the_decided_proxy_and_stays_short() {
    let text = fs::read_to_string("AGENTS.md").unwrap();
    let lines = text.lines().count();
    assert!(lines < 200, "AGENTS.md is {lines} lines");
    for stale in ["undecided", "b9bff1b", "294", "do not touch"] {
        assert!(!text.contains(stale), "stale text {stale:?} remains");
    }
    assert!(text.contains("FIX-101") && text.contains("fixed"));
    assert!(text.contains("split"));
    assert!(text.contains("TLS termination"));
    assert!(text.contains("cargo test --all-features --locked"));
    assert!(text.contains("cargo fmt --all --check"));
    assert!(text.contains("cargo clippy --all-targets --all-features --locked"));
    assert!(text.contains("Unknown declaration fields"));
    assert!(text.contains("unsupported"));
    let design = fs::read_to_string("docs/agent-harness-cli-design.md").unwrap();
    assert!(
        !design.contains("そのverify要否は別途決める"),
        "the model-change verify rule is still undecided in the design doc"
    );
}
