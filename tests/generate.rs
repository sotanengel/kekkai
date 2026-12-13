//! Snapshot tests for release artifact generation (§7.1).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use kekkai::generate;
use kekkai::manifest::hash::ManifestHash;
use kekkai::manifest::parse_manifest;

const MANIFEST_DIR: &str = "/project";

fn assert_snapshot(name: &str, actual: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/snapshots")
        .join(name);
    if std::env::var_os("KEKKAI_UPDATE_SNAPSHOTS").is_some() {
        fs::write(&path, actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "cannot read snapshot {} ({err}); run with KEKKAI_UPDATE_SNAPSHOTS=1 to record it",
            path.display()
        );
    });
    assert_eq!(expected, actual, "snapshot {} differs", path.display());
}

#[test]
fn safe_release_artifacts_match_snapshots() {
    let text = include_str!("fixtures/safe.yaml");
    let parsed = parse_manifest(text).unwrap();
    let hash = ManifestHash::of(text.as_bytes());
    let arts = generate::artifacts(&parsed.manifest, text, hash, Path::new(MANIFEST_DIR));
    assert_snapshot("generate_safe_compose.yaml", &arts.docker_compose);
    assert_snapshot("generate_safe_envoy.yaml", &arts.egress_proxy);
    assert_snapshot("generate_safe_policy.json", &arts.policy_json);
}

/// Optional live check: `KEKKAI_ENVOY_VALIDATE=1 cargo test --test generate`.
#[test]
fn envoy_config_validates_when_opted_in() {
    if std::env::var_os("KEKKAI_ENVOY_VALIDATE").is_none() {
        return;
    }
    let text = include_str!("fixtures/safe.yaml");
    let parsed = parse_manifest(text).unwrap();
    let arts = generate::artifacts(
        &parsed.manifest,
        text,
        ManifestHash::of(text.as_bytes()),
        Path::new(MANIFEST_DIR),
    );
    let dir = std::env::temp_dir().join(format!("kekkai-envoy-validate-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let config = dir.join("envoy.yaml");
    fs::write(&config, &arts.egress_proxy).unwrap();
    let status = std::process::Command::new("docker")
        .args([
            "run",
            "--rm",
            "-v",
            &format!("{}:/etc/envoy/envoy.yaml:ro", config.display()),
            "envoyproxy/envoy:v1.31.5",
            "envoy",
            "--mode",
            "validate",
            "-c",
            "/etc/envoy/envoy.yaml",
        ])
        .status()
        .expect("docker must be available when KEKKAI_ENVOY_VALIDATE is set");
    let _ = fs::remove_dir_all(&dir);
    assert!(status.success(), "envoy validate failed: {status}");
}
