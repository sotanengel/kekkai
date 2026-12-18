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

/// `docker compose config` accepts every shipped sample. Needs the Docker CLI,
/// not a running daemon. Linux CI must have the CLI. macOS runners and local
/// machines without Docker skip the live check; the unit conversion is still
/// covered by library tests.
#[test]
fn docker_compose_config_accepts_samples() {
    let compose_cli = std::process::Command::new("docker")
        .args(["compose", "version"])
        .output();
    let Ok(output) = compose_cli else {
        assert!(
            std::env::var("RUNNER_OS").ok().as_deref() != Some("Linux"),
            "docker compose is required on Linux CI"
        );
        eprintln!("skipping docker compose config: docker CLI not available");
        return;
    };
    assert!(
        output.status.success(),
        "docker compose version failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let samples = [
        ("safe.yaml", include_str!("fixtures/safe.yaml")),
        ("minimal.yaml", include_str!("fixtures/minimal.yaml")),
    ];
    for (name, text) in samples {
        let parsed = parse_manifest(text).unwrap_or_else(|err| panic!("{name}: {err:?}"));
        let arts = generate::artifacts(
            &parsed.manifest,
            text,
            ManifestHash::of(text.as_bytes()),
            Path::new("/project"),
        );
        assert!(
            !arts.docker_compose.contains("Gi") && !arts.docker_compose.contains("Mi"),
            "{name} still has a Kubernetes size suffix"
        );
        compose_config_ok(name, &arts.docker_compose);
    }

    let dir = std::env::temp_dir().join(format!("kekkai-init-compose-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_kekkai"))
        .arg("init")
        .current_dir(&dir)
        .status()
        .expect("kekkai init");
    assert!(status.success(), "init failed");
    let harness = fs::read_to_string(dir.join("harness.yaml")).unwrap();
    let parsed = parse_manifest(&harness).unwrap();
    let arts = generate::artifacts(
        &parsed.manifest,
        &harness,
        ManifestHash::of(harness.as_bytes()),
        &dir,
    );
    compose_config_ok("init", &arts.docker_compose);
    let _ = fs::remove_dir_all(&dir);
}

fn compose_config_ok(name: &str, compose: &str) {
    let dir = std::env::temp_dir().join(format!(
        "kekkai-compose-config-{}-{}",
        name.replace('.', "-"),
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("docker-compose.yaml");
    fs::write(&path, compose).unwrap();
    let output = std::process::Command::new("docker")
        .args(["compose", "-f"])
        .arg(&path)
        .arg("config")
        .current_dir(&dir)
        .output()
        .expect("docker compose config");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "{name}: docker compose config failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
