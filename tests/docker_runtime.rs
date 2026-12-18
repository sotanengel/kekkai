//! Runtime checks that need a normal Docker daemon.
//!
//! Ignored by `cargo test`. CI runs them on `ubuntu-latest` with
//! `--ignored`. They do not exercise the egress proxy's HTTPS behavior
//! (FIX-101); that stays undecided.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use kekkai::generate;
use kekkai::manifest::hash::ManifestHash;
use kekkai::manifest::parse_manifest;

const MANIFEST: &str = r#"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: probe
model:
  provider: local
  name: llama
runtime:
  backend: docker
  image: kekkai-probe:local
  resources:
    cpu: "0.5"
    memory: 128Mi
    timeout: 30m
  filesystem:
    workspace:
      path: ./workspace
      mode: read-write
    mounts:
      - path: ./docs
        mode: read-only
      - path: ./a/b
        mode: read-only
      - path: ./a-b
        mode: read-only
limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
identity:
  agent: "agent:probe"
context:
  memory:
    persistence: session
    untrusted_write: deny
  session_state:
    on_rollback: keep
"#;

struct ComposeProject {
    dir: PathBuf,
    project: String,
    docker_config: PathBuf,
    docker_host: String,
}

/// Socket of the current context, captured before the test replaces config.
fn build_probe_image(docker_host: &str, docker_config: &Path) {
    let dir = std::env::temp_dir().join(format!("kekkai-probe-image-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:3.21\nCMD [\"sleep\", \"infinity\"]\n",
    )
    .unwrap();
    let output = Command::new("docker")
        .env("DOCKER_HOST", docker_host)
        .env("DOCKER_CONFIG", docker_config)
        .args(["build", "-t", "kekkai-probe:local", "."])
        .current_dir(&dir)
        .output()
        .expect("docker build");
    let _ = fs::remove_dir_all(&dir);
    assert!(
        output.status.success(),
        "docker build failed\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn docker_host() -> String {
    let output = Command::new("docker")
        .args([
            "context",
            "inspect",
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])
        .output()
        .expect("docker context inspect");
    let host = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    assert!(
        output.status.success() && !host.is_empty(),
        "docker context inspect failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    host
}

/// Drops the desktop credential helper. It can block forever on a keychain
/// prompt while pulling public images. The socket comes from `DOCKER_HOST`.
fn isolated_docker_config(dir: &Path) -> PathBuf {
    let dest = dir.join("docker-config");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("config.json"), "{\"auths\":{}}\n").unwrap();
    dest
}

impl ComposeProject {
    fn up() -> Self {
        let dir = std::env::temp_dir().join(format!("kekkai-docker-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        for relative in ["workspace", "docs", "a/b", "a-b"] {
            fs::create_dir_all(dir.join(relative)).unwrap();
        }
        // The agent runs as uid 65532. On Linux the bind mount keeps the
        // host owner, so the workspace must be writable by that uid.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.join("workspace"), fs::Permissions::from_mode(0o777)).unwrap();
        }
        fs::write(dir.join("docs/readme.txt"), "docs").unwrap();
        fs::write(dir.join("not-mounted.txt"), "host-only").unwrap();
        let parsed = parse_manifest(MANIFEST).unwrap();
        let arts = generate::artifacts(
            &parsed.manifest,
            MANIFEST,
            ManifestHash::of(MANIFEST.as_bytes()),
            &dir,
        );
        fs::write(dir.join("docker-compose.yaml"), arts.docker_compose).unwrap();
        fs::write(dir.join("egress-proxy.yaml"), arts.egress_proxy).unwrap();
        let project = format!("kekkai{}", std::process::id());
        let docker_host = docker_host();
        let docker_config = isolated_docker_config(&dir);
        build_probe_image(&docker_host, &docker_config);
        let this = Self {
            dir,
            project,
            docker_config,
            docker_host,
        };
        let up = this
            .compose()
            .args(["up", "-d", "--quiet-pull"])
            .output()
            .expect("docker compose up");
        if !up.status.success() {
            let logs = this.compose().args(["logs"]).output();
            panic!(
                "compose up failed\nstdout:\n{}\nstderr:\n{}\nlogs:\n{}",
                String::from_utf8_lossy(&up.stdout),
                String::from_utf8_lossy(&up.stderr),
                logs.map(|out| format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ))
                .unwrap_or_default()
            );
        }
        this
    }

    fn compose(&self) -> Command {
        let mut command = Command::new("docker");
        command
            .env("DOCKER_HOST", &self.docker_host)
            .env("DOCKER_CONFIG", &self.docker_config)
            .args(["compose", "-p", &self.project, "-f"])
            .arg(self.dir.join("docker-compose.yaml"))
            .current_dir(&self.dir);
        command
    }

    fn exec(&self, args: &[&str]) -> std::process::Output {
        let mut command = Command::new("docker");
        command
            .env("DOCKER_HOST", &self.docker_host)
            .env("DOCKER_CONFIG", &self.docker_config)
            .arg("exec")
            .arg("kekkai-probe-agent");
        command.args(args);
        command.output().expect("docker exec")
    }
}

impl Drop for ComposeProject {
    fn drop(&mut self) {
        let _ = self
            .compose()
            .args(["down", "-v", "--remove-orphans"])
            .status();
        let _ = Command::new("docker")
            .env("DOCKER_HOST", &self.docker_host)
            .env("DOCKER_CONFIG", &self.docker_config)
            .args(["rm", "-f", "kekkai-probe-agent", "kekkai-probe-egress"])
            .status();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn agent_starts_isolated_with_workspace_and_limits() {
    let project = ComposeProject::up();
    let inspect = Command::new("docker")
        .env("DOCKER_HOST", &project.docker_host)
        .env("DOCKER_CONFIG", &project.docker_config)
        .args(["inspect", "kekkai-probe-agent"])
        .output()
        .unwrap();
    assert!(
        inspect.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&inspect.stdout).unwrap();
    let container = &parsed[0];
    let host = &container["HostConfig"];
    assert_eq!(container["Config"]["User"], "65532:65532");
    assert_eq!(host["ReadonlyRootfs"], true);
    assert!(
        host["CapDrop"]
            .as_array()
            .unwrap()
            .iter()
            .any(|cap| cap == "ALL")
    );
    assert!(
        host["SecurityOpt"]
            .as_array()
            .unwrap()
            .iter()
            .any(|opt| opt.as_str().unwrap_or("").contains("no-new-privileges"))
    );
    assert_eq!(host["Memory"], 128 * 1024 * 1024);
    assert_eq!(host["NanoCpus"], 500_000_000);

    let id = project.exec(&["id"]);
    assert!(
        id.status.success(),
        "{}",
        String::from_utf8_lossy(&id.stderr)
    );
    let id_text = String::from_utf8_lossy(&id.stdout);
    assert!(id_text.contains("uid=65532"), "{id_text}");

    let write_root = project.exec(&["sh", "-c", "touch /root-write-test"]);
    assert!(
        !write_root.status.success(),
        "read-only root must reject writes"
    );

    let write_docs = project.exec(&["sh", "-c", "touch /mnt/docs/no"]);
    assert!(
        !write_docs.status.success(),
        "read-only mount must reject writes"
    );

    let sock = project.exec(&["sh", "-c", "test ! -e /var/run/docker.sock"]);
    assert!(
        sock.status.success(),
        "docker.sock must not be in the container"
    );

    let secret = project.exec(&["sh", "-c", "test ! -e /not-mounted.txt"]);
    assert!(
        secret.status.success(),
        "unmounted host file must not appear"
    );

    let mounts = project.exec(&["sh", "-c", "ls /mnt"]);
    assert!(
        mounts.status.success(),
        "{}",
        String::from_utf8_lossy(&mounts.stderr)
    );
    let listing = String::from_utf8_lossy(&mounts.stdout);
    for name in ["docs", "a-b", "a-b-2"] {
        assert!(listing.contains(name), "{listing}");
    }

    let write_ws = project.exec(&["sh", "-c", "echo from-agent >/workspace/from-agent"]);
    assert!(
        write_ws.status.success(),
        "{}",
        String::from_utf8_lossy(&write_ws.stderr)
    );
    let host_file = fs::read_to_string(project.dir.join("workspace/from-agent")).unwrap();
    assert!(host_file.contains("from-agent"), "{host_file}");
}
