//! Runtime checks that need a normal Docker daemon.
//!
//! Ignored by `cargo test`. CI runs them on `ubuntu-latest` with
//! `--ignored`. The proxy tests cover CONNECT (200 vs 403), header
//! overwrite, and the Codex home config.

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

const DUMMY_SECRET: &str = "sk-ant-dummy-kekkai-test";
const REAL_SECRET: &str = "real-test-value-not-in-files";

fn proxy_manifest(name: &str, body: &str) -> String {
    format!(
        r#"apiVersion: harness/v1
kind: AgentEnvironment
metadata:
  name: {name}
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
{body}limits:
  cost:
    per_task_usd: 1
  time:
    per_task: 30m
identity:
  agent: "agent:{name}"
"#
    )
}

struct ProxyRun {
    dir: PathBuf,
    project: String,
    docker_host: String,
    docker_config: PathBuf,
    network: String,
}

impl ProxyRun {
    fn start(name: &str, manifest: &str, envoy: Option<&str>, extra_service: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("kekkai-proxy-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("workspace")).unwrap();
        let parsed = parse_manifest(manifest).unwrap();
        let arts = generate::artifacts(
            &parsed.manifest,
            manifest,
            ManifestHash::of(manifest.as_bytes()),
            &dir,
        );
        for body in [
            arts.docker_compose.as_str(),
            arts.egress_proxy.as_str(),
            arts.policy_json.as_str(),
            arts.manifest_snapshot.as_str(),
            arts.codex_config.as_deref().unwrap_or(""),
        ] {
            assert!(!body.contains(DUMMY_SECRET), "{body}");
            assert!(!body.contains(REAL_SECRET), "{body}");
        }
        let envoy_text = envoy.unwrap_or(arts.egress_proxy.as_str());
        let compose = insert_before_networks(&arts.docker_compose, extra_service);
        fs::write(dir.join("docker-compose.yaml"), compose).unwrap();
        fs::write(dir.join("egress-proxy.yaml"), envoy_text).unwrap();
        if let Some(config) = &arts.codex_config {
            fs::create_dir_all(dir.join("codex-home")).unwrap();
            fs::write(dir.join("codex-home/config.toml"), config).unwrap();
        }
        let project = format!("kekkai{name}{}", std::process::id());
        let docker_host = docker_host();
        let docker_config = isolated_docker_config(&dir);
        Self {
            dir,
            network: format!("{project}_internal"),
            project,
            docker_host,
            docker_config,
        }
    }

    fn up(&self, services: &[&str]) {
        let mut command = self.compose();
        command
            .env("ANTHROPIC_API_KEY", REAL_SECRET)
            .args(["up", "-d", "--quiet-pull"])
            .args(services);
        let up = command.output().expect("docker compose up");
        if !up.status.success() {
            let logs = self.compose().args(["logs"]).output();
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

    fn curl(&self, args: &[&str]) -> String {
        let mut last = String::new();
        for _ in 0..8 {
            let output = Command::new("docker")
                .env("DOCKER_HOST", &self.docker_host)
                .env("DOCKER_CONFIG", &self.docker_config)
                .args([
                    "run",
                    "--rm",
                    "--network",
                    &self.network,
                    "curlimages/curl:8.11.1",
                ])
                .args(args)
                .output()
                .expect("docker run curl");
            if output.status.success() {
                return String::from_utf8_lossy(&output.stdout).into_owned();
            }
            last = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!("curl failed: {last}");
    }
}

impl Drop for ProxyRun {
    fn drop(&mut self) {
        let _ = self
            .compose()
            .args(["down", "-v", "--remove-orphans"])
            .status();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn insert_before_networks(compose: &str, service: &str) -> String {
    let needle = "\nnetworks:\n";
    let Some(index) = compose.find(needle) else {
        panic!("generated compose has no networks block:\n{compose}");
    };
    format!("{}{service}{}", &compose[..index], &compose[index..])
}

fn retarget_inject_to_http_mock(envoy: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in envoy.lines() {
        if line.trim_start() == "transport_socket:" {
            skip = true;
            continue;
        }
        if skip {
            if line.trim_start().starts_with("load_assignment:") {
                skip = false;
            } else {
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    out.replace("address: api.anthropic.com", "address: header-mock")
        .replace("port_value: 443", "port_value: 8080")
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_allows_declared_https_and_rejects_others_with_403() {
    let manifest = proxy_manifest(
        "connectprobe",
        r"  network:
    egress:
      - host: allowed.test
        port: 443
        purpose: model-api
",
    );
    let nginx = r"
  tls-mock:
    image: nginx:1.27-alpine
    networks:
      external:
        aliases:
          - allowed.test
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./cert.pem:/etc/nginx/cert.pem:ro
      - ./key.pem:/etc/nginx/key.pem:ro
";
    let run = ProxyRun::start("connectprobe", &manifest, None, nginx);
    let cert = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=allowed.test",
        ])
        .current_dir(&run.dir)
        .status()
        .expect("openssl");
    assert!(cert.success(), "openssl failed");
    fs::write(
        run.dir.join("nginx.conf"),
        "server {\n  listen 443 ssl;\n  ssl_certificate /etc/nginx/cert.pem;\n  ssl_certificate_key /etc/nginx/key.pem;\n  location / { default_type text/plain; return 200 \"ok\\n\"; }\n}\n",
    )
    .unwrap();
    run.up(&["egress-proxy", "tls-mock"]);

    let allowed = run.curl(&[
        "-sS",
        "-k",
        "-x",
        "http://egress-proxy:10000",
        "-w",
        "\n%{http_code}",
        "https://allowed.test/",
    ]);
    assert!(
        allowed.contains("ok") && allowed.trim_end().ends_with("200"),
        "allowed host should be HTTP 200 through CONNECT, got {allowed}"
    );
    let denied = Command::new("docker")
        .env("DOCKER_HOST", &run.docker_host)
        .env("DOCKER_CONFIG", &run.docker_config)
        .args([
            "run",
            "--rm",
            "--network",
            &run.network,
            "curlimages/curl:8.11.1",
            "-sS",
            "-k",
            "-x",
            "http://egress-proxy:10000",
            "https://denied.test/",
        ])
        .output()
        .expect("docker run curl");
    let denied_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&denied.stdout),
        String::from_utf8_lossy(&denied.stderr)
    );
    assert!(
        !denied.status.success() && denied_text.contains("response 403"),
        "denied host should be proxy 403, not a connection failure, got {denied_text}"
    );
    assert!(
        !denied_text.contains("connection refused") && !denied_text.contains("Could not resolve"),
        "403 must not be a connection failure, got {denied_text}"
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn inject_overwrites_placeholder_and_caller_key() {
    let manifest = proxy_manifest(
        "injectprobe",
        r"credentials:
  - name: anthropic-api-key
    source: env
    env: ANTHROPIC_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: claude-code
",
    );
    let parsed = parse_manifest(&manifest).unwrap();
    let arts = generate::artifacts(
        &parsed.manifest,
        &manifest,
        ManifestHash::of(manifest.as_bytes()),
        Path::new("/project"),
    );
    assert!(arts.egress_proxy.contains("sni: api.anthropic.com"));
    assert!(
        arts.egress_proxy
            .contains("filename: /etc/ssl/certs/ca-certificates.crt")
    );
    assert!(arts.egress_proxy.contains("address: api.anthropic.com"));
    let envoy = retarget_inject_to_http_mock(&arts.egress_proxy);
    assert!(envoy.contains("address: header-mock"));
    assert!(envoy.contains("port_value: 8080"));
    assert!(!envoy.contains("transport_socket:"));
    let run = ProxyRun::start(
        "injectprobe",
        &manifest,
        Some(&envoy),
        r"
  header-mock:
    image: nginx:1.27-alpine
    networks:
      external:
        aliases:
          - header-mock
    volumes:
      - ./nginx-echo.conf:/etc/nginx/conf.d/default.conf:ro
",
    );
    fs::write(
        run.dir.join("nginx-echo.conf"),
        "server {\n  listen 8080;\n  location / {\n    default_type text/plain;\n    return 200 \"key=$http_x_api_key\\nauth=$http_authorization\\n\";\n  }\n}\n",
    )
    .unwrap();
    run.up(&["egress-proxy", "header-mock"]);
    let body = run.curl(&[
        "-sS",
        "-H",
        "x-api-key: kekkai-placeholder",
        "-H",
        &format!("x-api-key: {DUMMY_SECRET}"),
        "-H",
        &format!("Authorization: Bearer {DUMMY_SECRET}"),
        "-d",
        "{}",
        "http://egress-proxy:10001/anthropic/v1/messages",
    ]);
    assert!(
        body.contains(&format!("key={REAL_SECRET}")),
        "upstream should see the proxy env value, got {body}\n{}",
        fs::read_to_string(run.dir.join("egress-proxy.yaml")).unwrap_or_default()
    );
    assert!(
        !body.contains("kekkai-placeholder") && !body.contains(DUMMY_SECRET),
        "placeholder and caller key must not reach upstream, got {body}"
    );
    assert!(
        body.contains("auth=\n")
            || body.contains("auth=\r")
            || body.lines().any(|line| line == "auth="),
        "Authorization must be removed, got {body}"
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn codex_config_is_readable_from_agent_home() {
    let manifest = proxy_manifest(
        "codexprobe",
        r"  network:
    egress:
      - host: api.openai.com
        port: 443
        purpose: model-api
credentials:
  - name: openai-key
    source: env
    env: OPENAI_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: codex
",
    );
    let docker_host = docker_host();
    let scratch = std::env::temp_dir().join(format!("kekkai-codex-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).unwrap();
    let docker_config = isolated_docker_config(&scratch);
    build_probe_image(&docker_host, &docker_config);
    let _ = fs::remove_dir_all(&scratch);
    let run = ProxyRun::start("codexprobe", &manifest, None, "");
    run.up(&[]);
    let read = Command::new("docker")
        .env("DOCKER_HOST", &run.docker_host)
        .env("DOCKER_CONFIG", &run.docker_config)
        .args([
            "exec",
            "kekkai-codexprobe-agent",
            "sh",
            "-c",
            "cat \"$CODEX_HOME/config.toml\"; test ! -e /workspace/.codex/config.toml",
        ])
        .output()
        .expect("docker exec");
    let text = String::from_utf8_lossy(&read.stdout);
    assert!(
        read.status.success(),
        "stderr {}\nstdout {text}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert!(
        text.contains("openai_base_url = \"http://egress-proxy:10001/openai/v1\""),
        "{text}"
    );
    assert!(!run.dir.join("workspace/.codex/config.toml").exists());
    assert!(run.dir.join("codex-home/config.toml").is_file());
}
