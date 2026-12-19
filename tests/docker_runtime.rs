//! Runtime checks that need a normal Docker daemon.
//!
//! Ignored by `cargo test`. CI runs them on `ubuntu-latest` with
//! `--ignored`. The proxy tests cover CONNECT (200 vs 403), header
//! overwrite, and the Codex home config.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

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

/// Docker Hub 5xx / pull timeouts are retried. Assertion failures are not.
const REGISTRY_ATTEMPTS: u32 = 3;

fn is_transient_registry_failure(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("502")
        || lower.contains("503")
        || lower.contains("504")
        || lower.contains("bad gateway")
        || lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("toomanyrequests")
        || lower.contains("connection reset")
        || (lower.contains("pull")
            && (lower.contains("failed")
                || lower.contains("error")
                || lower.contains("unexpected status")))
}

fn output_text(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn run_with_registry_retry(command: &mut Command, label: &str) -> Output {
    let mut attempt = 1;
    loop {
        let output = command
            .output()
            .unwrap_or_else(|err| panic!("{label}: {err}"));
        if output.status.success()
            || attempt == REGISTRY_ATTEMPTS
            || !is_transient_registry_failure(&output_text(&output))
        {
            return output;
        }
        thread::sleep(Duration::from_secs(u64::from(attempt) * 2));
        attempt += 1;
    }
}

/// Socket of the current context, captured before the test replaces config.
fn build_probe_image(docker_host: &str, docker_config: &Path) {
    let dir = std::env::temp_dir().join(format!("kekkai-probe-image-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("Dockerfile"),
        "FROM alpine:3.21\nRUN apk add --no-cache bind-tools curl\nCMD [\"sleep\", \"infinity\"]\n",
    )
    .unwrap();
    let mut command = Command::new("docker");
    command
        .env("DOCKER_HOST", docker_host)
        .env("DOCKER_CONFIG", docker_config)
        .args(["build", "-t", "kekkai-probe:local", "."])
        .current_dir(&dir);
    let output = run_with_registry_retry(&mut command, "docker build");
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
        write_dns_filter(
            &dir,
            arts.unbound_conf.as_deref(),
            arts.unbound_dockerfile.as_deref(),
        );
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
        let mut up_command = this.compose();
        up_command.args(["up", "-d", "--build", "--quiet-pull"]);
        let up = run_with_registry_retry(&mut up_command, "docker compose up");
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
            arts.unbound_conf.as_deref().unwrap_or(""),
            arts.unbound_dockerfile.as_deref().unwrap_or(""),
        ] {
            assert!(!body.contains(DUMMY_SECRET), "{body}");
            assert!(!body.contains(REAL_SECRET), "{body}");
        }
        let envoy_text = envoy.unwrap_or(arts.egress_proxy.as_str());
        let compose =
            use_documentation_subnet(&insert_before_networks(&arts.docker_compose, extra_service));
        fs::write(dir.join("docker-compose.yaml"), compose).unwrap();
        fs::write(dir.join("egress-proxy.yaml"), envoy_text).unwrap();
        write_dns_filter(
            &dir,
            arts.unbound_conf.as_deref(),
            arts.unbound_dockerfile.as_deref(),
        );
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
            .env("OPENAI_API_KEY", REAL_SECRET)
            .args(["up", "-d", "--build", "--quiet-pull"])
            .args(services);
        let up = run_with_registry_retry(&mut command, "docker compose up");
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

    fn curl_output(&self, args: &[&str]) -> std::process::Output {
        Command::new("docker")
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
            .expect("docker run curl")
    }

    fn exec(&self, container: &str, args: &[&str]) -> std::process::Output {
        let mut command = Command::new("docker");
        command
            .env("DOCKER_HOST", &self.docker_host)
            .env("DOCKER_CONFIG", &self.docker_config)
            .args(["exec", "-e", "HOME=/tmp", container]);
        command.args(args);
        command.output().expect("docker exec")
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

/// `192.0.2.0/24` is TEST-NET-1, outside the generated deny list.
/// Docker's default bridge ranges are private and would be refused.
fn use_documentation_subnet(compose: &str) -> String {
    compose.replacen(
        "  external:\n    driver: bridge\n",
        "  external:\n    driver: bridge\n    ipam:\n      config:\n        - subnet: 192.0.2.0/24\n          gateway: 192.0.2.1\n",
        1,
    )
}

fn attach_private_net(compose: &str) -> String {
    // dns-filter is emitted before egress-proxy. Both attach `external: {}`
    // when the filter is on. The private net belongs on the proxy only.
    let marker = "      external: {}\n";
    let proxy_at = compose.match_indices(marker).nth(1).map_or_else(
        || panic!("egress-proxy has no external network:\n{compose}"),
        |(index, _)| index,
    );
    let insert_at = proxy_at + marker.len();
    let mut with_proxy = String::new();
    with_proxy.push_str(&compose[..insert_at]);
    with_proxy.push_str("      private: {}\n");
    with_proxy.push_str(&compose[insert_at..]);
    format!(
        "{with_proxy}  private:\n    driver: bridge\n    ipam:\n      config:\n        - subnet: 10.66.0.0/24\n          gateway: 10.66.0.1\n"
    )
}

fn insert_before_networks(compose: &str, service: &str) -> String {
    let needle = "\nnetworks:\n";
    let Some(index) = compose.find(needle) else {
        panic!("generated compose has no networks block:\n{compose}");
    };
    format!("{}{service}{}", &compose[..index], &compose[index..])
}

fn retarget_inject_to_http_mock(envoy: &str) -> String {
    retarget_upstream(envoy, "api.anthropic.com")
}

fn retarget_upstream(envoy: &str, host: &str) -> String {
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
    out.replace(&format!("address: {host}"), "address: header-mock")
        .replace("port_value: 443", "port_value: 8080")
}

const HEADER_ECHO: &str = "server {\n  listen 8080;\n  location / {\n    default_type text/plain;\n    return 200 \"key=$http_x_api_key\\nauth=$http_authorization\\napi=$http_api_key\\nctype=$http_content_type\\nver=$http_anthropic_version\\ncookie=$http_cookie\\n\";\n  }\n}\n";

fn header_echo_service() -> String {
    r"
  header-mock:
    image: nginx:1.27-alpine
    networks:
      external:
        aliases:
          - header-mock
    volumes:
      - ./nginx-echo.conf:/etc/nginx/conf.d/default.conf:ro
"
    .to_owned()
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_allows_declared_https_and_rejects_others_with_403() {
    let manifest = proxy_manifest(
        "connectprobe",
        r"  network:
    egress:
      - host: allowed.example.com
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
          - allowed.example.com
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./cert.pem:/etc/nginx/cert.pem:ro
      - ./key.pem:/etc/nginx/key.pem:ro
";
    build_probe_for_test();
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
            "/CN=allowed.example.com",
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
    run.up(&["agent", "egress-proxy", "tls-mock"]);
    assert_agent_connect_200(&run, "kekkai-connectprobe-agent");

    let allowed = run.curl(&[
        "-sS",
        "-k",
        "-x",
        "http://egress-proxy:10000",
        "-w",
        "\n%{http_code}",
        "https://allowed.example.com/",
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

const DNS_SERVER: &str = r#"import socket
import struct
from pathlib import Path

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 53))

def question_end(data):
    index = 12
    while index < len(data):
        length = data[index]
        if length == 0:
            return index + 5
        index += 1 + length
    raise ValueError("bad question")

def qname_at(data):
    labels = []
    index = 12
    while index < len(data):
        length = data[index]
        if length == 0:
            return ".".join(labels)
        if length >= 192:
            raise ValueError("compressed")
        index += 1
        labels.append(data[index:index + length].decode("ascii", "replace"))
        index += length
    raise ValueError("bad name")

while True:
    data, addr = sock.recvfrom(512)
    try:
        end = question_end(data)
    except ValueError:
        continue
    try:
        name = qname_at(data)
    except ValueError:
        name = ""
    with Path("/dns/queries").open("a", encoding="utf-8") as handle:
        handle.write(name + "\n")
        handle.flush()
    ip = Path("/dns/ip").read_text(encoding="utf-8").strip()
    parts = bytes(int(piece) for piece in ip.split("."))
    header = bytearray(data[:12])
    header[2] = 0x84
    header[3] = 0x00
    header[4:6] = b"\x00\x01"
    header[6:8] = b"\x00\x01"
    header[8:10] = b"\x00\x00"
    header[10:12] = b"\x00\x00"
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + parts
    sock.sendto(bytes(header) + data[12:end] + answer, addr)
"#;

const HTTP_HIT: &str = r#"import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

port = int(sys.argv[1])
path = Path(sys.argv[2])
marker = sys.argv[3].encode()
path.parent.mkdir(parents=True, exist_ok=True)

class Handler(BaseHTTPRequestHandler):
    def record(self):
        length = int(self.headers.get("content-length", "0"))
        if length:
            _ = self.rfile.read(length)
        with path.open("a", encoding="utf-8") as handle:
            handle.write("hit\n")
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.end_headers()
        self.wfile.write(marker)

    def do_GET(self):
        self.record()

    def do_POST(self):
        self.record()

    def log_message(self, _format, *_args):
        return

ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
"#;

const TCP_HIT: &str = r#"import socket
import sys
from pathlib import Path

path = Path(sys.argv[1])
path.parent.mkdir(parents=True, exist_ok=True)
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", 443))
server.listen()
while True:
    client, _addr = server.accept()
    with path.open("a", encoding="utf-8") as handle:
        handle.write("accept\n")
    client.close()
"#;

fn write_dns_filter(dir: &Path, conf: Option<&str>, dockerfile: Option<&str>) {
    if let Some(conf) = conf {
        fs::write(dir.join("unbound.conf"), conf).unwrap();
    }
    if let Some(dockerfile) = dockerfile {
        fs::create_dir_all(dir.join("dns-filter")).unwrap();
        fs::write(dir.join("dns-filter/Dockerfile"), dockerfile).unwrap();
    }
}

/// Address and port of the generated c-ares resolver (Unbound).
fn build_probe_for_test() {
    let scratch = std::env::temp_dir().join(format!("kekkai-probe-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).unwrap();
    let docker_host = docker_host();
    let docker_config = isolated_docker_config(&scratch);
    build_probe_image(&docker_host, &docker_config);
    let _ = fs::remove_dir_all(&scratch);
}

fn assert_agent_connect_200(run: &ProxyRun, container: &str) {
    let mut last = String::new();
    for _ in 0..8 {
        let output = run.exec(
            container,
            &[
                "curl",
                "-sS",
                "-k",
                "-x",
                "http://egress-proxy:10000",
                "-w",
                "\n%{http_code}",
                "https://allowed.example.com/",
            ],
        );
        last = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.status.success() && last.contains("ok") && last.trim_end().ends_with("200") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    panic!("agent CONNECT to the allowed host should be HTTP 200, got {last}");
}

fn cares_resolver_socket(envoy: &str) -> (String, String) {
    let mut address = String::new();
    for line in envoy.lines() {
        let trimmed = line.trim();
        if let Some(value) = trimmed.strip_prefix("address: ") {
            value.clone_into(&mut address);
        }
        if trimmed.strip_prefix("port_value: ") == Some("5353") {
            assert!(!address.is_empty(), "resolver address missing");
            return (address, "5353".to_owned());
        }
    }
    panic!("generated envoy has no Unbound resolver on port 5353");
}

/// Points generated c-ares clusters at the DNS mock, bypassing Unbound.
///
/// Inject RBAC tests use this on purpose. The default path is Unbound; this
/// patch keeps the deny observable when a private answer still reaches Envoy.
fn point_cluster_at_resolver(envoy: &str) -> String {
    envoy
        .replace(
            "address: 172.31.210.53\n              port_value: 5353\n",
            "address: 192.0.2.53\n              port_value: 53\n",
        )
        .replace(
            "        use_resolvers_as_fallback: false\n",
            "        use_resolvers_as_fallback: false\n        qcache_max_ttl:\n          value: 0\n",
        )
        .replace(
            "    lb_policy: ROUND_ROBIN\n",
            "    dns_refresh_rate: 1s\n    lb_policy: ROUND_ROBIN\n",
        )
}

/// Keeps Envoy on Unbound and sends Unbound at the DNS mock with caching off.
fn forward_unbound_to_mock(dir: &Path) {
    let conf_path = dir.join("unbound.conf");
    let conf = fs::read_to_string(&conf_path).expect("unbound.conf");
    let conf = conf
        .replace("forward-addr: 127.0.0.11", "forward-addr: 192.0.2.53")
        .replace(
            "module-config: \"iterator\"\n",
            "module-config: \"iterator\"\n    cache-max-ttl: 0\n",
        );
    fs::write(&conf_path, conf).unwrap();
    let envoy_path = dir.join("egress-proxy.yaml");
    let envoy = fs::read_to_string(&envoy_path).unwrap();
    let envoy = envoy
        .replace(
            "        use_resolvers_as_fallback: false\n",
            "        use_resolvers_as_fallback: false\n        qcache_max_ttl:\n          value: 0\n",
        )
        .replace(
            "    lb_policy: ROUND_ROBIN\n",
            "    dns_refresh_rate: 1s\n    lb_policy: ROUND_ROBIN\n",
        );
    fs::write(&envoy_path, envoy).unwrap();
}

fn service_logs(run: &ProxyRun) -> String {
    let output = run.compose().args(["logs", "--no-color"]).output();
    match output {
        Ok(output) => format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        Err(err) => format!("logs failed: {err}"),
    }
}

fn prepare_dns(dir: &Path, ip: &str) {
    fs::create_dir_all(dir.join("dns")).unwrap();
    fs::create_dir_all(dir.join("hit")).unwrap();
    fs::write(dir.join("dns/server.py"), DNS_SERVER).unwrap();
    fs::write(dir.join("dns/ip"), ip).unwrap();
    fs::write(dir.join("http_hit.py"), HTTP_HIT).unwrap();
    fs::write(dir.join("tcp_hit.py"), TCP_HIT).unwrap();
}

const NAME_SERVICES: &str = r#"
  dns-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.53
    volumes:
      - ./dns:/dns
    command: ["python", "/dns/server.py"]
  public-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.20
    volumes:
      - ./http_hit.py:/http_hit.py:ro
      - ./hit:/hit
    command: ["python", "/http_hit.py", "8080", "/hit/public", "public-ok"]
  private-mock:
    image: python:3.12-alpine
    networks:
      private:
        ipv4_address: 10.66.0.10
    volumes:
      - ./http_hit.py:/http_hit.py:ro
      - ./hit:/hit
      - ./tcp_hit.py:/tcp_hit.py:ro
    command: ["python", "/http_hit.py", "8080", "/hit/private", "private-hit"]
"#;

fn install_private_net(run: &ProxyRun) {
    let compose = fs::read_to_string(run.dir.join("docker-compose.yaml")).unwrap();
    fs::write(
        run.dir.join("docker-compose.yaml"),
        attach_private_net(&compose),
    )
    .unwrap();
}

fn curl_text(run: &ProxyRun, args: &[&str]) -> (bool, String) {
    let output = run.curl_output(args);
    (
        output.status.success(),
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn inject_private_resolution_is_denied_before_connect() {
    let manifest = proxy_manifest(
        "privatedns",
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
    let envoy = point_cluster_at_resolver(&retarget_inject_to_http_mock(&arts.egress_proxy))
        .replace("address: header-mock", "address: blocked.test");
    let run = ProxyRun::start("privatedns", &manifest, Some(&envoy), NAME_SERVICES);
    install_private_net(&run);
    prepare_dns(&run.dir, "10.66.0.10");
    run.up(&["egress-proxy", "dns-mock", "private-mock"]);
    let mut ok = false;
    let mut body = String::new();
    for _ in 0..8 {
        let attempt = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-w",
                "\n%{http_code}",
                "-d",
                "{}",
                "http://egress-proxy:10001/anthropic/v1/messages",
            ],
        );
        ok = attempt.0;
        body = attempt.1;
        let private_log = fs::read_to_string(run.dir.join("hit/private")).unwrap_or_default();
        assert!(
            private_log.is_empty(),
            "private mock was connected before the deny: {private_log}\n{body}"
        );
        if ok && body.contains("RBAC") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(
        ok,
        "deny should be an HTTP response, not a connection failure: {body}"
    );
    assert!(
        body.contains("RBAC") && body.trim_end().ends_with("403"),
        "private resolution should be RBAC 403, distinct from the allow-list body, got {body}\n{}",
        service_logs(&run)
    );
    assert!(
        !body.contains("kekkai: host not in egress allow list"),
        "RBAC deny must not look like an unknown host, got {body}"
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn inject_rebinding_to_private_does_not_connect() {
    let manifest = proxy_manifest(
        "rebind",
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
    let envoy = point_cluster_at_resolver(&retarget_inject_to_http_mock(&arts.egress_proxy))
        .replace("address: header-mock", "address: rebind.test");
    let run = ProxyRun::start("rebind", &manifest, Some(&envoy), NAME_SERVICES);
    install_private_net(&run);
    prepare_dns(&run.dir, "192.0.2.20");
    run.up(&["egress-proxy", "dns-mock", "public-mock", "private-mock"]);
    let mut first = String::new();
    for _ in 0..8 {
        let (ok, body) = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-d",
                "{}",
                "http://egress-proxy:10001/anthropic/v1/messages",
            ],
        );
        first = body;
        if ok && first.contains("public-ok") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(
        first.contains("public-ok"),
        "first answer is a documentation address and must succeed, got {first}\n{}",
        service_logs(&run)
    );
    fs::write(run.dir.join("dns/ip"), "10.66.0.10").unwrap();
    let mut last = String::new();
    for _ in 0..12 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let (ok, body) = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-w",
                "\n%{http_code}",
                "-d",
                "{}",
                "http://egress-proxy:10001/anthropic/v1/messages",
            ],
        );
        last = body;
        let private_log = fs::read_to_string(run.dir.join("hit/private")).unwrap_or_default();
        assert!(
            private_log.is_empty(),
            "rebinding reached the private mock: {private_log}\n{last}"
        );
        if ok && last.contains("RBAC") && last.trim_end().ends_with("403") {
            return;
        }
    }
    panic!("second resolution was not denied on the address used for the connection: {last}");
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_private_resolution_is_blocked() {
    let manifest = proxy_manifest(
        "connectgap",
        r"  network:
    egress:
      - host: allowed.example.com
        port: 443
        purpose: model-api
",
    );
    let parsed = parse_manifest(&manifest).unwrap();
    let arts = generate::artifacts(
        &parsed.manifest,
        &manifest,
        ManifestHash::of(manifest.as_bytes()),
        Path::new("/project"),
    );
    assert!(
        arts.egress_proxy
            .contains("DNS filter: CONNECT and inject clusters resolve only through Unbound")
    );
    let design = include_str!("../docs/agent-harness-cli-design.md");
    assert!(design.contains("未対応: 許可した名前が特殊用途ではない公開 IP に解決される接続"));
    assert!(
        arts.egress_proxy
            .contains("use_resolvers_as_fallback: false"),
        "generated CONNECT clusters must not fall back to the system resolver"
    );
    let services = r#"
  dns-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.53
    volumes:
      - ./dns:/dns
    command: ["python", "/dns/server.py"]
  private-mock:
    image: python:3.12-alpine
    networks:
      private:
        ipv4_address: 10.66.0.10
    volumes:
      - ./tcp_hit.py:/tcp_hit.py:ro
      - ./hit:/hit
    command: ["python", "/tcp_hit.py", "/hit/connect"]
"#;
    let run = ProxyRun::start("connectgap", &manifest, None, services);
    install_private_net(&run);
    prepare_dns(&run.dir, "10.66.0.10");
    forward_unbound_to_mock(&run.dir);
    run.up(&["egress-proxy", "dns-filter", "dns-mock", "private-mock"]);
    let mut last = String::new();
    for _ in 0..8 {
        let (_, body) = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-k",
                "-w",
                "\n%{http_code}",
                "-x",
                "http://egress-proxy:10000",
                "https://allowed.example.com/",
            ],
        );
        last = body;
        let hit = fs::read_to_string(run.dir.join("hit/connect")).unwrap_or_default();
        assert!(
            !hit.contains("accept"),
            "CONNECT to a private resolution reached the mock: hit={hit:?} curl={last}"
        );
        if last.contains("503") && !last.contains("kekkai: host not in egress allow list") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let hit = fs::read_to_string(run.dir.join("hit/connect")).unwrap_or_default();
    panic!(
        "CONNECT to a private resolution should be 503, not an allow-list 403, and must not reach the mock. hit={hit:?} curl={last}"
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_metadata_resolution_is_blocked() {
    let manifest = proxy_manifest(
        "metadns",
        r"  network:
    egress:
      - host: allowed.example.com
        port: 443
        purpose: model-api
",
    );
    let services = r#"
  dns-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.53
    volumes:
      - ./dns:/dns
    command: ["python", "/dns/server.py"]
"#;
    let run = ProxyRun::start("metadns", &manifest, None, services);
    prepare_dns(&run.dir, "169.254.169.254");
    forward_unbound_to_mock(&run.dir);
    run.up(&["egress-proxy", "dns-filter", "dns-mock"]);
    let mut last = String::new();
    for _ in 0..8 {
        let (_, body) = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-k",
                "-w",
                "\n%{http_code}",
                "-x",
                "http://egress-proxy:10000",
                "https://allowed.example.com/",
            ],
        );
        last = body;
        if last.contains("503") && !last.contains("kekkai: host not in egress allow list") {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    panic!(
        "metadata resolution should be 503, not an allow-list 403: {last}\n{}",
        service_logs(&run)
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_rebinding_to_private_does_not_connect() {
    let manifest = proxy_manifest(
        "connectrebind",
        r"  network:
    egress:
      - host: allowed.example.com
        port: 443
        purpose: model-api
",
    );
    let services = r#"
  dns-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.53
    volumes:
      - ./dns:/dns
    command: ["python", "/dns/server.py"]
  public-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.20
    volumes:
      - ./tcp_hit.py:/tcp_hit.py:ro
      - ./hit:/hit
    command: ["python", "/tcp_hit.py", "/hit/public"]
  private-mock:
    image: python:3.12-alpine
    networks:
      private:
        ipv4_address: 10.66.0.10
    volumes:
      - ./tcp_hit.py:/tcp_hit.py:ro
      - ./hit:/hit
    command: ["python", "/tcp_hit.py", "/hit/private"]
"#;
    let run = ProxyRun::start("connectrebind", &manifest, None, services);
    install_private_net(&run);
    prepare_dns(&run.dir, "192.0.2.20");
    forward_unbound_to_mock(&run.dir);
    run.up(&[
        "egress-proxy",
        "dns-filter",
        "dns-mock",
        "public-mock",
        "private-mock",
    ]);
    let mut first = String::new();
    for _ in 0..8 {
        let (_, body) = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-k",
                "-x",
                "http://egress-proxy:10000",
                "https://allowed.example.com/",
            ],
        );
        first = body;
        let public = fs::read_to_string(run.dir.join("hit/public")).unwrap_or_default();
        if public.contains("accept") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    let public = fs::read_to_string(run.dir.join("hit/public")).unwrap_or_default();
    assert!(
        public.contains("accept"),
        "first public answer must be connected: {public:?} curl={first}\n{}",
        service_logs(&run)
    );
    fs::write(run.dir.join("dns/ip"), "10.66.0.10").unwrap();
    for _ in 0..12 {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let _ = curl_text(
            &run,
            &[
                "-sS",
                "-m",
                "15",
                "-k",
                "-x",
                "http://egress-proxy:10000",
                "https://allowed.example.com/",
            ],
        );
        let private = fs::read_to_string(run.dir.join("hit/private")).unwrap_or_default();
        assert!(
            private.is_empty(),
            "rebinding reached the private mock: {private}"
        );
    }
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_fails_closed_when_unbound_is_stopped() {
    let manifest = proxy_manifest(
        "failclosed",
        r"  network:
    egress:
      - host: allowed.example.com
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
          - allowed.example.com
    volumes:
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
      - ./cert.pem:/etc/nginx/cert.pem:ro
      - ./key.pem:/etc/nginx/key.pem:ro
";
    let run = ProxyRun::start("failclosed", &manifest, None, nginx);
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
            "/CN=allowed.example.com",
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
    run.up(&["egress-proxy", "dns-filter", "tls-mock"]);
    let stopped = run.compose().args(["stop", "dns-filter"]).status();
    assert!(
        stopped.expect("stop").success(),
        "stopping dns-filter failed"
    );
    // Envoy may already have resolved the name. Restart it so the next
    // lookup runs while Unbound is stopped.
    let restarted = run.compose().args(["restart", "egress-proxy"]).status();
    assert!(
        restarted.expect("restart").success(),
        "restarting egress-proxy failed"
    );
    let (ok, body) = curl_text(
        &run,
        &[
            "-sS",
            "-m",
            "15",
            "-k",
            "-w",
            "\n%{http_code}",
            "-x",
            "http://egress-proxy:10000",
            "https://allowed.example.com/",
        ],
    );
    assert!(
        !body.contains("\nok\n") && !body.trim_end().ends_with("200"),
        "stopping Unbound must not fall back to a resolver that can reach the allowlisted name: ok={ok} {body}"
    );
}

/// Agent queries to Unbound must not be forwarded. The query is sent at the
/// generated resolver address, which is reachable on the internal network.
#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn connect_agent_dns_query_does_not_reach_upstream() {
    let qname = "kekkai-exfil-probe.attacker.example";
    let manifest = proxy_manifest(
        "exfil",
        r"  network:
    egress:
      - host: allowed.example.com
        port: 443
        purpose: model-api
",
    );
    let scratch = std::env::temp_dir().join(format!("kekkai-exfil-image-{}", std::process::id()));
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).unwrap();
    let docker_host = docker_host();
    let docker_config = isolated_docker_config(&scratch);
    build_probe_image(&docker_host, &docker_config);
    let _ = fs::remove_dir_all(&scratch);
    let services = r#"
  dns-mock:
    image: python:3.12-alpine
    networks:
      external:
        ipv4_address: 192.0.2.53
    volumes:
      - ./dns:/dns
    command: ["python", "/dns/server.py"]
"#;
    let run = ProxyRun::start("exfil", &manifest, None, services);
    let envoy = fs::read_to_string(run.dir.join("egress-proxy.yaml")).unwrap();
    let (address, port) = cares_resolver_socket(&envoy);
    prepare_dns(&run.dir, "192.0.2.20");
    forward_unbound_to_mock(&run.dir);
    run.up(&["agent", "egress-proxy", "dns-filter", "dns-mock"]);
    let mut dig_text = String::new();
    let mut queries = String::new();
    for _ in 0..8 {
        let output = run.exec(
            "kekkai-exfil-agent",
            &[
                "dig",
                &format!("@{address}"),
                "-p",
                &port,
                qname,
                "A",
                "+time=2",
                "+tries=1",
            ],
        );
        dig_text = format!(
            "status={}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        queries = fs::read_to_string(run.dir.join("dns/queries")).unwrap_or_default();
        if queries.contains("kekkai-exfil-probe")
            || dig_text.to_ascii_lowercase().contains("status: refused")
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(
        !queries.contains("kekkai-exfil-probe"),
        "agent query reached the upstream mock: queries={queries:?} dig={dig_text}"
    );
    assert!(
        dig_text.to_ascii_lowercase().contains("status: refused"),
        "agent query must be REFUSED, got {dig_text}\n{}",
        service_logs(&run)
    );
    let lookup = run.exec(
        "kekkai-exfil-agent",
        &["dig", "+time=2", "+tries=1", "egress-proxy", "A"],
    );
    let lookup_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&lookup.stdout),
        String::from_utf8_lossy(&lookup.stderr)
    );
    assert!(
        lookup.status.success() && lookup_text.to_ascii_lowercase().contains("status: noerror"),
        "agent must resolve egress-proxy through embedded DNS, got {lookup_text}"
    );
}

fn start_header_echo(name: &str, manifest: &str, upstream: &str) -> ProxyRun {
    let parsed = parse_manifest(manifest).unwrap();
    let arts = generate::artifacts(
        &parsed.manifest,
        manifest,
        ManifestHash::of(manifest.as_bytes()),
        Path::new("/project"),
    );
    let envoy = retarget_upstream(&arts.egress_proxy, upstream);
    let run = ProxyRun::start(name, manifest, Some(&envoy), &header_echo_service());
    fs::write(run.dir.join("nginx-echo.conf"), HEADER_ECHO).unwrap();
    run.up(&["egress-proxy", "header-mock"]);
    run
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn claude_strips_caller_credentials_and_keeps_ordinary_headers() {
    let manifest = proxy_manifest(
        "claudehdr",
        r"credentials:
  - name: anthropic-api-key
    source: env
    env: ANTHROPIC_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: claude-code
",
    );
    let run = start_header_echo("claudehdr", &manifest, "api.anthropic.com");
    let body = run.curl(&[
        "-sS",
        "-H",
        &format!("Authorization: Bearer {DUMMY_SECRET}"),
        "-H",
        &format!("api-key: {DUMMY_SECRET}"),
        "-H",
        &format!("X-Api-Key: {DUMMY_SECRET}"),
        "-H",
        &format!("X-Api-Key: {DUMMY_SECRET}"),
        "-H",
        "content-type: application/json",
        "-H",
        "anthropic-version: 2023-06-01",
        "-d",
        "{}",
        "http://egress-proxy:10001/anthropic/v1/messages",
    ]);
    assert!(
        body.contains(&format!("key={REAL_SECRET}")),
        "declared header must be the proxy value, got {body}"
    );
    assert!(
        body.lines().any(|line| line == "auth=") && body.lines().any(|line| line == "api="),
        "caller authorization and api-key must be removed, got {body}"
    );
    assert!(
        !body.contains(DUMMY_SECRET),
        "caller secrets and mixed-case duplicates must not arrive, got {body}"
    );
    assert!(
        body.contains("ctype=application/json") && body.contains("ver=2023-06-01"),
        "ordinary headers must still arrive, got {body}"
    );
}

#[test]
#[ignore = "needs a normal Docker daemon; CI job docker-runtime runs this"]
fn codex_strips_caller_api_key_and_injects_bearer() {
    let manifest = proxy_manifest(
        "codexhdr",
        r"credentials:
  - name: openai-key
    source: env
    env: OPENAI_API_KEY
    scope: model-api
    inject: egress-proxy
    preset: codex
",
    );
    let run = start_header_echo("codexhdr", &manifest, "api.openai.com");
    let body = run.curl(&[
        "-sS",
        "-H",
        &format!("x-api-key: {DUMMY_SECRET}"),
        "-H",
        &format!("X-Api-Key: {DUMMY_SECRET}"),
        "-H",
        "content-type: application/json",
        "-d",
        "{}",
        "http://egress-proxy:10001/openai/v1/responses",
    ]);
    assert!(
        body.contains(&format!("auth=Bearer {REAL_SECRET}")),
        "codex authorization must be the proxy value, got {body}"
    );
    assert!(
        body.lines().any(|line| line == "key="),
        "caller x-api-key must be removed on a codex route, got {body}"
    );
    assert!(
        !body.contains(DUMMY_SECRET) && body.contains("ctype=application/json"),
        "ordinary content-type stays and the caller key does not, got {body}"
    );
}

#[test]
fn registry_502_is_a_transient_compose_up_failure() {
    let stderr = "compose up failed\n Image nginx:1.27-alpine Pulling\nunknown: failed to copy: httpReadSeeker: failed open: unexpected status from GET request to https://registry-1.docker.io/v2/library/nginx/blobs/sha256:197eb75867ef4fcecd4724f17b0972ab0489436860a594a9445f8eaff8155053: 502 Bad Gateway";
    assert!(
        is_transient_registry_failure(stderr),
        "Docker Hub 502 during pull must be retried"
    );
}

#[test]
fn compose_config_error_is_not_retried() {
    let stderr = "service \"agent\" has neither an image nor a build context specified: invalid compose project";
    assert!(
        !is_transient_registry_failure(stderr),
        "a compose config error must fail on the first attempt"
    );
}
