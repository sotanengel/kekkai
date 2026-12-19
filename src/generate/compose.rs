//! `docker-compose.yaml` generation.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Component, Path, PathBuf};

use crate::manifest::model::{CredentialSource, DnsFilter, Draft, Inject, Manifest};

use super::preset::{self, InjectRoute};
use super::unbound;

#[allow(clippy::too_many_lines)]
pub(super) fn render(manifest: &Manifest<Draft>, header: &str, manifest_dir: &Path) -> String {
    let name = manifest.metadata.name.as_str();
    let image = manifest.runtime.image.text();
    let cpu = manifest.runtime.resources.cpu.to_string();
    let memory = manifest.runtime.resources.memory.to_compose_unit();
    let workspace = resolve_bind_source(
        manifest_dir,
        manifest.runtime.filesystem.workspace.path.as_str(),
    );
    let tmp = manifest.runtime.filesystem.tmp_size.to_compose_unit();
    let routes = preset::inject_routes(manifest);
    let has_external = preset::needs_external_network(manifest);

    let mut used_targets: HashMap<String, usize> = HashMap::new();
    let mut mounts = String::new();
    for mount in &manifest.runtime.filesystem.mounts {
        let mode = match mount.mode {
            crate::manifest::model::MountMode::ReadOnly => "ro",
            crate::manifest::model::MountMode::ReadWrite => "rw",
        };
        let target = unique_mount_target(mount.path.as_str(), &mut used_targets);
        let source = resolve_bind_source(manifest_dir, mount.path.as_str());
        let _ = write!(
            mounts,
            "      - type: bind\n        source: {source}\n        target: /mnt/{target}\n        read_only: {}\n",
            mode == "ro"
        );
    }

    if routes.iter().any(|route| route.codex) {
        let _ = write!(
            mounts,
            "      - type: bind\n        source: ./codex-home/config.toml\n        target: {home}/config.toml\n        read_only: true\n",
            home = preset::CODEX_HOME,
        );
    }

    let agent_env_extras = agent_environment(manifest, &routes);
    let proxy_environment = egress_proxy_environment(&routes);
    let filter = &manifest.runtime.network.dns_filter;
    let agent_depends = if filter.enabled {
        "    depends_on:\n      - egress-proxy\n      - dns-filter\n"
    } else {
        "    depends_on:\n      - egress-proxy\n"
    };
    let proxy_depends = if filter.enabled {
        "    depends_on:\n      - dns-filter\n"
    } else {
        ""
    };
    let dns_filter_service = dns_filter_service(name, filter, has_external);
    let proxy_networks = proxy_network_attachments(filter, has_external);
    let networks_block = networks_block(filter, has_external);

    format!(
        "{header}\
services:
  agent:
    image: {image}
    container_name: kekkai-{name}-agent
    user: \"65532:65532\"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    cpus: \"{cpu}\"
    mem_limit: {memory}
    networks:
      - internal
    volumes:
      - type: bind
        source: {workspace}
        target: /workspace
      - type: tmpfs
        target: /tmp
        tmpfs:
          size: {tmp}
{mounts}{agent_depends}    environment:
      HTTPS_PROXY: http://egress-proxy:10000
      HTTP_PROXY: http://egress-proxy:10000
      NO_PROXY: localhost,127.0.0.1
{agent_env_extras}{dns_filter_service}
  egress-proxy:
    image: envoyproxy/envoy:v1.40.2
    container_name: kekkai-{name}-egress
    user: \"65532:65532\"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    networks:
{proxy_networks}{proxy_depends}    volumes:
      - type: bind
        source: ./egress-proxy.yaml
        target: /etc/envoy/envoy.yaml
        read_only: true
    command: [\"envoy\", \"-c\", \"/etc/envoy/envoy.yaml\"]
{proxy_environment}
{networks_block}"
    )
}

fn proxy_network_attachments(filter: &DnsFilter, has_external: bool) -> String {
    if !filter.enabled {
        return if has_external {
            "      - internal\n      - external\n".to_owned()
        } else {
            "      - internal\n".to_owned()
        };
    }
    let proxy_address = filter.proxy_address;
    let mut out = format!("      internal:\n        ipv4_address: {proxy_address}\n");
    if has_external {
        out.push_str("      external: {}\n");
    }
    out
}

fn dns_filter_service(name: &str, filter: &DnsFilter, has_external: bool) -> String {
    if !filter.enabled {
        return String::new();
    }
    let tag = unbound::image_tag(filter);
    let unbound_address = filter.unbound_address;
    let mut networks =
        format!("    networks:\n      internal:\n        ipv4_address: {unbound_address}\n");
    if has_external {
        networks.push_str("      external: {}\n");
    }
    format!(
        "  dns-filter:\n    build:\n      context: ./dns-filter\n    image: kekkai-dns-filter:{tag}\n    container_name: kekkai-{name}-dns\n    user: \"65532:65532\"\n    read_only: true\n    security_opt:\n      - no-new-privileges:true\n    cap_drop:\n      - ALL\n    restart: on-failure\n{networks}    tmpfs:\n      - /tmp\n    volumes:\n      - type: bind\n        source: ./unbound.conf\n        target: /etc/unbound/unbound.conf\n        read_only: true\n    command: [\"/usr/sbin/unbound\", \"-d\", \"-c\", \"/etc/unbound/unbound.conf\"]\n"
    )
}

fn networks_block(filter: &DnsFilter, has_external: bool) -> String {
    let internal = if filter.enabled {
        let subnet = filter.subnet;
        let gateway = subnet.gateway();
        format!(
            "  internal:\n    driver: bridge\n    internal: true\n    ipam:\n      config:\n        - subnet: {subnet}\n          gateway: {gateway}\n"
        )
    } else {
        "  internal:\n    driver: bridge\n    internal: true\n".to_owned()
    };
    let external = if has_external {
        "  external:\n    driver: bridge\n"
    } else {
        ""
    };
    format!("networks:\n{internal}{external}")
}

/// Resolves a bind mount source against the manifest directory as an absolute path.
fn resolve_bind_source(manifest_dir: &Path, declared: &str) -> String {
    let path = Path::new(declared);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        manifest_dir.join(path)
    };
    normalize_path(&joined).display().to_string()
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn agent_environment(manifest: &Manifest<Draft>, routes: &[InjectRoute]) -> String {
    format!(
        "{}{}{}",
        agent_credential_environment(manifest),
        inject_agent_environment(routes),
        observability_environment(manifest)
    )
}

fn inject_agent_environment(routes: &[InjectRoute]) -> String {
    let mut out = String::new();
    let mut wrote_codex_home = false;
    for route in routes {
        if let (Some(name), Some(url)) = (&route.base_url_env, &route.base_url) {
            let _ = writeln!(out, "      {name}: {url}");
        }
        let _ = writeln!(
            out,
            "      {}: {}",
            route.placeholder_env,
            preset::PLACEHOLDER
        );
        if route.codex && !wrote_codex_home {
            wrote_codex_home = true;
            let _ = writeln!(out, "      CODEX_HOME: {}", preset::CODEX_HOME);
        }
    }
    out
}

fn observability_environment(manifest: &Manifest<Draft>) -> String {
    use crate::manifest::model::TraceFormat;
    let Some(obs) = &manifest.observability else {
        return String::new();
    };
    if obs.traces.format != TraceFormat::Otel {
        return String::new();
    }
    let mut out = format!("      OTEL_SERVICE_NAME: {}\n", manifest.metadata.name);
    if let Some(endpoint) = &obs.traces.endpoint {
        let value = compose_endpoint_value(endpoint.as_str());
        let _ = writeln!(
            out,
            "      OTEL_EXPORTER_OTLP_ENDPOINT: {value}\n      OTEL_EXPORTER_OTLP_TRACES_ENDPOINT: {value}"
        );
    }
    out
}

/// Turns `${env:NAME}` into a Compose interpolation. Literal URLs are copied.
/// Credential values are not accepted here; this is an endpoint declaration.
fn compose_endpoint_value(endpoint: &str) -> String {
    if let Some(name) = endpoint
        .strip_prefix("${env:")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        format!("${{{name}}}")
    } else {
        endpoint.to_owned()
    }
}

fn agent_credential_environment(manifest: &Manifest<Draft>) -> String {
    let mut out = String::new();
    for cred in &manifest.credentials {
        if cred.inject != Inject::Env {
            continue;
        }
        let CredentialSource::Env { var } = &cred.source else {
            continue;
        };
        let _ = writeln!(out, "      {}: ${{{}}}", var.as_str(), var.as_str());
    }
    out
}

fn egress_proxy_environment(routes: &[InjectRoute]) -> String {
    let mut bindings = Vec::new();
    for route in routes {
        bindings.push(format!(
            "      {}: ${{{}}}\n",
            route.kekkai_env, route.source_env
        ));
    }
    if bindings.is_empty() {
        String::new()
    } else {
        let mut out = String::from("    environment:\n");
        for line in bindings {
            out.push_str(&line);
        }
        out
    }
}

fn unique_mount_target(path: &str, used: &mut HashMap<String, usize>) -> String {
    let base = sanitize_name(path);
    let count = used.entry(base.clone()).or_insert(0);
    *count = count.saturating_add(1);
    if *count == 1 {
        base
    } else {
        format!("{base}-{count}")
    }
}

fn sanitize_name(path: &str) -> String {
    let trimmed = path
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/');
    let mut out = String::new();
    let mut last_dash = false;
    for c in trimmed.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let out = out.trim_matches('-').to_owned();
    if out.is_empty() {
        "mount".to_owned()
    } else {
        out
    }
}

/// True when the egress-proxy service publishes a host port.
///
/// The inject listener (10001) must stay on the internal network. A `ports`
/// key under `egress-proxy` is the regression this catches.
#[must_use]
pub fn proxy_publishes_host_port(compose: &str) -> bool {
    let mut in_proxy = false;
    for line in compose.lines() {
        if line == "  egress-proxy:" {
            in_proxy = true;
            continue;
        }
        if in_proxy && line.starts_with("  ") && !line.starts_with("   ") && !line.is_empty() {
            break;
        }
        if in_proxy && line.trim_start().starts_with("ports:") {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod sanitize_tests {
    use super::{sanitize_name, unique_mount_target};
    use std::collections::HashMap;

    #[test]
    fn sanitize_strips_dot_slash_and_collapses_dashes() {
        assert_eq!(sanitize_name("./docs"), "docs");
        assert_eq!(sanitize_name("./a/b"), "a-b");
        assert_eq!(sanitize_name("./a-b"), "a-b");
    }

    #[test]
    fn unique_targets_disambiguate_collisions() {
        let mut used = HashMap::new();
        assert_eq!(unique_mount_target("./a/b", &mut used), "a-b");
        assert_eq!(unique_mount_target("./a-b", &mut used), "a-b-2");
    }
}
