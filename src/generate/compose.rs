//! `docker-compose.yaml` generation.

use std::fmt::Write as _;

use crate::manifest::model::{CredentialSource, Draft, Inject, Manifest};

pub(super) fn render(manifest: &Manifest<Draft>, header: &str) -> String {
    let name = manifest.metadata.name.as_str();
    let image = manifest.runtime.image.text();
    let cpu = manifest.runtime.resources.cpu.to_string();
    let memory = manifest.runtime.resources.memory.to_string();
    let workspace = manifest.runtime.filesystem.workspace.path.as_str();
    let tmp = manifest.runtime.filesystem.tmp_size.to_string();
    let has_egress = !manifest.runtime.network.egress.is_empty();

    let mut mounts = String::new();
    for mount in &manifest.runtime.filesystem.mounts {
        let mode = match mount.mode {
            crate::manifest::model::MountMode::ReadOnly => "ro",
            crate::manifest::model::MountMode::ReadWrite => "rw",
        };
        let _ = write!(
            mounts,
            "      - type: bind\n        source: {}\n        target: /mnt/{}\n        read_only: {}\n",
            mount.path.as_str(),
            sanitize_name(mount.path.as_str()),
            mode == "ro"
        );
    }

    let proxy_networks = if has_egress {
        "      - internal\n      - external\n"
    } else {
        "      - internal\n"
    };

    let proxy_environment = egress_proxy_environment(manifest);
    let networks_block = if has_egress {
        "networks:
  internal:
    driver: bridge
    internal: true
  external:
    driver: bridge
"
    } else {
        "networks:
  internal:
    driver: bridge
    internal: true
"
    };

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
{mounts}    depends_on:
      - egress-proxy
    environment:
      HTTPS_PROXY: http://egress-proxy:10000
      HTTP_PROXY: http://egress-proxy:10000
      NO_PROXY: localhost,127.0.0.1

  egress-proxy:
    image: envoyproxy/envoy:v1.31.5
    container_name: kekkai-{name}-egress
    user: \"65532:65532\"
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    networks:
{proxy_networks}    volumes:
      - type: bind
        source: ./egress-proxy.yaml
        target: /etc/envoy/envoy.yaml
        read_only: true
    command: [\"envoy\", \"-c\", \"/etc/envoy/envoy.yaml\"]
{proxy_environment}
{networks_block}"
    )
}

fn egress_proxy_environment(manifest: &Manifest<Draft>) -> String {
    let mut bindings = Vec::new();
    for cred in &manifest.credentials {
        if cred.inject != Inject::EgressProxy {
            continue;
        }
        let CredentialSource::Env { var } = &cred.source else {
            continue;
        };
        let kekkai_name = format!(
            "KEKKAI_CRED_{}",
            cred.name.as_str().replace('-', "_").to_ascii_uppercase()
        );
        bindings.push(format!("      {kekkai_name}: ${{{}}}\n", var.as_str()));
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

fn sanitize_name(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}
