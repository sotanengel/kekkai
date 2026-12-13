//! `docker-compose.yaml` generation.

use std::fmt::Write as _;

use crate::manifest::model::{Draft, Manifest};

pub(super) fn render(manifest: &Manifest<Draft>, header: &str) -> String {
    let name = manifest.metadata.name.as_str();
    let image = manifest.runtime.image.text();
    let cpu = manifest.runtime.resources.cpu.to_string();
    let memory = manifest.runtime.resources.memory.to_string();
    let workspace = manifest.runtime.filesystem.workspace.path.as_str();
    let tmp = manifest.runtime.filesystem.tmp_size.to_string();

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
      - internal
    volumes:
      - type: bind
        source: ./egress-proxy.yaml
        target: /etc/envoy/envoy.yaml
        read_only: true
    command: [\"envoy\", \"-c\", \"/etc/envoy/envoy.yaml\"]

networks:
  internal:
    driver: bridge
    internal: true
"
    )
}

fn sanitize_name(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}
