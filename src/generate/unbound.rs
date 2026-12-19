//! Unbound config and image for the CONNECT DNS filter.
//!
//! `private-address` removes A, AAAA, SVCB, and HTTPS hints that fall in
//! [`super::special_purpose::SPECIAL_PURPOSE_PREFIXES`] before Envoy sees
//! them. SVCB and HTTPS elision shipped in Unbound 1.25.0, so the image is
//! Debian trixie (`unbound 1.26.3`) rather than bookworm 1.17.1.
//!
//! <https://unbound.docs.nlnetlabs.nl/en/latest/manpages/unbound.conf.html>
//! <https://packages.debian.org/trixie/unbound>
//! <https://nlnetlabs.nl/news/2026/Apr/29/unbound-1.25.0-released/>

use std::fmt::Write as _;

use crate::manifest::model::{DnsFilter, Draft, Manifest};

use super::special_purpose::{DNS_FILTER_PORT, SPECIAL_PURPOSE_PREFIXES, UPSTREAM_RESOLVER};

/// Index digest of `debian:trixie-slim` fetched from the Docker registry.
/// Bookworm's Unbound does not elide SVCB/HTTPS private hints.
const BASE_IMAGE: &str =
    "debian:trixie-slim@sha256:353279db7fe205451ab3aaf24621c31ce51c344b72fc8a1e9e8003dc03833747";

/// `unbound.conf` when the filter is enabled.
pub(super) fn conf(manifest: &Manifest<Draft>, header: &str) -> Option<String> {
    let filter = &manifest.runtime.network.dns_filter;
    if !filter.enabled {
        return None;
    }
    let mut prefixes = String::new();
    for (address, length) in SPECIAL_PURPOSE_PREFIXES {
        let _ = writeln!(prefixes, "    private-address: {address}/{length}");
    }
    let listen = filter.unbound_address;
    let client = filter.proxy_address;
    Some(format!(
        "{header}\
server:
    verbosity: 1
    interface: {listen}
    port: {DNS_FILTER_PORT}
    do-daemonize: no
    do-ip4: yes
    do-ip6: yes
    prefer-ip4: yes
    username: \"\"
    chroot: \"\"
    directory: \"/tmp\"
    pidfile: \"/tmp/unbound.pid\"
    use-syslog: no
    logfile: \"\"
    num-threads: 1
    module-config: \"iterator\"
    do-not-query-localhost: no
    access-control: {client}/32 allow
    access-control: 127.0.0.0/8 refuse
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse
    hide-identity: yes
    hide-version: yes
{prefixes}
forward-zone:
    name: \".\"
    forward-addr: {UPSTREAM_RESOLVER}
    forward-first: no
"
    ))
}

/// Dockerfile that installs one pinned Unbound package. `None` when the
/// filter is off, so a disabled declaration does not ship the image.
pub(super) fn dockerfile(manifest: &Manifest<Draft>, header: &str) -> Option<String> {
    let filter = &manifest.runtime.network.dns_filter;
    if !filter.enabled {
        return None;
    }
    let version = &filter.unbound_package;
    Some(format!(
        "{header}\
# Base: {BASE_IMAGE}
# Package: unbound={version}
# https://packages.debian.org/trixie/unbound
FROM {BASE_IMAGE}
ENV DEBIAN_FRONTEND=noninteractive
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends 'unbound={version}' \
    && rm -rf /var/lib/apt/lists/* \
    && if ! id -u 65532 >/dev/null 2>&1; then useradd --uid 65532 --user-group --no-create-home --shell /usr/sbin/nologin kekkai; fi
"
    ))
}

/// Compose image tag. Docker tags cannot contain `+`, which Debian versions do.
pub(super) fn image_tag(filter: &DnsFilter) -> String {
    filter
        .unbound_package
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect()
}
