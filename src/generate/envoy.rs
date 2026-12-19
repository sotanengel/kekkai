//! Envoy bootstrap for the split egress proxy.
//!
//! Port 10000 terminates CONNECT and forwards raw TCP to declared
//! `host:port` pairs. Port 10001 is an internal reverse proxy: it discards
//! the caller's credential headers and writes the value from the proxy
//! process environment. Credential values are not embedded.
//!
//! CONNECT termination follows Envoy 1.40
//! `configs/terminate_http1_connect.yaml`: listener `upgrade_configs` enables
//! CONNECT, and the route `connect_config` ends it instead of proxying the
//! CONNECT request upstream. That path is raw TCP, so it does not run the
//! inject listener's upstream HTTP filter.
//! <https://www.envoyproxy.io/docs/envoy/v1.40.2/intro/arch_overview/http/upgrades>
//!
//! Inject clusters deny special-purpose answers with the upstream RBAC
//! filter, which runs after host selection and before the upstream
//! connection.
//! <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/upstream_rbac_filter>

use std::fmt::Write as _;

use crate::manifest::model::{Draft, Manifest};

use super::preset::{self, InjectRoute};
use super::special_purpose::{DNS_FILTER_PORT, SPECIAL_PURPOSE_PREFIXES};

/// Shown in every generated Envoy file. CONNECT is not covered by upstream RBAC.
const DNS_GAP_COMMENT: &str = "\
# DNS filter: CONNECT and inject clusters resolve only through Unbound. private-address removes loopback, private, link-local, metadata, CGNAT, multicast, broadcast, and IPv4-mapped answers before connect. IPv6 special-purpose addresses are unused because dns_lookup_family is V4_ONLY. Agent queries of arbitrary names are not forwarded: access-control allows only the egress-proxy address /32, and neither the agent nor egress-proxy sets compose dns. Port 5353 stays above 1024 so CAP_NET_BIND_SERVICE is not added. Still unsupported: an allowlisted name that resolves to a public address an attacker controls; a literal private IP that bypasses the proxy; a 503 that cannot be told apart from an upstream failure. Happy Eyeballs cannot add a special-purpose address Unbound already removed. Envoy 1.40.2 still skips upstream RBAC on an extra Happy Eyeballs address outside this range (https://github.com/envoyproxy/envoy/issues/48779). An agent lookup that does not go through the proxy depends on an internal-only network and Docker Engine 25.0.5 or newer not forwarding embedded DNS (CVE-2024-29018); older engines can still send that query out.\n";

pub(super) fn render(manifest: &Manifest<Draft>, header: &str) -> String {
    let routes = preset::inject_routes(manifest);
    let dns = logical_dns(manifest);
    let mut clusters = String::new();
    let connect = connect_listener(manifest, &dns, &mut clusters);
    let inject = inject_listener(&routes, &dns, &mut clusters);
    if clusters.is_empty() {
        clusters.push_str("  []\n");
    }
    format!(
        "{header}\
{DNS_GAP_COMMENT}\
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901
static_resources:
  listeners:
{connect}{inject}  clusters:
{clusters}"
    )
}

fn connect_listener(manifest: &Manifest<Draft>, dns: &str, clusters: &mut String) -> String {
    let mut routes = String::new();
    for (index, egress) in manifest.runtime.network.egress.iter().enumerate() {
        let host = egress.host.text().as_str();
        let port = egress.port.get();
        let cluster = format!("connect_{index}");
        let _ = write!(
            clusters,
            "  - name: {cluster}
    connect_timeout: 5s
{dns}    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: {cluster}
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address:
                    address: {host}
                    port_value: {port}
"
        );
        let _ = write!(
            routes,
            "                        - match:
                            connect_matcher: {{}}
                            headers:
                              - name: \":authority\"
                                string_match:
                                  exact: \"{host}:{port}\"
                          route:
                            cluster: {cluster}
                            timeout: 0s
                            upgrade_configs:
                              - upgrade_type: CONNECT
                                connect_config: {{}}
"
        );
    }
    let deny = if manifest.runtime.network.egress.is_empty() {
        "kekkai: no egress hosts declared"
    } else {
        "kekkai: host not in egress allow list"
    };
    let _ = write!(
        routes,
        "                        - match:
                            connect_matcher: {{}}
                          direct_response:
                            status: 403
                            body:
                              inline_string: \"{deny}\"
                        - match:
                            prefix: \"/\"
                          direct_response:
                            status: 403
                            body:
                              inline_string: \"{deny}\"
"
    );
    format!(
        "    - name: connect
      address:
        socket_address:
          address: 0.0.0.0
          port_value: {port}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: kekkai_connect
                codec_type: AUTO
                upgrade_configs:
                  - upgrade_type: CONNECT
                route_config:
                  name: connect_route
                  virtual_hosts:
                    - name: connect
                      domains: [\"*\"]
                      routes:
{routes}                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
",
        port = preset::CONNECT_PORT,
    )
}

fn inject_listener(routes: &[InjectRoute], dns: &str, clusters: &mut String) -> String {
    if routes.is_empty() {
        return String::new();
    }
    let options = inject_upstream_options();
    let mut route_yaml = String::new();
    for (index, route) in routes.iter().enumerate() {
        let cluster = format!("inject_{index}");
        push_inject_cluster(clusters, &cluster, &options, route, dns);
        let mut remove = String::new();
        for header in &route.remove_headers {
            let _ = writeln!(remove, "                            - {header}");
        }
        let _ = write!(
            route_yaml,
            "                        - match:
                            prefix: \"{prefix}/\"
                          route:
                            cluster: {cluster}
                            timeout: 0s
                            prefix_rewrite: \"/\"
                            host_rewrite_literal: {host}
                          request_headers_to_remove:
{remove}                          request_headers_to_add:
                            - header:
                                key: {header}
                                value: \"{value}\"
                              append_action: OVERWRITE_IF_EXISTS_OR_ADD
",
            prefix = route.path_prefix,
            host = route.upstream_host,
            header = route.header,
            value = route.header_value,
        );
    }
    let _ = write!(
        route_yaml,
        "                        - match:
                            prefix: \"/\"
                          direct_response:
                            status: 404
                            body:
                              inline_string: \"kekkai: unknown inject route\"
"
    );
    format!(
        "    - name: inject
      address:
        socket_address:
          address: 0.0.0.0
          port_value: {port}
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: kekkai_inject
                codec_type: AUTO
                stream_idle_timeout: 0s
                route_config:
                  name: inject_route
                  virtual_hosts:
                    - name: inject
                      domains: [\"*\"]
                      routes:
{route_yaml}                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
",
        port = preset::INJECT_PORT,
    )
}

fn push_inject_cluster(
    clusters: &mut String,
    cluster: &str,
    options: &str,
    route: &InjectRoute,
    dns: &str,
) {
    let _ = write!(
        clusters,
        "  - name: {cluster}
    connect_timeout: 5s
{dns}    lb_policy: ROUND_ROBIN
{options}    transport_socket:
      name: envoy.transport_sockets.tls
      typed_config:
        \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
        sni: {host}
        common_tls_context:
          validation_context:
            trusted_ca:
              filename: {ca}
    load_assignment:
      cluster_name: {cluster}
      endpoints:
        - lb_endpoints:
            - endpoint:
                address:
                  socket_address:
                    address: {host}
                    port_value: {upstream_port}
",
        host = route.upstream_host,
        ca = preset::UPSTREAM_CA,
        upstream_port = route.upstream_port,
    );
}

/// c-ares pointed only at Unbound. IPv6 answers are not used (`V4_ONLY`).
///
/// <https://www.envoyproxy.io/docs/envoy/v1.40.2/api-v3/extensions/network/dns_resolver/cares/v3/cares_dns_resolver.proto>
fn logical_dns(manifest: &Manifest<Draft>) -> String {
    let mut out = String::from("    type: LOGICAL_DNS\n    dns_lookup_family: V4_ONLY\n");
    if !manifest.runtime.network.dns_filter.enabled {
        return out;
    }
    let address = manifest.runtime.network.dns_filter.unbound_address;
    let _ = write!(
        out,
        "    typed_dns_resolver_config:\n      name: envoy.network.dns_resolver.cares\n      typed_config:\n        \"@type\": type.googleapis.com/envoy.extensions.network.dns_resolver.cares.v3.CaresDnsResolverConfig\n        resolvers:\n          - socket_address:\n              address: {address}\n              port_value: {DNS_FILTER_PORT}\n        use_resolvers_as_fallback: false\n"
    );
    out
}

/// Upstream HTTP options for an inject cluster. Official shape:
/// <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/upstream_rbac_filter>
fn inject_upstream_options() -> String {
    let mut permissions = String::new();
    for (prefix, len) in SPECIAL_PURPOSE_PREFIXES {
        let _ = write!(
            permissions,
            "                      - matcher:
                          name: envoy.rbac.matchers.upstream_ip_port
                          typed_config:
                            \"@type\": type.googleapis.com/envoy.extensions.rbac.matchers.upstream_ip_port.v3.UpstreamIpPortMatcher
                            upstream_ip:
                              address_prefix: \"{prefix}\"
                              prefix_len: {len}
"
        );
    }
    format!(
        "    typed_extension_protocol_options:
      envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
        \"@type\": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
        explicit_http_config:
          http_protocol_options: {{}}
        http_filters:
          - name: envoy.filters.http.upstream_rbac
            typed_config:
              \"@type\": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC
              rules:
                action: DENY
                policies:
                  deny-special-purpose:
                    permissions:
{permissions}                    principals:
                      - any: true
          - name: envoy.filters.http.upstream_codec
            typed_config:
              \"@type\": type.googleapis.com/envoy.extensions.filters.http.upstream_codec.v3.UpstreamCodec
"
    )
}
