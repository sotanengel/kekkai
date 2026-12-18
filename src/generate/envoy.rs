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

/// Shown in every generated Envoy file. CONNECT is not covered by upstream RBAC.
const DNS_GAP_COMMENT: &str = "\
# DNS gap: CONNECT passthrough does not check the resolved address, so an allowlisted hostname that resolves to a loopback, private, link-local, metadata, CGNAT, multicast, or broadcast address is still connected. The inject listener denies those addresses on the selected upstream address before connecting. Envoy 1.40.2 does not apply that deny to an additional Happy Eyeballs address (https://github.com/envoyproxy/envoy/issues/48779).\n";

/// Prefixes refused on the inject path. CGNAT is included because
/// `100.100.100.200` is inside `100.64.0.0/10`.
const DENY_PREFIXES: &[(&str, u32)] = &[
    ("0.0.0.0", 8),
    ("10.0.0.0", 8),
    ("100.64.0.0", 10),
    ("127.0.0.0", 8),
    ("169.254.0.0", 16),
    ("172.16.0.0", 12),
    ("192.168.0.0", 16),
    ("224.0.0.0", 4),
    ("255.255.255.255", 32),
    ("::", 128),
    ("::1", 128),
    ("fc00::", 7),
    ("fe80::", 10),
    ("ff00::", 8),
];

pub(super) fn render(manifest: &Manifest<Draft>, header: &str) -> String {
    let routes = preset::inject_routes(manifest);
    let mut clusters = String::new();
    let connect = connect_listener(manifest, &mut clusters);
    let inject = inject_listener(&routes, &mut clusters);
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

fn connect_listener(manifest: &Manifest<Draft>, clusters: &mut String) -> String {
    let mut routes = String::new();
    for (index, egress) in manifest.runtime.network.egress.iter().enumerate() {
        let host = egress.host.text().as_str();
        let port = egress.port.get();
        let cluster = format!("connect_{index}");
        let _ = write!(
            clusters,
            "  - name: {cluster}
    connect_timeout: 5s
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    lb_policy: ROUND_ROBIN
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

fn inject_listener(routes: &[InjectRoute], clusters: &mut String) -> String {
    if routes.is_empty() {
        return String::new();
    }
    let options = inject_upstream_options();
    let mut route_yaml = String::new();
    for (index, route) in routes.iter().enumerate() {
        let cluster = format!("inject_{index}");
        push_inject_cluster(clusters, &cluster, &options, route);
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

fn push_inject_cluster(clusters: &mut String, cluster: &str, options: &str, route: &InjectRoute) {
    let _ = write!(
        clusters,
        "  - name: {cluster}
    connect_timeout: 5s
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    lb_policy: ROUND_ROBIN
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

/// Upstream HTTP options for an inject cluster. Official shape:
/// <https://www.envoyproxy.io/docs/envoy/v1.40.2/configuration/http/http_filters/upstream_rbac_filter>
fn inject_upstream_options() -> String {
    let mut permissions = String::new();
    for (prefix, len) in DENY_PREFIXES {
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
