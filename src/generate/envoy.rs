//! Envoy bootstrap for the egress proxy.
//!
//! Credential values are not embedded. For `inject: egress-proxy`, the
//! filter references an environment variable named after the credential;
//! apply must inject that env into the Envoy process only (never the agent).

use std::fmt::Write as _;

use crate::manifest::model::{Draft, Inject, Manifest, Purpose};

pub(super) fn render(manifest: &Manifest<Draft>, header: &str) -> String {
    let mut clusters = String::new();
    let mut routes = String::new();
    for (i, egress) in manifest.runtime.network.egress.iter().enumerate() {
        let host = egress.host.text().as_str();
        let port = egress.port.get();
        let cluster = format!("egress_{i}");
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
        let header_ops = credential_headers(manifest, &egress.purpose);
        let _ = write!(
            routes,
            "                        - match:
                            prefix: \"/\"
                            headers:
                              - name: \":authority\"
                                string_match:
                                  exact: \"{host}\"
                          route:
                            cluster: {cluster}
{header_ops}"
        );
    }

    if clusters.is_empty() {
        clusters.push_str("  []\n");
    }
    if routes.is_empty() {
        routes.push_str(
            "                        - match:
                            prefix: \"/\"
                          direct_response:
                            status: 403
                            body:
                              inline_string: \"kekkai: no egress hosts declared\"
",
        );
    } else {
        routes.push_str(
            "                        - match:
                            prefix: \"/\"
                          direct_response:
                            status: 403
                            body:
                              inline_string: \"kekkai: host not in egress allow list\"
",
        );
    }

    format!(
        "{header}\
admin:
  address:
    socket_address:
      address: 127.0.0.1
      port_value: 9901
static_resources:
  listeners:
    - name: egress
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 10000
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: kekkai_egress
                codec_type: AUTO
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: egress
                      domains: [\"*\"]
                      routes:
{routes}                http_filters:
                  - name: envoy.filters.http.router
                    typed_config:
                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
{clusters}"
    )
}

fn credential_headers(manifest: &Manifest<Draft>, purpose: &Purpose) -> String {
    let mut out = String::new();
    for cred in &manifest.credentials {
        if cred.inject != Inject::EgressProxy {
            continue;
        }
        let applies = match purpose {
            Purpose::ModelApi => cred.scope.0 == "model-api" || cred.scope.0.contains("model"),
            Purpose::Tool(name) => {
                // Tool-scoped credentials are attached when the egress purpose names that tool.
                manifest
                    .tools
                    .iter()
                    .any(|t| &t.name == name && t.credentials.iter().any(|c| c == &cred.name))
            }
        };
        if !applies {
            continue;
        }
        // Reference only: value comes from Envoy process env `KEKKAI_CRED_<NAME>`.
        let env_name = format!(
            "KEKKAI_CRED_{}",
            cred.name.as_str().replace('-', "_").to_ascii_uppercase()
        );
        let _ = write!(
            out,
            "                          request_headers_to_add:
                            - header:
                                key: Authorization
                                value: \"Bearer %ENVIRONMENT({env_name})%\"
                              append_action: OVERWRITE_IF_EXISTS_OR_ADD
"
        );
    }
    out
}
