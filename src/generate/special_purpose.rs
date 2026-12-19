//! Special-purpose prefixes shared by inject upstream RBAC and Unbound.
//!
//! Both generators read [`SPECIAL_PURPOSE_PREFIXES`]. A prefix added to only
//! one of them would be a hole, so the list lives here and nowhere else.

/// Address and prefix length. Unbound writes `{address}/{length}`.
pub(crate) const SPECIAL_PURPOSE_PREFIXES: &[(&str, u32)] = &[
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
    ("::ffff:0:0", 96),
];

/// Address of the generated Unbound container on the internal network.
///
/// This is inside `172.16.0.0/12`, which is refused as a connection
/// destination. It is the resolver's own address, not an answer Unbound
/// returns.
pub(crate) const DNS_FILTER_ADDRESS: &str = "172.31.210.53";

/// Unbound listen port. Above 1024 so `CAP_NET_BIND_SERVICE` is not required.
pub(crate) const DNS_FILTER_PORT: u16 = 5353;

/// Subnet that contains [`DNS_FILTER_ADDRESS`].
pub(crate) const DNS_FILTER_SUBNET: &str = "172.31.210.0/24";

/// Gateway Docker reserves on [`DNS_FILTER_SUBNET`].
pub(crate) const DNS_FILTER_GATEWAY: &str = "172.31.210.1";

/// Docker's embedded DNS. Unbound forwards here instead of walking the root.
///
/// <https://docs.docker.com/engine/network/#dns-services>
pub(crate) const UPSTREAM_RESOLVER: &str = "127.0.0.11";
