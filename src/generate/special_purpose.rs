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

/// Unbound listen port. Above 1024 so `CAP_NET_BIND_SERVICE` is not required.
///
/// The subnet and the two fixed addresses are declaration fields. Their
/// defaults live on [`crate::manifest::model::DnsFilter::pinned_default`].
pub(crate) const DNS_FILTER_PORT: u16 = 5353;

/// Docker's embedded DNS. Unbound forwards here instead of walking the root.
///
/// <https://docs.docker.com/engine/network/#dns-services>
pub(crate) const UPSTREAM_RESOLVER: &str = "127.0.0.11";
