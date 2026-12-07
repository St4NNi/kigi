//! IP classification and scope enforcement for every outbound target.
//!
//! IPv4-mapped (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4
//! (`2002::/16`) addresses are unwrapped and judged by their IPv4 address.
//! Link-local, cloud metadata, multicast, unspecified, broadcast,
//! documentation, benchmarking and reserved ranges are blocked in every scope.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use url::{Host, Url};

use super::NetError;

/// Where an outbound target may live.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkScope {
    /// `127.0.0.0/8` and `::1` only.
    #[default]
    Loopback,
    /// RFC 1918, CGNAT `100.64.0.0/10`, ULA `fc00::/7` and loopback.
    Private,
    /// Globally routable unicast addresses only.
    Public,
}

impl NetworkScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::Public => "public",
        }
    }

    pub fn allows(self, class: IpClass) -> bool {
        match self {
            Self::Loopback => class == IpClass::Loopback,
            Self::Private => matches!(
                class,
                IpClass::Loopback | IpClass::Private | IpClass::SharedCgnat | IpClass::UniqueLocal
            ),
            Self::Public => class == IpClass::Global,
        }
    }
}

impl FromStr for NetworkScope {
    type Err = NetError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "loopback" => Ok(Self::Loopback),
            "private" => Ok(Self::Private),
            "public" => Ok(Self::Public),
            other => Err(NetError::InvalidUrl(format!(
                "unknown network scope {other:?}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Loopback,
    Private,
    SharedCgnat,
    UniqueLocal,
    LinkLocal,
    Metadata,
    Multicast,
    Unspecified,
    Broadcast,
    Documentation,
    Benchmark,
    Reserved,
    Global,
}

impl IpClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::SharedCgnat => "shared (CGNAT)",
            Self::UniqueLocal => "unique local",
            Self::LinkLocal => "link-local",
            Self::Metadata => "cloud metadata",
            Self::Multicast => "multicast",
            Self::Unspecified => "unspecified",
            Self::Broadcast => "broadcast",
            Self::Documentation => "documentation",
            Self::Benchmark => "benchmarking",
            Self::Reserved => "reserved",
            Self::Global => "global",
        }
    }
}

/// Known metadata endpoints outside the link-local range.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
];
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

pub fn classify_v4(ip: Ipv4Addr) -> IpClass {
    if METADATA_V4.contains(&ip) {
        return IpClass::Metadata;
    }
    if ip == Ipv4Addr::BROADCAST {
        return IpClass::Broadcast;
    }
    let ranges: &[([u8; 4], u32, IpClass)] = &[
        ([0, 0, 0, 0], 8, IpClass::Unspecified),
        ([10, 0, 0, 0], 8, IpClass::Private),
        ([100, 64, 0, 0], 10, IpClass::SharedCgnat),
        ([127, 0, 0, 0], 8, IpClass::Loopback),
        ([169, 254, 0, 0], 16, IpClass::LinkLocal),
        ([172, 16, 0, 0], 12, IpClass::Private),
        ([192, 0, 0, 0], 24, IpClass::Reserved),
        ([192, 0, 2, 0], 24, IpClass::Documentation),
        ([192, 88, 99, 0], 24, IpClass::Reserved),
        ([192, 168, 0, 0], 16, IpClass::Private),
        ([198, 18, 0, 0], 15, IpClass::Benchmark),
        ([198, 51, 100, 0], 24, IpClass::Documentation),
        ([203, 0, 113, 0], 24, IpClass::Documentation),
        ([224, 0, 0, 0], 4, IpClass::Multicast),
        ([240, 0, 0, 0], 4, IpClass::Reserved),
    ];
    ranges
        .iter()
        .find(|(net, prefix, _)| in_v4(ip, *net, *prefix))
        .map_or(IpClass::Global, |(_, _, class)| *class)
}

pub fn classify_v6(ip: Ipv6Addr) -> IpClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    if ip == Ipv6Addr::UNSPECIFIED {
        return IpClass::Unspecified;
    }
    if ip == Ipv6Addr::LOCALHOST {
        return IpClass::Loopback;
    }
    if ip == METADATA_V6 {
        return IpClass::Metadata;
    }
    let bits = u128::from(ip);
    let embedded_v4 = |shift: u32| Ipv4Addr::from(((bits >> shift) & 0xffff_ffff) as u32);
    let v6 = |a, b| Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0);
    if in_v6(ip, Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96) {
        return classify_v4(embedded_v4(0));
    }
    if in_v6(ip, v6(0x2002, 0), 16) {
        return classify_v4(embedded_v4(80));
    }
    let ranges: &[(Ipv6Addr, u32, IpClass)] = &[
        (Ipv6Addr::UNSPECIFIED, 96, IpClass::Reserved),
        (v6(0x64, 0xff9b), 48, IpClass::Reserved),
        (v6(0x0100, 0), 64, IpClass::Reserved),
        (v6(0x2001, 0x0db8), 32, IpClass::Documentation),
        (v6(0x2001, 0x0002), 48, IpClass::Benchmark),
        (v6(0x2001, 0), 23, IpClass::Reserved),
        (v6(0x3fff, 0), 20, IpClass::Documentation),
        (v6(0x5f00, 0), 16, IpClass::Reserved),
        (v6(0xfc00, 0), 7, IpClass::UniqueLocal),
        (v6(0xfe80, 0), 10, IpClass::LinkLocal),
        (v6(0xfec0, 0), 10, IpClass::Reserved),
        (v6(0xff00, 0), 8, IpClass::Multicast),
    ];
    if let Some((_, _, class)) = ranges
        .iter()
        .find(|(net, prefix, _)| in_v6(ip, *net, *prefix))
    {
        return *class;
    }
    if in_v6(ip, v6(0x2000, 0), 3) {
        IpClass::Global
    } else {
        IpClass::Reserved
    }
}

/// Classifies an address after unwrapping IPv4-mapped IPv6.
pub fn classify_ip(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Canonical form: IPv4-mapped IPv6 becomes IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Checks one address against `scope` and the always-blocked classes.
pub fn validate_ip(ip: IpAddr, scope: NetworkScope) -> Result<(), NetError> {
    let class = classify_ip(ip);
    if scope.allows(class) {
        Ok(())
    } else {
        Err(NetError::Blocked(format!(
            "{} address {} is not allowed in {} scope",
            class.as_str(),
            canonical_ip(ip),
            scope.as_str()
        )))
    }
}

fn is_self(addr: SocketAddr, self_addrs: &[SocketAddr]) -> bool {
    let target = canonical_ip(addr.ip());
    self_addrs.iter().any(|own| {
        if own.port() != addr.port() {
            return false;
        }
        let own_ip = canonical_ip(own.ip());
        own_ip == target || (own_ip.is_unspecified() && classify_ip(target) == IpClass::Loopback)
    })
}

/// Checks a socket address, including Kigi's own listeners.
pub fn validate_socket_addr(
    addr: SocketAddr,
    scope: NetworkScope,
    self_addrs: &[SocketAddr],
) -> Result<(), NetError> {
    validate_ip(addr.ip(), scope)?;
    if is_self(addr, self_addrs) {
        return Err(NetError::Blocked(format!("{addr} is Kigi's own listener")));
    }
    Ok(())
}

/// Static URL checks: scheme, credentials, host; IP-literal hosts are fully
/// validated here, host names are validated at DNS resolution time.
pub fn validate_url(
    url: &Url,
    scope: NetworkScope,
    self_addrs: &[SocketAddr],
) -> Result<(), NetError> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(NetError::InvalidUrl(format!(
            "scheme {:?} is not allowed",
            url.scheme()
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NetError::InvalidUrl(
            "credentials in URLs are not allowed".into(),
        ));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| NetError::InvalidUrl("missing port".into()))?;
    match url.host() {
        None => Err(NetError::InvalidUrl("missing host".into())),
        Some(Host::Ipv4(ip)) => {
            validate_socket_addr(SocketAddr::new(IpAddr::V4(ip), port), scope, self_addrs)
        }
        Some(Host::Ipv6(ip)) => {
            validate_socket_addr(SocketAddr::new(IpAddr::V6(ip), port), scope, self_addrs)
        }
        Some(Host::Domain(name)) => {
            let name = name.trim_end_matches('.').to_ascii_lowercase();
            if name.is_empty() {
                return Err(NetError::InvalidUrl("empty host".into()));
            }
            let local_name = name == "localhost" || name.ends_with(".localhost");
            if local_name && scope == NetworkScope::Public {
                return Err(NetError::Blocked(format!(
                    "{name} is not allowed in public scope"
                )));
            }
            Ok(())
        }
    }
}

/// Scope enforcement bound to Kigi's own listener addresses.
#[derive(Debug, Clone, Default)]
pub struct NetGuard {
    self_addrs: Vec<SocketAddr>,
}

impl NetGuard {
    pub fn new(self_addrs: Vec<SocketAddr>) -> Self {
        Self { self_addrs }
    }

    pub fn self_addrs(&self) -> &[SocketAddr] {
        &self.self_addrs
    }

    pub fn validate_ip(&self, ip: IpAddr, scope: NetworkScope) -> Result<(), NetError> {
        validate_ip(ip, scope)
    }

    pub fn validate_socket_addr(
        &self,
        addr: SocketAddr,
        scope: NetworkScope,
    ) -> Result<(), NetError> {
        validate_socket_addr(addr, scope, &self.self_addrs)
    }

    pub fn validate_url(&self, url: &Url, scope: NetworkScope) -> Result<(), NetError> {
        validate_url(url, scope, &self.self_addrs)
    }

    /// Full pre-flight check: static URL checks, then resolves host names and
    /// requires every resolved address to pass (including the port check).
    pub async fn check_url(&self, url: &Url, scope: NetworkScope) -> Result<(), NetError> {
        self.validate_url(url, scope)?;
        let Some(Host::Domain(name)) = url.host() else {
            return Ok(());
        };
        let port = url
            .port_or_known_default()
            .ok_or_else(|| NetError::InvalidUrl("missing port".into()))?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name, port))
            .await
            .map_err(|e| NetError::Resolve(format!("{name}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(NetError::Resolve(format!("{name}: no addresses")));
        }
        for addr in addrs {
            self.validate_socket_addr(addr, scope)?;
        }
        Ok(())
    }
}

