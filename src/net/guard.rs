//! IP classification and scope enforcement for every outbound target.
//!
//! IPv4-mapped (`::ffff:a.b.c.d`), NAT64 (`64:ff9b::/96`) and 6to4
//! (`2002::/16`) addresses are unwrapped and judged by their IPv4 address.
//! Link-local, cloud metadata, multicast, unspecified, broadcast,
//! documentation, benchmarking and reserved ranges are blocked in every scope.
//! Admin-blocked ranges apply on top of the scope, to the address itself and
//! to every IPv4 address it embeds.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net};
use serde::{Deserialize, Serialize};
use url::{Host, Url};

use super::NetError;
use crate::error::AppError;

/// Most entries an admin-blocked range list may hold.
pub const MAX_BLOCKED_CIDRS: usize = 256;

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

/// [`validate_ip`], then refuses addresses in `blocked_cidrs`. IPv4 addresses
/// carried in IPv4-mapped, NAT64, 6to4 and Teredo addresses are checked too.
pub fn validate_ip_with_cidrs(
    ip: IpAddr,
    scope: NetworkScope,
    blocked_cidrs: &[IpNet],
) -> Result<(), NetError> {
    validate_ip(ip, scope)?;
    let mut candidates = vec![ip];
    if let IpAddr::V6(v6) = ip {
        candidates.extend(embedded_v4(v6).into_iter().map(IpAddr::V4));
    }
    match blocked_cidrs
        .iter()
        .find(|net| candidates.iter().any(|candidate| net.contains(candidate)))
    {
        Some(net) => Err(NetError::Blocked(format!(
            "address {} is in the blocked range {net}",
            canonical_ip(ip)
        ))),
        None => Ok(()),
    }
}

/// IPv4 addresses inside an IPv6 address: IPv4-mapped, NAT64
/// (`64:ff9b::/96`), 6to4 (`2002::/16`) and both Teredo (`2001::/32`) ends.
fn embedded_v4(ip: Ipv6Addr) -> Vec<Ipv4Addr> {
    let bits = u128::from(ip);
    let at = |shift: u32| Ipv4Addr::from(((bits >> shift) & 0xffff_ffff) as u32);
    let v6 = |a, b| Ipv6Addr::new(a, b, 0, 0, 0, 0, 0, 0);
    let mut found: Vec<Ipv4Addr> = ip.to_ipv4_mapped().into_iter().collect();
    if in_v6(ip, v6(0x64, 0xff9b), 96) {
        found.push(at(0));
    }
    if in_v6(ip, v6(0x2002, 0), 16) {
        found.push(at(80));
    }
    if in_v6(ip, v6(0x2001, 0), 32) {
        found.push(at(64));
        found.push(Ipv4Addr::from(!(bits as u32)));
    }
    found
}

/// Parses admin-blocked ranges: CIDR notation (`203.0.113.0/24`,
/// `2001:db8::/32`) or single addresses (as `/32` or `/128`). Host bits are
/// cleared and IPv4-mapped IPv6 ranges become IPv4 ranges.
pub fn parse_blocked_cidrs(entries: &[String]) -> Result<Vec<IpNet>, AppError> {
    if entries.len() > MAX_BLOCKED_CIDRS {
        return Err(AppError::bad_request(format!(
            "at most {MAX_BLOCKED_CIDRS} blocked ranges are allowed"
        )));
    }
    let mut nets: Vec<IpNet> = Vec::with_capacity(entries.len());
    for entry in entries {
        let text = entry.trim();
        let net = IpNet::from_str(text)
            .map(|net| net.trunc())
            .or_else(|_| IpAddr::from_str(text).map(IpNet::from))
            .map_err(|_| AppError::bad_request(format!("invalid IP address or CIDR: {text:?}")))?;
        let net = match net {
            IpNet::V6(v6) if v6.prefix_len() >= 96 => match v6.network().to_ipv4_mapped() {
                Some(v4) => Ipv4Net::new(v4, v6.prefix_len() - 96)
                    .map(IpNet::V4)
                    .unwrap_or(net),
                None => net,
            },
            other => other,
        };
        if !nets.contains(&net) {
            nets.push(net);
        }
    }
    Ok(nets)
}

fn is_self(addr: SocketAddr, self_addrs: &[SocketAddr]) -> bool {
    is_self_with(addr, self_addrs, local_interface_ips)
}

/// A wildcard listener (`0.0.0.0` or `[::]`) also answers on every loopback
/// and local interface address, so those count as Kigi itself on its port.
/// When the interfaces cannot be listed (`None`), every loopback, private,
/// unique local, link-local and CGNAT address on that port counts instead.
fn is_self_with(
    addr: SocketAddr,
    self_addrs: &[SocketAddr],
    local_ips: impl Fn() -> Option<Vec<IpAddr>>,
) -> bool {
    let target = canonical_ip(addr.ip());
    let mut local: Option<Option<Vec<IpAddr>>> = None;
    self_addrs
        .iter()
        .filter(|own| own.port() == addr.port())
        .any(|own| {
            let own_ip = canonical_ip(own.ip());
            if own_ip == target {
                return true;
            }
            own_ip.is_unspecified()
                && (classify_ip(target) == IpClass::Loopback
                    || match local.get_or_insert_with(&local_ips) {
                        Some(ips) => ips.contains(&target),
                        None => matches!(
                            classify_ip(target),
                            IpClass::Private
                                | IpClass::UniqueLocal
                                | IpClass::LinkLocal
                                | IpClass::SharedCgnat
                        ),
                    })
        })
}

/// Addresses assigned to this host's interfaces, or `None` when they cannot
/// be read. Read on demand, because interfaces change while Kigi runs.
#[cfg(target_os = "linux")]
fn local_interface_ips() -> Option<Vec<IpAddr>> {
    let mut ips = parse_fib_trie(&std::fs::read_to_string("/proc/net/fib_trie").ok()?);
    if ips.is_empty() {
        return None;
    }
    // The file is absent only when IPv6 is disabled.
    match std::fs::read_to_string("/proc/net/if_inet6") {
        Ok(text) => ips.extend(parse_if_inet6(&text)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    Some(ips)
}

#[cfg(not(target_os = "linux"))]
fn local_interface_ips() -> Option<Vec<IpAddr>> {
    None
}

/// IPv4 addresses with a `/32 host LOCAL` route in `/proc/net/fib_trie`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_fib_trie(text: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut leaf: Option<Ipv4Addr> = None;
    for line in text.lines().map(str::trim) {
        if let Some(addr) = line.strip_prefix("|-- ") {
            leaf = addr.parse().ok();
        } else if line.starts_with("/32 host LOCAL")
            && let Some(ip) = leaf
            && !ips.contains(&IpAddr::V4(ip))
        {
            ips.push(IpAddr::V4(ip));
        }
    }
    ips
}

/// The first column of `/proc/net/if_inet6`: 32 hex digits per address.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_if_inet6(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|hex| hex.len() == 32)
        .filter_map(|hex| u128::from_str_radix(hex, 16).ok())
        .map(|bits| IpAddr::V6(Ipv6Addr::from(bits)))
        .collect()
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

    /// True when `addr` reaches one of Kigi's own listeners.
    pub fn is_self_listener(&self, addr: SocketAddr) -> bool {
        is_self(addr, &self.self_addrs)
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

    /// [`NetGuard::validate_url`], and an IP-literal host must lie outside
    /// `blocked_cidrs`.
    pub fn validate_url_with_cidrs(
        &self,
        url: &Url,
        scope: NetworkScope,
        blocked_cidrs: &[IpNet],
    ) -> Result<(), NetError> {
        self.validate_url(url, scope)?;
        match url.host() {
            Some(Host::Ipv4(ip)) => validate_ip_with_cidrs(IpAddr::V4(ip), scope, blocked_cidrs),
            Some(Host::Ipv6(ip)) => validate_ip_with_cidrs(IpAddr::V6(ip), scope, blocked_cidrs),
            _ => Ok(()),
        }
    }

    /// Full pre-flight check: static URL checks, then resolves host names and
    /// requires every resolved address to pass (including the port check).
    pub async fn check_url(&self, url: &Url, scope: NetworkScope) -> Result<(), NetError> {
        self.check_url_with_cidrs(url, scope, &[]).await
    }

    /// [`NetGuard::check_url`], and every address must lie outside
    /// `blocked_cidrs`.
    pub async fn check_url_with_cidrs(
        &self,
        url: &Url,
        scope: NetworkScope,
        blocked_cidrs: &[IpNet],
    ) -> Result<(), NetError> {
        self.validate_url_with_cidrs(url, scope, blocked_cidrs)?;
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
            validate_ip_with_cidrs(addr.ip(), scope, blocked_cidrs)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("ip literal")
    }

    fn url(text: &str) -> Url {
        Url::parse(text).expect("url")
    }

    #[test]
    fn ipv4_mapped_ipv6_is_unwrapped() {
        assert_eq!(classify_ip(ip("::ffff:169.254.169.254")), IpClass::Metadata);
        assert_eq!(classify_ip(ip("::ffff:127.0.0.1")), IpClass::Loopback);
        assert_eq!(classify_ip(ip("::ffff:10.1.2.3")), IpClass::Private);
        assert!(validate_ip(ip("::ffff:127.0.0.1"), NetworkScope::Public).is_err());
        assert!(validate_ip(ip("::ffff:127.0.0.1"), NetworkScope::Loopback).is_ok());
        for scope in [
            NetworkScope::Loopback,
            NetworkScope::Private,
            NetworkScope::Public,
        ] {
            assert!(validate_ip(ip("::ffff:169.254.169.254"), scope).is_err());
        }
    }

    #[test]
    fn metadata_and_link_local_always_blocked() {
        let always_blocked = [
            "169.254.169.254",
            "169.254.1.1",
            "fe80::1",
            "fd00:ec2::254",
            "100.100.100.200",
            "168.63.129.16",
            "0.0.0.0",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "192.0.2.10",
            "198.51.100.1",
            "203.0.113.9",
            "2001:db8::1",
            "198.18.0.1",
            "240.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::1",
            "2001::1",
            "::127.0.0.1",
        ];
        for text in always_blocked {
            for scope in [
                NetworkScope::Loopback,
                NetworkScope::Private,
                NetworkScope::Public,
            ] {
                assert!(
                    validate_ip(ip(text), scope).is_err(),
                    "{text} must be blocked in {scope:?}"
                );
            }
        }
    }

    #[test]
    fn scopes_are_enforced() {
        let loopback = ["127.0.0.1", "127.8.9.10", "::1"];
        let private = [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "fd12::1",
            "fc00::5",
        ];
        let public = ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "64:ff9b::808:808"];
        for text in loopback {
            assert!(
                validate_ip(ip(text), NetworkScope::Loopback).is_ok(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Private).is_ok(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Public).is_err(),
                "{text}"
            );
        }
        for text in private {
            assert!(
                validate_ip(ip(text), NetworkScope::Loopback).is_err(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Private).is_ok(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Public).is_err(),
                "{text}"
            );
        }
        for text in public {
            assert!(
                validate_ip(ip(text), NetworkScope::Loopback).is_err(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Private).is_err(),
                "{text}"
            );
            assert!(
                validate_ip(ip(text), NetworkScope::Public).is_ok(),
                "{text}"
            );
        }
    }

    #[test]
    fn self_listener_is_blocked() {
        let own = vec![SocketAddr::from(([127, 0, 0, 1], 8080))];
        let guard = NetGuard::new(own);
        assert!(
            guard
                .validate_url(&url("http://127.0.0.1:8080/v1"), NetworkScope::Loopback)
                .is_err()
        );
        assert!(
            guard
                .validate_url(
                    &url("http://[::ffff:127.0.0.1]:8080/"),
                    NetworkScope::Loopback
                )
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("http://127.0.0.1:11434/"), NetworkScope::Loopback)
                .is_ok()
        );

        let wildcard = NetGuard::new(vec![SocketAddr::from(([0, 0, 0, 0], 9000))]);
        assert!(
            wildcard
                .validate_url(&url("http://127.0.0.2:9000/"), NetworkScope::Loopback)
                .is_err()
        );
        assert!(
            wildcard
                .validate_url(&url("http://10.0.0.8:9000/"), NetworkScope::Private)
                .is_ok()
        );
    }

    #[test]
    fn wildcard_listener_covers_local_interfaces() {
        let local = || Some(vec![ip("10.1.2.3"), ip("fd00::5")]);
        let addr = |text: &str, port| SocketAddr::new(ip(text), port);
        for any in ["0.0.0.0", "::"] {
            let own = [addr(any, 9000)];
            assert!(is_self_with(addr("10.1.2.3", 9000), &own, local), "{any}");
            assert!(is_self_with(addr("::ffff:10.1.2.3", 9000), &own, local));
            assert!(is_self_with(addr("fd00::5", 9000), &own, local));
            assert!(is_self_with(addr("127.0.0.9", 9000), &own, local));
            assert!(!is_self_with(addr("10.1.2.4", 9000), &own, local));
            assert!(!is_self_with(addr("10.1.2.3", 9001), &own, local));
        }
        let specific = [addr("10.1.2.3", 9000)];
        assert!(!is_self_with(addr("127.0.0.1", 9000), &specific, local));
    }

    #[test]
    fn wildcard_listener_fails_closed_without_interfaces() {
        let unknown = || None;
        let addr = |text: &str, port| SocketAddr::new(ip(text), port);
        for any in ["0.0.0.0", "::"] {
            let own = [addr(any, 9000)];
            for local in [
                "127.0.0.1",
                "10.1.2.3",
                "172.16.0.9",
                "192.168.1.5",
                "100.64.0.7",
                "169.254.3.4",
                "fd00::5",
                "fe80::1",
                "::ffff:192.168.1.5",
            ] {
                assert!(is_self_with(addr(local, 9000), &own, unknown), "{local}");
                assert!(!is_self_with(addr(local, 9001), &own, unknown), "{local}");
            }
            assert!(!is_self_with(addr("8.8.8.8", 9000), &own, unknown));
            assert!(!is_self_with(addr("2606:4700::1111", 9000), &own, unknown));
        }
        let specific = [addr("10.1.2.3", 9000)];
        assert!(!is_self_with(addr("10.1.2.4", 9000), &specific, unknown));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lists_local_interfaces_on_linux() {
        let ips = local_interface_ips().expect("the interfaces can be listed");
        assert!(ips.contains(&ip("127.0.0.1")), "{ips:?}");
    }

    #[test]
    fn parses_local_interface_tables() {
        let fib = "Main:\n  +-- 0.0.0.0/0 3 0 4\n     |-- 127.0.0.0\n        /8 host LOCAL\n     \
                   |-- 127.0.0.1\n        /32 host LOCAL\n     |-- 192.168.1.255\n        \
                   /32 link BROADCAST\n     |-- 192.168.1.23\n        /32 host LOCAL\n\
                   Local:\n     |-- 192.168.1.23\n        /32 host LOCAL\n";
        assert_eq!(
            parse_fib_trie(fib),
            vec![ip("127.0.0.1"), ip("192.168.1.23")]
        );
        let inet6 = "00000000000000000000000000000001 01 80 10 80       lo\n\
                     fd9be52fdd37ecf5334741e3c907b465 03 40 00 00    wlan0\n";
        assert_eq!(
            parse_if_inet6(inet6),
            vec![ip("::1"), ip("fd9b:e52f:dd37:ecf5:3347:41e3:c907:b465")]
        );
    }

    #[test]
    fn url_checks() {
        let guard = NetGuard::default();
        assert!(
            guard
                .validate_url(&url("ftp://example.com/"), NetworkScope::Public)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("file:///etc/passwd"), NetworkScope::Public)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("https://user:pw@example.com/"), NetworkScope::Public)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("http://localhost:11434/"), NetworkScope::Public)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("http://localhost:11434/"), NetworkScope::Loopback)
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&url("https://api.example.com/v1"), NetworkScope::Public)
                .is_ok()
        );
        assert!(
            guard
                .validate_url(&url("http://169.254.169.254/latest"), NetworkScope::Public)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("http://[fe80::1]/"), NetworkScope::Private)
                .is_err()
        );
        assert!(
            guard
                .validate_url(&url("http://0x7f000001/"), NetworkScope::Public)
                .is_err()
        );
    }

    fn ranges(entries: &[&str]) -> Vec<IpNet> {
        let entries: Vec<String> = entries.iter().map(|e| (*e).to_owned()).collect();
        parse_blocked_cidrs(&entries).expect("ranges")
    }

    #[test]
    fn blocked_ranges_are_parsed_and_normalized() {
        let parsed = ranges(&[
            " 8.8.8.0/24 ",
            "2606:4700::/32",
            "1.2.3.4",
            "2606:4700::1111",
            "10.1.2.3/8",
            "::ffff:8.8.4.0/120",
            "8.8.8.0/24",
        ]);
        let texts: Vec<String> = parsed.iter().map(ToString::to_string).collect();
        assert_eq!(
            texts,
            [
                "8.8.8.0/24",
                "2606:4700::/32",
                "1.2.3.4/32",
                "2606:4700::1111/128",
                "10.0.0.0/8",
                "8.8.4.0/24"
            ]
        );
        for bad in [
            "",
            "nope",
            "1.2.3.4/33",
            "10.0.0.0/",
            "2606:4700::/129",
            "example.com",
        ] {
            assert!(parse_blocked_cidrs(&[bad.to_owned()]).is_err(), "{bad:?}");
        }
        let too_many: Vec<String> = (0..=MAX_BLOCKED_CIDRS)
            .map(|n| format!("9.9.{}.{}", n / 256, n % 256))
            .collect();
        assert!(parse_blocked_cidrs(&too_many).is_err());
        assert_eq!(
            parse_blocked_cidrs(&too_many[..MAX_BLOCKED_CIDRS])
                .expect("limit")
                .len(),
            MAX_BLOCKED_CIDRS
        );
    }

    #[test]
    fn blocked_ranges_cover_embedded_ipv4() {
        let blocked = ranges(&["8.8.8.0/24", "2606:4700::/32", "1.1.1.1"]);
        let public = NetworkScope::Public;
        for text in [
            "8.8.8.8",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2606:4700::1111",
            "1.1.1.1",
            "::ffff:1.1.1.1",
        ] {
            let err = validate_ip_with_cidrs(ip(text), public, &blocked).expect_err(text);
            assert!(
                matches!(&err, NetError::Blocked(m) if m.contains("blocked range")),
                "{text}: {err}"
            );
        }
        for text in ["8.8.4.4", "1.1.1.2", "2606:4701::1", "64:ff9b::808:404"] {
            assert!(
                validate_ip_with_cidrs(ip(text), public, &blocked).is_ok(),
                "{text}"
            );
        }
        assert!(validate_ip_with_cidrs(ip("10.0.0.1"), public, &[]).is_err());
        let teredo = "2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().expect("ip");
        assert_eq!(
            embedded_v4(teredo),
            [
                Ipv4Addr::new(65, 54, 227, 120),
                Ipv4Addr::new(192, 0, 2, 45)
            ]
        );
    }

    #[tokio::test]
    async fn url_checks_apply_blocked_ranges() {
        let guard = NetGuard::default();
        let blocked = ranges(&["8.8.8.0/24"]);
        let public = NetworkScope::Public;
        for text in ["https://8.8.8.8/", "https://[::ffff:8.8.8.8]/"] {
            assert!(
                guard
                    .validate_url_with_cidrs(&url(text), public, &blocked)
                    .is_err(),
                "{text}"
            );
        }
        assert!(
            guard
                .validate_url_with_cidrs(&url("https://8.8.4.4/"), public, &blocked)
                .is_ok()
        );
        let loopback = NetworkScope::Loopback;
        let local = url("http://localhost:9/");
        assert!(
            guard
                .check_url_with_cidrs(&local, loopback, &[])
                .await
                .is_ok()
        );
        let all_loopback = ranges(&["127.0.0.0/8", "::1"]);
        let err = guard
            .check_url_with_cidrs(&local, loopback, &all_loopback)
            .await
            .expect_err("every answer is blocked");
        assert!(matches!(err, NetError::Blocked(_)), "{err}");
    }

    #[tokio::test]
    async fn check_url_resolves_names() {
        let guard = NetGuard::new(vec![SocketAddr::from(([127, 0, 0, 1], 8080))]);
        assert!(
            guard
                .check_url(&url("http://localhost:9/"), NetworkScope::Loopback)
                .await
                .is_ok()
        );
        assert!(
            guard
                .check_url(&url("http://localhost:8080/"), NetworkScope::Loopback)
                .await
                .is_err()
        );
    }
}
