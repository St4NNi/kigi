//! Client IP extraction. Forwarding headers are honored only when the TCP
//! peer is a configured trusted proxy.

use std::net::{IpAddr, SocketAddr};

use http::HeaderMap;
use ipnet::IpNet;

use super::guard::canonical_ip;

fn is_trusted(ip: IpAddr, trusted: &[IpNet]) -> bool {
    let ip = canonical_ip(ip);
    trusted.iter().any(|net| net.contains(&ip))
}

/// Parses one `X-Forwarded-For` / `Forwarded: for=` element.
fn parse_hop(raw: &str) -> Option<IpAddr> {
    let value = raw.trim().trim_matches('"');
    if value.is_empty() || value.eq_ignore_ascii_case("unknown") || value.starts_with('_') {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']')?;
        return rest[..end].parse().ok().map(canonical_ip);
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(canonical_ip(ip));
    }
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| canonical_ip(addr.ip()))
}

fn forwarded_for_hops(headers: &HeaderMap) -> Option<Vec<Option<IpAddr>>> {
    let xff: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    if !xff.is_empty() {
        return Some(
            xff.iter()
                .flat_map(|line| line.split(','))
                .map(parse_hop)
                .collect(),
        );
    }
    let forwarded: Vec<&str> = headers
        .get_all("forwarded")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    if forwarded.is_empty() {
        return None;
    }
    let hops = forwarded
        .iter()
        .flat_map(|line| line.split(','))
        .map(|element| {
            element
                .split(';')
                .find_map(|pair| {
                    let (key, value) = pair.split_once('=')?;
                    key.trim().eq_ignore_ascii_case("for").then_some(value)
                })
                .and_then(parse_hop)
        })
        .collect();
    Some(hops)
}

/// The client address for rate limiting, audit and usage records.
///
/// Walks the forwarding chain from the right, skipping trusted proxies, and
/// returns the first untrusted hop. Malformed entries stop the walk at the
/// nearest trusted hop so spoofed left-most values are never used.
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer_ip = canonical_ip(peer.ip());
    if !is_trusted(peer_ip, trusted) {
        return peer_ip;
    }
    let Some(hops) = forwarded_for_hops(headers) else {
        return peer_ip;
    };
    let mut current = peer_ip;
    for hop in hops.into_iter().rev() {
        match hop {
            Some(ip) if is_trusted(ip, trusted) => current = ip,
            Some(ip) => return ip,
            None => return current,
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_static(value));
        }
        map
    }

    fn trusted() -> Vec<IpNet> {
        vec![
            "10.0.0.0/8".parse().expect("net"),
            "::1/128".parse().expect("net"),
        ]
    }

    fn peer(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().expect("ip"), 4000)
    }

    #[test]
    fn untrusted_peer_headers_are_ignored() {
        let h = headers(&[("x-forwarded-for", "1.2.3.4")]);
        assert_eq!(
            client_ip(peer("203.0.113.7"), &h, &trusted()),
            "203.0.113.7".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted_hop() {
        let h = headers(&[("x-forwarded-for", "6.6.6.6, 1.2.3.4, 10.0.0.2")]);
        assert_eq!(
            client_ip(peer("10.0.0.1"), &h, &trusted()),
            "1.2.3.4".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn mapped_peer_is_canonicalized() {
        let h = headers(&[("x-forwarded-for", "8.8.4.4")]);
        assert_eq!(
            client_ip(peer("::ffff:10.1.1.1"), &h, &trusted()),
            "8.8.4.4".parse::<IpAddr>().expect("ip")
        );
        assert_eq!(
            client_ip(peer("::ffff:1.1.1.1"), &HeaderMap::new(), &[]),
            "1.1.1.1".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn forwarded_header_is_supported() {
        let h = headers(&[(
            "forwarded",
            "for=\"[2001:db8::7]:4711\";proto=https, for=10.0.0.3",
        )]);
        assert_eq!(
            client_ip(peer("::1"), &h, &trusted()),
            "2001:db8::7".parse::<IpAddr>().expect("ip")
        );
    }

    #[test]
    fn garbage_stops_at_nearest_trusted_hop() {
        let h = headers(&[("x-forwarded-for", "1.2.3.4, garbage, 10.0.0.9")]);
        assert_eq!(
            client_ip(peer("10.0.0.1"), &h, &trusted()),
            "10.0.0.9".parse::<IpAddr>().expect("ip")
        );
    }
}
