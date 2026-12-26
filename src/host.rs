//! Normalize once, before grouping requests, matching exclusions or sending a DNS query.

use std::net::IpAddr;

pub const OVERSEAS: &str = include_str!("lists/hard_overseas_suffixes.txt");
pub const CROSS_BORDER: &str = include_str!("lists/grey_zone_suffixes.txt");
pub const GLOBAL_CDN: &str = include_str!("lists/global_cdn_cname_suffixes.txt");
pub const CN_CDN: &str = include_str!("lists/cn_cdn_cname_suffixes.txt");
const LOCAL: &str = "local lan home arpa internal localdomain localhost invalid test example onion i2p corp intranet private";

pub fn matches(host: &str, suffix: &str) -> bool {
    host.strip_suffix(suffix)
        .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
}

pub fn listed(host: &str, list: &str) -> bool {
    list.lines().any(|suffix| matches(host, suffix))
}

pub fn normalize(raw: &str) -> Option<String> {
    let raw = raw.trim();
    let authority = raw
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.starts_with(|c: char| c.is_ascii_alphabetic())
                && scheme
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        })
        .map_or(raw, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?
        .rsplit('@')
        .next()?;
    let name = match authority.rsplit_once(':') {
        Some((host, port)) => {
            port.parse::<u16>().ok()?;
            host
        }
        None => authority,
    };
    let ascii = idna::domain_to_ascii(name).ok()?;
    let name = ascii.trim_end_matches('.');
    let (_, tld) = name.rsplit_once('.')?;
    if name.len() > 253
        || LOCAL.split_whitespace().any(|s| tld == s)
        || tld.len() < 2
        || !(tld.starts_with("xn--") || tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || !name.split('.').all(valid_label)
    {
        return None;
    }
    Some(name.to_owned())
}

fn valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Only pass routable addresses to Surge GeoIP. In particular, 198.18/15 is Surge Fake IP space.
pub fn public_ip(addr: IpAddr) -> bool {
    match addr.to_canonical() {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && matches!(b, 18 | 19))
                || (a, b, c) == (192, 0, 0))
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            (0x2000..0x4000).contains(&a)
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x2002
                && !(0x3fff == a && b < 0x1000)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_hostname_and_label_boundaries() {
        assert_eq!(
            normalize("https://USER@Img.EXAMPLE.com.:443/a?x").as_deref(),
            Some("img.example.com")
        );
        assert_eq!(
            normalize("例子.中国").as_deref(),
            Some("xn--fsqu00a.xn--fiqs8s")
        );
        for name in [
            "localhost",
            "dev.local",
            "a..com",
            "a.123",
            "-injected.net",
            "host.com,REJECT",
            "8.8.8.8",
            "[::1]:53",
        ] {
            assert_eq!(normalize(name), None, "{name}");
        }
        assert_eq!(
            normalize("prefix.com/path?url=https://nested.com").as_deref(),
            Some("prefix.com")
        );
        assert!(listed("img.github.com", CROSS_BORDER));
        assert!(!listed("notgithub.com", CROSS_BORDER));
    }

    #[test]
    fn private_and_synthetic_addresses_stay_local() {
        for ip in [
            "10.0.0.1",
            "100.96.1.5",
            "198.19.0.1",
            "::1",
            "::ffff:192.168.0.1",
            "2001:db8::1",
            "ff02::1",
            "fe80::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["223.5.5.5", "2606:4700:4700::1111"] {
            assert!(public_ip(ip.parse().unwrap()));
        }
    }
}
