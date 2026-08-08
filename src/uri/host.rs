//! [`Host`] and [`HostPort`].

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};
use core::hash::{Hash, Hasher};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// A host: DNS name, IPv4 address, or bracketed IPv6 literal.
///
/// The wire text is preserved (including `[` `]` around IPv6 literals) so
/// round-trips are byte-exact; [`ip`](Host::ip) gives the parsed address when
/// the host is a literal.
#[derive(Debug, Clone)]
pub struct Host {
    raw: ByteStr,
    kind: HostKind,
}

/// What kind of host a [`Host`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// A DNS hostname.
    Name,
    /// An IPv4 literal.
    Ipv4(Ipv4Addr),
    /// An IPv6 literal (written in brackets on the wire).
    Ipv6(Ipv6Addr),
}

impl Host {
    /// Creates a host from a DNS name or address literal string.
    ///
    /// IPv6 literals may be given with or without brackets; brackets are
    /// added for the wire form.
    pub fn new(host: &str) -> Result<Host, ParseError> {
        crate::parser::parse_complete(host, Host::parse)
    }

    /// Creates a host from an IP address.
    pub fn from_ip(ip: IpAddr) -> Host {
        match ip {
            IpAddr::V4(v4) => Host {
                raw: ByteStr::from(v4.to_string()),
                kind: HostKind::Ipv4(v4),
            },
            IpAddr::V6(v6) => Host {
                raw: ByteStr::from(format!("[{v6}]")),
                kind: HostKind::Ipv6(v6),
            },
        }
    }

    /// The wire text (IPv6 literals include their brackets).
    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    /// What kind of host this is.
    pub fn kind(&self) -> HostKind {
        self.kind
    }

    /// The IP address, if this host is an address literal.
    pub fn ip(&self) -> Option<IpAddr> {
        match self.kind {
            HostKind::Name => None,
            HostKind::Ipv4(a) => Some(IpAddr::V4(a)),
            HostKind::Ipv6(a) => Some(IpAddr::V6(a)),
        }
    }

    /// A canonical copy: DNS names lowercased, IP literals re-rendered from
    /// their parsed address (so textual variants of the same address get
    /// identical wire text). Two hosts are `==` iff their canonical forms
    /// have identical `as_str` text.
    pub fn canonical(&self) -> Host {
        match self.kind {
            HostKind::Name if self.raw.bytes().any(|b| b.is_ascii_uppercase()) => Host {
                raw: ByteStr::from(self.raw.to_ascii_lowercase()),
                kind: HostKind::Name,
            },
            HostKind::Name => self.clone(),
            HostKind::Ipv4(a) => Host::from_ip(IpAddr::V4(a)),
            HostKind::Ipv6(a) => Host::from_ip(IpAddr::V6(a)),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Host, ParseError> {
        let start = s.pos();
        if s.eat(b'[') {
            // IPv6reference
            let addr_start = s.pos();
            let inner = s.take_while(|b| b != b']');
            s.expect(b']')
                .map_err(|_| ParseError::new(ParseErrorKind::InvalidHost, start))?;
            let addr = Ipv6Addr::from_str(inner.as_str())
                .map_err(|_| ParseError::new(ParseErrorKind::InvalidHost, addr_start))?;
            let raw = s.slice(start)?;
            return Ok(Host {
                raw,
                kind: HostKind::Ipv6(addr),
            });
        }
        let raw = s.take_while(is_hostname_char);
        if raw.is_empty() {
            return Err(ParseError::new(ParseErrorKind::InvalidHost, start));
        }
        let kind = match Ipv4Addr::from_str(raw.as_str()) {
            Ok(v4) => HostKind::Ipv4(v4),
            Err(_) => HostKind::Name,
        };
        Ok(Host { raw, kind })
    }
}

pub(crate) fn is_hostname_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_')
}

impl PartialEq for Host {
    fn eq(&self, other: &Host) -> bool {
        match (&self.kind, &other.kind) {
            // DNS names compare case-insensitively; literals by address
            (HostKind::Name, HostKind::Name) => self.raw.eq_ignore_ascii_case(&other.raw),
            (a, b) => a == b,
        }
    }
}

impl Eq for Host {}

/// Consistent with [`PartialEq`]: DNS names hash their lowercase text,
/// address literals hash the parsed address.
impl Hash for Host {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self.kind {
            HostKind::Name => {
                state.write_u8(0);
                for b in self.raw.bytes() {
                    state.write_u8(b.to_ascii_lowercase());
                }
                state.write_usize(self.raw.len());
            }
            HostKind::Ipv4(a) => {
                state.write_u8(1);
                a.hash(state);
            }
            HostKind::Ipv6(a) => {
                state.write_u8(2);
                a.hash(state);
            }
        }
    }
}

impl FromStr for Host {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Host::new(s)
    }
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Host {
        Host::from_ip(ip)
    }
}

impl Encode for Host {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.raw.as_bytes());
    }
}

/// A host with an optional port (`example.com:5060`, `[2001:db8::1]:5061`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPort {
    /// The host.
    pub host: Host,
    /// The port, if one was given.
    pub port: Option<u16>,
}

impl HostPort {
    /// A host with no explicit port.
    pub fn new(host: Host) -> HostPort {
        HostPort { host, port: None }
    }

    /// A host with an explicit port.
    pub fn with_port(host: Host, port: u16) -> HostPort {
        HostPort {
            host,
            port: Some(port),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<HostPort, ParseError> {
        let host = Host::parse(s)?;
        let checkpoint = s.pos();
        if s.eat(b':') {
            match s.parse_u16() {
                Ok(port) => {
                    return Ok(HostPort {
                        host,
                        port: Some(port),
                    });
                }
                // ':' belonged to something else (e.g. userinfo password probe)
                Err(_) => s.set_pos(checkpoint),
            }
        }
        Ok(HostPort { host, port: None })
    }
}

impl FromStr for HostPort {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, HostPort::parse)
    }
}

impl From<Host> for HostPort {
    fn from(host: Host) -> HostPort {
        HostPort::new(host)
    }
}

impl From<(IpAddr, u16)> for HostPort {
    fn from((ip, port): (IpAddr, u16)) -> HostPort {
        HostPort::with_port(Host::from_ip(ip), port)
    }
}

impl TryFrom<(&str, u16)> for HostPort {
    type Error = ParseError;

    fn try_from((host, port): (&str, u16)) -> Result<HostPort, ParseError> {
        Ok(HostPort::with_port(Host::new(host)?, port))
    }
}

impl Encode for HostPort {
    fn encode(&self, out: &mut BytesMut) {
        self.host.encode(out);
        if let Some(port) = self.port {
            out.put_u8(b':');
            crate::encode::put_u64(out, u64::from(port));
        }
    }
}

impl_display_via_encode!(Host, HostPort);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_name_v4_v6() {
        assert_eq!(Host::new("atlanta.com").unwrap().kind(), HostKind::Name);
        assert_eq!(
            Host::new("192.0.2.4").unwrap().ip(),
            Some("192.0.2.4".parse::<IpAddr>().unwrap())
        );
        let v6 = Host::new("[2001:db8::9:1]").unwrap();
        assert_eq!(v6.ip(), Some("2001:db8::9:1".parse::<IpAddr>().unwrap()));
        assert_eq!(v6.as_str(), "[2001:db8::9:1]");
    }

    #[test]
    fn rejects_bad_v6() {
        assert!(Host::new("[2001:db8::9::1]").is_err());
        assert!(Host::new("[foo]").is_err());
    }

    #[test]
    fn name_eq_case_insensitive() {
        assert_eq!(
            Host::new("Atlanta.COM").unwrap(),
            Host::new("atlanta.com").unwrap()
        );
    }

    #[test]
    fn host_port() {
        let hp: HostPort = "[2001:db8::1]:5061".parse().unwrap();
        assert_eq!(hp.port, Some(5061));
        assert_eq!(hp.to_string(), "[2001:db8::1]:5061");
        let hp: HostPort = "example.com".parse().unwrap();
        assert_eq!(hp.port, None);
    }

    #[test]
    fn from_ip_brackets_v6() {
        let h = Host::from_ip("2001:db8::1".parse().unwrap());
        assert_eq!(h.as_str(), "[2001:db8::1]");
    }

    fn hash_of(h: &Host) -> u64 {
        use core::hash::{Hash, Hasher};
        let mut hasher = std::hash::DefaultHasher::new();
        h.hash(&mut hasher);
        hasher.finish()
    }

    #[test]
    fn equal_hosts_hash_equal() {
        let pairs = [
            ("Atlanta.COM", "atlanta.com"),
            ("192.0.2.4", "192.0.2.4"),
            ("[2001:db8::9:1]", "[2001:0db8:0000:0:0:0:9:1]"),
        ];
        for (a, b) in pairs {
            let (a, b) = (Host::new(a).unwrap(), Host::new(b).unwrap());
            assert_eq!(a, b);
            assert_eq!(hash_of(&a), hash_of(&b), "{a} vs {b}");
        }
        assert_ne!(Host::new("a.com").unwrap(), Host::new("b.com").unwrap());
    }

    #[test]
    fn canonical_host() {
        assert_eq!(
            Host::new("AtLanTa.CoM").unwrap().canonical().as_str(),
            "atlanta.com"
        );
        assert_eq!(
            Host::new("[2001:0db8:0:0::9:1]")
                .unwrap()
                .canonical()
                .as_str(),
            "[2001:db8::9:1]"
        );
        assert_eq!(
            Host::new("192.0.2.4").unwrap().canonical().as_str(),
            "192.0.2.4"
        );
    }
}
