//! The `Via` header (RFC 3261 §20.42): [`Via`], [`ViaParam`], [`ViaParams`].

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::params::{self, ParamValue};
use crate::parser::Scanner;
use crate::uri::{Host, HostPort, Transport};
use bytes::{BufMut, BytesMut};
use core::net::IpAddr;

/// One `Via` value: the transport and address a request passed through.
///
/// ```
/// use sip_rs::{Via, Transport};
///
/// let via: Via = "SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds".parse().unwrap();
/// assert_eq!(via.transport, Transport::Udp);
/// assert_eq!(via.sent_by.host.as_str(), "pc33.atlanta.com");
/// assert_eq!(via.params.branch(), Some("z9hG4bK776asdhds"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Via {
    /// The transport (`UDP` in `SIP/2.0/UDP`). The protocol name and version
    /// are always `SIP/2.0` and not stored.
    pub transport: Transport,
    /// The `sent-by` host and optional port.
    pub sent_by: HostPort,
    /// Via parameters (`;branch=`, `;received=`, `;rport`, …).
    pub params: ViaParams,
}

/// The RFC 3261 magic cookie every spec-compliant branch starts with.
pub const BRANCH_MAGIC_COOKIE: &str = "z9hG4bK";

impl Via {
    /// Creates a `Via` for a transport and sent-by address (no branch —
    /// add one with [`with_branch`](Via::with_branch)).
    pub fn new(transport: Transport, sent_by: impl Into<HostPort>) -> Via {
        Via {
            transport,
            sent_by: sent_by.into(),
            params: ViaParams::new(),
        }
    }

    /// Sets `;branch=`.
    pub fn with_branch(mut self, branch: impl Into<ByteStr>) -> Via {
        self.params.set_branch(branch);
        self
    }

    /// Parses one Via value: `SIP/2.0/<transport> LWS sent-by *(;param)`.
    pub(crate) fn parse(s: &mut Scanner) -> Result<Via, ParseError> {
        s.skip_lws();
        if !s.eat_str_ci("SIP") {
            return Err(s.err(ParseErrorKind::MissingElement("protocol name")));
        }
        s.skip_lws();
        s.expect(b'/')?;
        s.skip_lws();
        if !s.eat_str_ci("2.0") {
            return Err(s.err(ParseErrorKind::UnsupportedVersion));
        }
        s.skip_lws();
        s.expect(b'/')?;
        s.skip_lws();
        let transport = Transport::from_token(s.take_token()?);
        s.skip_lws();
        let sent_by = HostPort::parse(s)?;
        let params = ViaParams::parse(s)?;
        Ok(Via {
            transport,
            sent_by,
            params,
        })
    }
}

impl Encode for Via {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(b"SIP/2.0/");
        out.put_slice(self.transport.as_str().as_bytes());
        out.put_u8(b' ');
        self.sent_by.encode(out);
        self.params.encode(out);
    }
}

impl core::str::FromStr for Via {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, Via::parse)
    }
}

/// One Via parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViaParam {
    /// `;branch=z9hG4bK...` — the transaction identifier.
    Branch(ByteStr),
    /// `;received=192.0.2.1` — source address the request was received from.
    /// Kept as text (some stacks send hostnames); [`ViaParams::received`]
    /// parses it as an IP.
    Received(ByteStr),
    /// `;rport` (flag, request) or `;rport=5060` (filled in, response) —
    /// RFC 3581 symmetric response routing.
    Rport(Option<u16>),
    /// `;maddr=` — multicast address override.
    Maddr(Host),
    /// `;ttl=` — multicast time-to-live.
    Ttl(u8),
    /// `;alias` — connection reuse (RFC 5923).
    Alias,
    /// Anything else, raw.
    Other(ByteStr, Option<ParamValue>),
}

impl ViaParam {
    /// The parameter name as it appears on the wire.
    pub fn name(&self) -> &str {
        match self {
            ViaParam::Branch(_) => "branch",
            ViaParam::Received(_) => "received",
            ViaParam::Rport(_) => "rport",
            ViaParam::Maddr(_) => "maddr",
            ViaParam::Ttl(_) => "ttl",
            ViaParam::Alias => "alias",
            ViaParam::Other(name, _) => name.as_str(),
        }
    }
}

impl Encode for ViaParam {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            ViaParam::Branch(b) => {
                out.put_slice(b"branch=");
                out.put_slice(b.as_bytes());
            }
            ViaParam::Received(r) => {
                out.put_slice(b"received=");
                out.put_slice(r.as_bytes());
            }
            ViaParam::Rport(None) => out.put_slice(b"rport"),
            ViaParam::Rport(Some(port)) => {
                out.put_slice(b"rport=");
                crate::encode::put_u64(out, u64::from(*port));
            }
            ViaParam::Maddr(host) => {
                out.put_slice(b"maddr=");
                host.encode(out);
            }
            ViaParam::Ttl(ttl) => {
                out.put_slice(b"ttl=");
                crate::encode::put_u64(out, u64::from(*ttl));
            }
            ViaParam::Alias => out.put_slice(b"alias"),
            ViaParam::Other(name, value) => {
                out.put_slice(name.as_bytes());
                if let Some(v) = value {
                    out.put_u8(b'=');
                    v.encode(out);
                }
            }
        }
    }
}

/// The ordered parameters of a [`Via`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViaParams(Vec<ViaParam>);

impl ViaParams {
    /// An empty parameter list.
    pub const fn new() -> ViaParams {
        ViaParams(Vec::new())
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &ViaParam> {
        self.0.iter()
    }

    /// The `;branch=` value.
    pub fn branch(&self) -> Option<&str> {
        self.0.iter().find_map(|p| match p {
            ViaParam::Branch(b) => Some(b.as_str()),
            _ => None,
        })
    }

    /// The `;received=` value parsed as an IP address.
    pub fn received(&self) -> Option<IpAddr> {
        self.received_raw()?.parse().ok()
    }

    /// The `;received=` value as raw text.
    pub fn received_raw(&self) -> Option<&str> {
        self.0.iter().find_map(|p| match p {
            ViaParam::Received(r) => Some(r.as_str()),
            _ => None,
        })
    }

    /// The `;rport` parameter: `None` if absent, `Some(None)` for the flag
    /// form (request), `Some(Some(port))` when filled in (response).
    pub fn rport(&self) -> Option<Option<u16>> {
        self.0.iter().find_map(|p| match p {
            ViaParam::Rport(v) => Some(*v),
            _ => None,
        })
    }

    /// Whether the `;alias` flag is present (RFC 5923).
    pub fn alias(&self) -> bool {
        self.0.iter().any(|p| matches!(p, ViaParam::Alias))
    }

    /// The `;ttl=` value.
    pub fn ttl(&self) -> Option<u8> {
        self.0.iter().find_map(|p| match p {
            ViaParam::Ttl(t) => Some(*t),
            _ => None,
        })
    }

    /// The `;maddr=` value.
    pub fn maddr(&self) -> Option<&Host> {
        self.0.iter().find_map(|p| match p {
            ViaParam::Maddr(h) => Some(h),
            _ => None,
        })
    }

    /// Sets `;branch=`, replacing any existing branch.
    pub fn set_branch(&mut self, branch: impl Into<ByteStr>) {
        self.replace_or_push(ViaParam::Branch(branch.into()), |p| {
            matches!(p, ViaParam::Branch(_))
        });
    }

    /// Sets `;received=` from an IP address.
    pub fn set_received(&mut self, ip: IpAddr) {
        self.replace_or_push(ViaParam::Received(ByteStr::from(ip.to_string())), |p| {
            matches!(p, ViaParam::Received(_))
        });
    }

    /// Sets `;rport` (flag form when `None`, filled when `Some`).
    pub fn set_rport(&mut self, port: Option<u16>) {
        self.replace_or_push(ViaParam::Rport(port), |p| matches!(p, ViaParam::Rport(_)));
    }

    /// Appends a parameter as-is.
    pub fn push(&mut self, param: ViaParam) {
        self.0.push(param);
    }

    fn replace_or_push(&mut self, param: ViaParam, matches: impl Fn(&ViaParam) -> bool) {
        match self.0.iter_mut().find(|p| matches(p)) {
            Some(slot) => *slot = param,
            None => self.0.push(param),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ViaParams, ParseError> {
        let mut out = ViaParams::new();
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b';') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            let param = params::parse_one_param(s)?;
            out.0.push(classify_via_param(param));
        }
        Ok(out)
    }
}

fn classify_via_param(param: crate::Param) -> ViaParam {
    let name = param.name();
    let value = param.value();
    let raw_value = value.map(ParamValue::as_str);
    if name.eq_ignore_ascii_case("branch") {
        if let Some(v) = raw_value {
            return ViaParam::Branch(ByteStr::from(v));
        }
    } else if name.eq_ignore_ascii_case("received") {
        if let Some(v) = raw_value {
            return ViaParam::Received(ByteStr::from(v));
        }
    } else if name.eq_ignore_ascii_case("rport") {
        match raw_value {
            None => return ViaParam::Rport(None),
            Some(v) => {
                if let Ok(port) = v.parse::<u16>() {
                    return ViaParam::Rport(Some(port));
                }
            }
        }
    } else if name.eq_ignore_ascii_case("maddr") {
        if let Some(host) = raw_value.and_then(|v| Host::new(v).ok()) {
            return ViaParam::Maddr(host);
        }
    } else if name.eq_ignore_ascii_case("ttl") {
        if let Some(ttl) = raw_value.and_then(|v| v.parse::<u8>().ok()) {
            return ViaParam::Ttl(ttl);
        }
    } else if name.eq_ignore_ascii_case("alias") && raw_value.is_none() {
        return ViaParam::Alias;
    }
    // unknown name, or known name with an off-grammar value: keep raw
    ViaParam::Other(ByteStr::from(name), value.cloned())
}

impl Encode for ViaParams {
    fn encode(&self, out: &mut BytesMut) {
        for p in &self.0 {
            out.put_u8(b';');
            p.encode(out);
        }
    }
}

impl_display_via_encode!(Via, ViaParam, ViaParams);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_typical_via() {
        let via: Via = "SIP/2.0/UDP pc33.atlanta.com:5066;branch=z9hG4bK776asdhds;rport"
            .parse()
            .unwrap();
        assert_eq!(via.transport, Transport::Udp);
        assert_eq!(via.sent_by.port, Some(5066));
        assert_eq!(via.params.branch(), Some("z9hG4bK776asdhds"));
        assert_eq!(via.params.rport(), Some(None));
    }

    #[test]
    fn ipv6_and_received() {
        let via: Via = "SIP/2.0/TCP [2001:db8::9:1];received=2001:db8::9:255;branch=z9hG4bKas3"
            .parse()
            .unwrap();
        assert_eq!(via.sent_by.host.as_str(), "[2001:db8::9:1]");
        assert_eq!(
            via.params.received(),
            Some("2001:db8::9:255".parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn round_trip() {
        let text =
            "SIP/2.0/TLS client.biloxi.example.com:5061;branch=z9hG4bKnashds7;ttl=8;x-foo=\"b ar\"";
        let via: Via = text.parse().unwrap();
        assert_eq!(via.to_string(), text);
    }

    #[test]
    fn lws_tolerated_around_slashes() {
        // RFC 4475-style extra whitespace
        let via: Via = "SIP / 2.0 / UDP 192.0.2.2;branch=z9hG4bK390skdjuw"
            .parse()
            .unwrap();
        assert_eq!(via.transport, Transport::Udp);
    }

    #[test]
    fn builder() {
        let mut via = Via::new(
            Transport::Udp,
            HostPort::try_from(("192.0.2.1", 5060)).unwrap(),
        )
        .with_branch("z9hG4bK-524287-1");
        via.params.set_received("192.0.2.99".parse().unwrap());
        via.params.set_rport(Some(9));
        assert_eq!(
            via.to_string(),
            "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK-524287-1;received=192.0.2.99;rport=9"
        );
    }

    #[test]
    fn rejects_wrong_version() {
        assert!("SIP/3.0/UDP host".parse::<Via>().is_err());
    }
}
