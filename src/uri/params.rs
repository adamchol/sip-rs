//! Typed SIP URI parameters: [`UriParam`], [`UriParams`], [`Transport`].

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::parser::Scanner;
use crate::uri::Host;
use crate::{ByteStr, Method};
use bytes::{BufMut, BytesMut};
use core::str::FromStr;

/// A SIP transport protocol, as used in `;transport=` and `Via`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Transport {
    /// UDP (the RFC 3261 default).
    Udp,
    /// TCP.
    Tcp,
    /// TLS over TCP.
    Tls,
    /// SCTP (RFC 4168).
    Sctp,
    /// TLS over SCTP (RFC 4168).
    TlsSctp,
    /// WebSocket (RFC 7118).
    Ws,
    /// Secure WebSocket (RFC 7118).
    Wss,
    /// Any other transport token, preserved verbatim.
    Other(ByteStr),
}

impl Transport {
    /// The canonical uppercase form used in `Via` (`SIP/2.0/UDP`).
    pub fn as_str(&self) -> &str {
        match self {
            Transport::Udp => "UDP",
            Transport::Tcp => "TCP",
            Transport::Tls => "TLS",
            Transport::Sctp => "SCTP",
            Transport::TlsSctp => "TLS-SCTP",
            Transport::Ws => "WS",
            Transport::Wss => "WSS",
            Transport::Other(s) => s.as_str(),
        }
    }

    /// The lowercase form used in URI `;transport=` parameters.
    pub fn as_uri_param(&self) -> &str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
            Transport::Tls => "tls",
            Transport::Sctp => "sctp",
            Transport::TlsSctp => "tls-sctp",
            Transport::Ws => "ws",
            Transport::Wss => "wss",
            Transport::Other(s) => s.as_str(),
        }
    }

    /// Parses a transport token, case-insensitively. Unknown tokens are
    /// preserved verbatim in [`Transport::Other`].
    pub fn from_token(token: ByteStr) -> Transport {
        if token.eq_ignore_ascii_case("udp") {
            Transport::Udp
        } else if token.eq_ignore_ascii_case("tcp") {
            Transport::Tcp
        } else if token.eq_ignore_ascii_case("tls") {
            Transport::Tls
        } else if token.eq_ignore_ascii_case("sctp") {
            Transport::Sctp
        } else if token.eq_ignore_ascii_case("tls-sctp") {
            Transport::TlsSctp
        } else if token.eq_ignore_ascii_case("ws") {
            Transport::Ws
        } else if token.eq_ignore_ascii_case("wss") {
            Transport::Wss
        } else {
            Transport::Other(token)
        }
    }
}

impl FromStr for Transport {
    type Err = core::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Transport::from_token(ByteStr::from(s)))
    }
}

impl core::fmt::Display for Transport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The `;user=` URI parameter (RFC 3261 §19.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserParam {
    /// `user=phone` — the user part is a telephone number.
    Phone,
    /// `user=ip` — the user part is an IP-style user name.
    Ip,
    /// Any other value.
    Other(ByteStr),
}

impl UserParam {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            UserParam::Phone => "phone",
            UserParam::Ip => "ip",
            UserParam::Other(s) => s.as_str(),
        }
    }
}

/// One SIP URI parameter (`;transport=tcp`, `;lr`, …).
///
/// Parameters that change routing/behavior get typed variants; everything
/// else lands in [`UriParam::Other`] with its raw (still percent-encoded)
/// name and value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UriParam {
    /// `;transport=udp|tcp|tls|...`
    Transport(Transport),
    /// `;user=phone|ip`
    User(UserParam),
    /// `;method=INVITE` — method to use when dereferencing the URI.
    Method(Method),
    /// `;ttl=1` — multicast time-to-live.
    Ttl(u8),
    /// `;maddr=239.255.255.1` — server address to contact instead of the host.
    Maddr(Host),
    /// `;lr` — loose routing (RFC 3261 §19.1.1).
    Lr,
    /// `;ob` — outbound flow token marker (RFC 5626).
    Ob,
    /// `;gr` or `;gr=urn:...` — GRUU (RFC 5627).
    Gr(Option<ByteStr>),
    /// Any other parameter: raw name and optional raw value.
    Other(ByteStr, Option<ByteStr>),
}

impl UriParam {
    /// The parameter's name as it appears on the wire.
    pub fn name(&self) -> &str {
        match self {
            UriParam::Transport(_) => "transport",
            UriParam::User(_) => "user",
            UriParam::Method(_) => "method",
            UriParam::Ttl(_) => "ttl",
            UriParam::Maddr(_) => "maddr",
            UriParam::Lr => "lr",
            UriParam::Ob => "ob",
            UriParam::Gr(_) => "gr",
            UriParam::Other(name, _) => name.as_str(),
        }
    }
}

impl Encode for UriParam {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            UriParam::Transport(t) => {
                out.put_slice(b"transport=");
                out.put_slice(t.as_uri_param().as_bytes());
            }
            UriParam::User(u) => {
                out.put_slice(b"user=");
                out.put_slice(u.as_str().as_bytes());
            }
            UriParam::Method(m) => {
                out.put_slice(b"method=");
                out.put_slice(m.as_str().as_bytes());
            }
            UriParam::Ttl(ttl) => {
                out.put_slice(b"ttl=");
                crate::encode::put_u64(out, u64::from(*ttl));
            }
            UriParam::Maddr(host) => {
                out.put_slice(b"maddr=");
                host.encode(out);
            }
            UriParam::Lr => out.put_slice(b"lr"),
            UriParam::Ob => out.put_slice(b"ob"),
            UriParam::Gr(None) => out.put_slice(b"gr"),
            UriParam::Gr(Some(v)) => {
                out.put_slice(b"gr=");
                out.put_slice(v.as_bytes());
            }
            UriParam::Other(name, value) => {
                out.put_slice(name.as_bytes());
                if let Some(v) = value {
                    out.put_u8(b'=');
                    out.put_slice(v.as_bytes());
                }
            }
        }
    }
}

/// The ordered list of parameters of a SIP URI.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UriParams(Vec<UriParam>);

impl UriParams {
    /// An empty parameter list.
    pub const fn new() -> Self {
        UriParams(Vec::new())
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &UriParam> {
        self.0.iter()
    }

    /// The `;transport=` value, if present.
    pub fn transport(&self) -> Option<&Transport> {
        self.0.iter().find_map(|p| match p {
            UriParam::Transport(t) => Some(t),
            _ => None,
        })
    }

    /// Whether the `;lr` loose-routing flag is present.
    pub fn lr(&self) -> bool {
        self.0.iter().any(|p| matches!(p, UriParam::Lr))
    }

    /// Whether the `;ob` outbound flag is present (RFC 5626).
    pub fn ob(&self) -> bool {
        self.0.iter().any(|p| matches!(p, UriParam::Ob))
    }

    /// The `;user=` value, if present.
    pub fn user(&self) -> Option<&UserParam> {
        self.0.iter().find_map(|p| match p {
            UriParam::User(u) => Some(u),
            _ => None,
        })
    }

    /// The `;maddr=` value, if present.
    pub fn maddr(&self) -> Option<&Host> {
        self.0.iter().find_map(|p| match p {
            UriParam::Maddr(h) => Some(h),
            _ => None,
        })
    }

    /// The `;ttl=` value, if present.
    pub fn ttl(&self) -> Option<u8> {
        self.0.iter().find_map(|p| match p {
            UriParam::Ttl(t) => Some(*t),
            _ => None,
        })
    }

    /// The `;method=` value, if present.
    pub fn method(&self) -> Option<&Method> {
        self.0.iter().find_map(|p| match p {
            UriParam::Method(m) => Some(m),
            _ => None,
        })
    }

    /// The `;gr` GRUU parameter (RFC 5627): `None` if absent,
    /// `Some(None)` for the flag form, `Some(Some(v))` for `gr=v`.
    pub fn gr(&self) -> Option<Option<&str>> {
        self.0.iter().find_map(|p| match p {
            UriParam::Gr(v) => Some(v.as_ref().map(|s| s.as_str())),
            _ => None,
        })
    }

    /// Generic lookup by (case-insensitive) name: `None` if absent,
    /// `Some(None)` for flags, `Some(Some(raw_value))` otherwise.
    pub fn get(&self, name: &str) -> Option<Option<&str>> {
        self.0
            .iter()
            .find(|p| p.name().eq_ignore_ascii_case(name))
            .map(|p| match p {
                UriParam::Other(_, v) => v.as_ref().map(|s| s.as_str()),
                UriParam::Lr | UriParam::Ob | UriParam::Gr(None) => None,
                UriParam::Gr(Some(v)) => Some(v.as_str()),
                // typed valued params: no stable &str available; callers use the
                // typed accessors for these
                _ => None,
            })
    }

    /// Appends a parameter.
    pub fn push(&mut self, param: UriParam) {
        self.0.push(param);
    }

    /// Sets `;transport=`, replacing any existing transport parameter.
    pub fn set_transport(&mut self, transport: Transport) {
        self.replace_or_push(UriParam::Transport(transport), |p| {
            matches!(p, UriParam::Transport(_))
        });
    }

    /// Sets the `;lr` flag (idempotent).
    pub fn set_lr(&mut self) {
        if !self.lr() {
            self.0.push(UriParam::Lr);
        }
    }

    /// Removes all parameters with this name; returns how many were removed.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.0.len();
        self.0.retain(|p| !p.name().eq_ignore_ascii_case(name));
        before - self.0.len()
    }

    fn replace_or_push(&mut self, param: UriParam, matches: impl Fn(&UriParam) -> bool) {
        match self.0.iter_mut().find(|p| matches(p)) {
            Some(slot) => *slot = param,
            None => self.0.push(param),
        }
    }

    /// Parses `*( ";" uri-parameter )`.
    pub(crate) fn parse(s: &mut Scanner) -> Result<UriParams, ParseError> {
        let mut params = UriParams::new();
        while s.eat(b';') {
            let name = s.take_while(|b| is_uri_param_char(b) && b != b'=');
            if name.is_empty() {
                // stray ';' — tolerate and stop
                break;
            }
            let value = if s.eat(b'=') {
                Some(s.take_while(is_uri_param_char))
            } else {
                None
            };
            params.push(classify_uri_param(name, value));
        }
        Ok(params)
    }
}

/// URI `paramchar`: unreserved / escaped / `[ ] / : & + $`.
pub(crate) fn is_uri_param_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' // mark
            | b'[' | b']' | b'/' | b':' | b'&' | b'+' | b'$' // param-unreserved
            | b'%' // escaped
        )
}

/// Maps a raw `name[=value]` to its typed variant. Known parameters whose
/// value fails its stricter grammar (e.g. `ttl=999`) fall back to
/// [`UriParam::Other`] so the URI still parses and round-trips.
fn classify_uri_param(name: ByteStr, value: Option<ByteStr>) -> UriParam {
    let fallback = |name: ByteStr, value: Option<ByteStr>| UriParam::Other(name, value);
    if name.eq_ignore_ascii_case("transport") {
        match value {
            Some(v) => UriParam::Transport(Transport::from_token(v)),
            None => fallback(name, value),
        }
    } else if name.eq_ignore_ascii_case("user") {
        match value {
            Some(v) => {
                if v.eq_ignore_ascii_case("phone") {
                    UriParam::User(UserParam::Phone)
                } else if v.eq_ignore_ascii_case("ip") {
                    UriParam::User(UserParam::Ip)
                } else {
                    UriParam::User(UserParam::Other(v))
                }
            }
            None => fallback(name, value),
        }
    } else if name.eq_ignore_ascii_case("method") {
        match value {
            Some(v) if !v.is_empty() && v.bytes().all(crate::parser::is_token_char) => {
                UriParam::Method(Method::from_token(v))
            }
            _ => fallback(name, value),
        }
    } else if name.eq_ignore_ascii_case("ttl") {
        match value.as_ref().and_then(|v| v.parse::<u8>().ok()) {
            Some(ttl) => UriParam::Ttl(ttl),
            None => fallback(name, value),
        }
    } else if name.eq_ignore_ascii_case("maddr") {
        match value.as_ref().and_then(|v| Host::new(v).ok()) {
            Some(host) => UriParam::Maddr(host),
            None => fallback(name, value),
        }
    } else if name.eq_ignore_ascii_case("lr") && value.is_none() {
        UriParam::Lr
    } else if name.eq_ignore_ascii_case("ob") && value.is_none() {
        UriParam::Ob
    } else if name.eq_ignore_ascii_case("gr") {
        UriParam::Gr(value)
    } else {
        UriParam::Other(name, value)
    }
}

impl Encode for UriParams {
    fn encode(&self, out: &mut BytesMut) {
        for p in &self.0 {
            out.put_u8(b';');
            p.encode(out);
        }
    }
}

impl_display_via_encode!(UriParam, UriParams);

impl FromIterator<UriParam> for UriParams {
    fn from_iter<T: IntoIterator<Item = UriParam>>(iter: T) -> Self {
        UriParams(iter.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn parse_str(input: &'static str) -> UriParams {
        let buf = Bytes::from_static(input.as_bytes());
        let mut s = Scanner::new(&buf);
        UriParams::parse(&mut s).unwrap()
    }

    #[test]
    fn typed_params() {
        let p = parse_str(";transport=TCP;lr;ttl=15;maddr=239.255.255.1;user=phone");
        assert_eq!(p.transport(), Some(&Transport::Tcp));
        assert!(p.lr());
        assert_eq!(p.ttl(), Some(15));
        assert_eq!(p.maddr().unwrap().as_str(), "239.255.255.1");
        assert_eq!(p.user(), Some(&UserParam::Phone));
    }

    #[test]
    fn bad_known_value_degrades_to_other() {
        let p = parse_str(";ttl=999");
        assert_eq!(p.ttl(), None);
        assert_eq!(p.get("ttl"), Some(Some("999")));
        assert_eq!(p.to_string(), ";ttl=999"); // still round-trips
    }

    #[test]
    fn gruu_and_outbound() {
        let p = parse_str(";gr=urn:uuid:f81d4fae;ob");
        assert_eq!(p.gr(), Some(Some("urn:uuid:f81d4fae")));
        assert!(p.ob());
        let p = parse_str(";gr");
        assert_eq!(p.gr(), Some(None));
    }

    #[test]
    fn canonical_encode() {
        let mut p = UriParams::new();
        p.set_transport(Transport::Tls);
        p.set_lr();
        assert_eq!(p.to_string(), ";transport=tls;lr");
    }
}
