//! URI types: [`Uri`], [`SipUri`], [`TelUri`], [`GenericUri`].

mod headers;
mod host;
mod params;
mod tel;

pub use headers::{UriHeader, UriHeaders};
pub use host::{Host, HostKind, HostPort};
pub use params::{Transport, UriParam, UriParams, UserParam};
pub use tel::TelUri;

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::parser::{self, Scanner};
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;

/// Any URI that can appear in a SIP message: `sip:`/`sips:`, `tel:`, or an
/// arbitrary absolute URI (`http:`, `mailto:`, `urn:`, …).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Uri {
    /// A `sip:` or `sips:` URI.
    Sip(SipUri),
    /// A `tel:` URI (RFC 3966).
    Tel(TelUri),
    /// Any other absolute URI, split into scheme and opaque remainder.
    Other(GenericUri),
}

impl Uri {
    /// The URI scheme (`sip`, `sips`, `tel`, or whatever the generic URI has).
    pub fn scheme(&self) -> &str {
        match self {
            Uri::Sip(u) if u.secure => "sips",
            Uri::Sip(_) => "sip",
            Uri::Tel(_) => "tel",
            Uri::Other(u) => u.scheme.as_str(),
        }
    }

    /// The SIP URI, if this is one.
    pub fn sip(&self) -> Option<&SipUri> {
        match self {
            Uri::Sip(u) => Some(u),
            _ => None,
        }
    }

    /// Mutable access to the SIP URI, if this is one.
    pub fn sip_mut(&mut self) -> Option<&mut SipUri> {
        match self {
            Uri::Sip(u) => Some(u),
            _ => None,
        }
    }

    /// The `tel:` URI, if this is one.
    pub fn tel(&self) -> Option<&TelUri> {
        match self {
            Uri::Tel(u) => Some(u),
            _ => None,
        }
    }

    /// Parses any URI. `full` controls whether `;params` and `?headers`
    /// belong to the URI: true inside `<...>` and for Request-URIs, false
    /// for a bare addr-spec in From/To/Contact where trailing `;params`
    /// belong to the *header* (RFC 3261 §20.10).
    pub(crate) fn parse(s: &mut Scanner, full: bool) -> Result<Uri, ParseError> {
        if s.eat_str_ci("sips:") {
            return Ok(Uri::Sip(SipUri::parse_after_scheme(s, true, full)?));
        }
        if s.eat_str_ci("sip:") {
            return Ok(Uri::Sip(SipUri::parse_after_scheme(s, false, full)?));
        }
        if s.eat_str_ci("tel:") {
            return Ok(Uri::Tel(TelUri::parse(s)?));
        }
        Ok(Uri::Other(GenericUri::parse(s, full)?))
    }
}

impl core::str::FromStr for Uri {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, |sc| Uri::parse(sc, true))
    }
}

impl From<SipUri> for Uri {
    fn from(u: SipUri) -> Uri {
        Uri::Sip(u)
    }
}

impl From<TelUri> for Uri {
    fn from(u: TelUri) -> Uri {
        Uri::Tel(u)
    }
}

impl Encode for Uri {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            Uri::Sip(u) => u.encode(out),
            Uri::Tel(u) => u.encode(out),
            Uri::Other(u) => u.encode(out),
        }
    }
}

/// The user part of a [`SipUri`] (`alice` in `sip:alice@example.com`).
///
/// `user` and `password` are kept in wire (percent-encoded) form; use
/// [`user_decoded`](UserInfo::user_decoded) for the logical value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInfo {
    /// Percent-encoded user part.
    pub user: ByteStr,
    /// Percent-encoded password, if present (deprecated by RFC 3261 but
    /// seen on the wire).
    pub password: Option<ByteStr>,
}

impl UserInfo {
    /// Creates a user part from a logical (unencoded) string; characters
    /// outside the RFC 3261 `user` charset are percent-encoded.
    pub fn new(user: &str) -> UserInfo {
        UserInfo {
            user: ByteStr::from(parser::percent_encode(user, is_user_char).into_owned()),
            password: None,
        }
    }

    /// The user part with percent-escapes decoded.
    pub fn user_decoded(&self) -> Cow<'_, str> {
        parser::percent_decode(&self.user)
    }
}

impl Encode for UserInfo {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.user.as_bytes());
        if let Some(pw) = &self.password {
            out.put_u8(b':');
            out.put_slice(pw.as_bytes());
        }
    }
}

/// A `sip:` or `sips:` URI (RFC 3261 §19.1).
///
/// ```
/// use sip_rs::{SipUri, Transport};
///
/// let uri: SipUri = "sips:alice@atlanta.com:5061;transport=tls".parse().unwrap();
/// assert!(uri.secure);
/// assert_eq!(uri.user.as_ref().unwrap().user, "alice");
/// assert_eq!(uri.host_port.port, Some(5061));
/// assert_eq!(uri.params.transport(), Some(&Transport::Tls));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SipUri {
    /// `true` for `sips:` (SIP over TLS end-to-end), `false` for `sip:`.
    pub secure: bool,
    /// The optional user part before `@`.
    pub user: Option<UserInfo>,
    /// Host and optional port.
    pub host_port: HostPort,
    /// URI parameters (`;transport=`, `;lr`, …).
    pub params: UriParams,
    /// Embedded headers (`?Replaces=...`).
    pub headers: UriHeaders,
}

impl SipUri {
    /// A plain `sip:` URI for a host.
    pub fn new(host_port: impl Into<HostPort>) -> SipUri {
        SipUri {
            secure: false,
            user: None,
            host_port: host_port.into(),
            params: UriParams::new(),
            headers: UriHeaders::new(),
        }
    }

    /// A `sips:` URI for a host.
    pub fn sips(host_port: impl Into<HostPort>) -> SipUri {
        SipUri {
            secure: true,
            ..SipUri::new(host_port)
        }
    }

    /// Sets the user part (percent-encoding it as needed).
    pub fn with_user(mut self, user: &str) -> SipUri {
        self.user = Some(UserInfo::new(user));
        self
    }

    /// Sets `;transport=`.
    pub fn with_transport(mut self, transport: Transport) -> SipUri {
        self.params.set_transport(transport);
        self
    }

    /// The host.
    pub fn host(&self) -> &Host {
        &self.host_port.host
    }

    /// The explicit port, if any.
    pub fn port(&self) -> Option<u16> {
        self.host_port.port
    }

    /// Parses the part after `sip:`/`sips:`.
    pub(crate) fn parse_after_scheme(
        s: &mut Scanner,
        secure: bool,
        full: bool,
    ) -> Result<SipUri, ParseError> {
        let user = parse_userinfo(s)?;
        let host_port = HostPort::parse(s)?;
        let (params, headers) = if full {
            (UriParams::parse(s)?, UriHeaders::parse(s)?)
        } else {
            (UriParams::new(), UriHeaders::new())
        };
        Ok(SipUri {
            secure,
            user,
            host_port,
            params,
            headers,
        })
    }
}

impl core::str::FromStr for SipUri {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, |sc| {
            let secure = if sc.eat_str_ci("sips:") {
                true
            } else if sc.eat_str_ci("sip:") {
                false
            } else {
                return Err(sc.err(ParseErrorKind::InvalidUriScheme));
            };
            SipUri::parse_after_scheme(sc, secure, true)
        })
    }
}

impl Encode for SipUri {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(if self.secure { b"sips:" } else { b"sip:" });
        if let Some(user) = &self.user {
            user.encode(out);
            out.put_u8(b'@');
        }
        self.host_port.encode(out);
        self.params.encode(out);
        self.headers.encode(out);
    }
}

/// `user` charset: unreserved / escaped / `& = + $ , ; ? /`.
fn is_user_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' // mark
            | b'&' | b'=' | b'+' | b'$' | b',' | b';' | b'?' | b'/' // user-unreserved
            | b'%'
        )
}

/// `password` charset: unreserved / escaped / `& = + $ ,`.
fn is_password_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_'
                | b'.'
                | b'!'
                | b'~'
                | b'*'
                | b'\''
                | b'('
                | b')'
                | b'&'
                | b'='
                | b'+'
                | b'$'
                | b','
                | b'%'
        )
}

/// Tries `[ user [ ":" password ] "@" ]`; rewinds and returns `None` when no
/// `@` follows (the scanned text was actually the host).
fn parse_userinfo(s: &mut Scanner) -> Result<Option<UserInfo>, ParseError> {
    let checkpoint = s.pos();
    let user = s.take_while(is_user_char);
    if user.is_empty() {
        s.set_pos(checkpoint);
        return Ok(None);
    }
    let password = if s.eat(b':') {
        Some(s.take_while(is_password_char))
    } else {
        None
    };
    if s.eat(b'@') {
        Ok(Some(UserInfo { user, password }))
    } else {
        s.set_pos(checkpoint);
        Ok(None)
    }
}

/// An absolute URI of a scheme this library doesn't model (`http:`,
/// `mailto:`, `urn:`, …): the scheme plus the opaque remainder, verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericUri {
    /// The scheme (without the `:`).
    pub scheme: ByteStr,
    /// Everything after the `:`, verbatim.
    pub rest: ByteStr,
}

impl GenericUri {
    pub(crate) fn parse(s: &mut Scanner, full: bool) -> Result<GenericUri, ParseError> {
        let start = s.pos();
        let scheme = s.take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if scheme.is_empty() || !scheme.as_bytes()[0].is_ascii_alphabetic() {
            return Err(ParseError::new(ParseErrorKind::InvalidUriScheme, start));
        }
        s.expect(b':')
            .map_err(|_| ParseError::new(ParseErrorKind::InvalidUriScheme, start))?;
        let rest = s.take_while(|b| {
            b > 0x20
                && b != 0x7f
                && b != b'>'
                && b != b'"'
                && (full || !matches!(b, b';' | b',' | b'?'))
        });
        if rest.is_empty() {
            return Err(s.err(ParseErrorKind::MissingElement("URI body")));
        }
        Ok(GenericUri { scheme, rest })
    }
}

impl Encode for GenericUri {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.scheme.as_bytes());
        out.put_u8(b':');
        out.put_slice(self.rest.as_bytes());
    }
}

impl_display_via_encode!(Uri, SipUri, GenericUri, UserInfo);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_sip_uri_round_trip() {
        let text = "sip:alice:secret@atlanta.com:5060;transport=tcp;lr?Subject=Project%20X&Priority=urgent";
        let uri: SipUri = text.parse().unwrap();
        assert_eq!(uri.user.as_ref().unwrap().user, "alice");
        assert_eq!(
            uri.user.as_ref().unwrap().password.as_ref().unwrap(),
            "secret"
        );
        assert_eq!(uri.host().as_str(), "atlanta.com");
        assert_eq!(uri.port(), Some(5060));
        assert_eq!(uri.params.transport(), Some(&Transport::Tcp));
        assert!(uri.params.lr());
        assert_eq!(uri.headers.get_decoded("subject").unwrap(), "Project X");
        assert_eq!(uri.to_string(), text);
    }

    #[test]
    fn no_userinfo() {
        let uri: SipUri = "sip:registrar.biloxi.com".parse().unwrap();
        assert!(uri.user.is_none());
        assert_eq!(uri.host().as_str(), "registrar.biloxi.com");
    }

    #[test]
    fn escaped_user() {
        let uri: SipUri = "sip:alice%20wonder@example.com".parse().unwrap();
        assert_eq!(uri.user.as_ref().unwrap().user_decoded(), "alice wonder");
        // builder path encodes
        let built =
            SipUri::new(HostPort::new(Host::new("example.com").unwrap())).with_user("alice wonder");
        assert_eq!(built.to_string(), "sip:alice%20wonder@example.com");
    }

    #[test]
    fn ipv6_uri() {
        let uri: SipUri = "sip:bob@[2001:db8::10]:5070;transport=udp".parse().unwrap();
        assert_eq!(uri.host().as_str(), "[2001:db8::10]");
        assert_eq!(uri.port(), Some(5070));
        assert_eq!(uri.to_string(), "sip:bob@[2001:db8::10]:5070;transport=udp");
    }

    #[test]
    fn uri_dispatch() {
        assert!(matches!("sips:a@b.com".parse::<Uri>().unwrap(), Uri::Sip(u) if u.secure));
        assert!(matches!(
            "tel:+13125551212".parse::<Uri>().unwrap(),
            Uri::Tel(_)
        ));
        let http = "http://www.example.com/alice/photo.jpg"
            .parse::<Uri>()
            .unwrap();
        assert_eq!(http.scheme(), "http");
        assert_eq!(http.to_string(), "http://www.example.com/alice/photo.jpg");
    }

    #[test]
    fn user_charset_semicolons() {
        // RFC 4475: unusual but legal chars in user part
        let uri: SipUri = "sip:user;par=u%40example.net@example.com".parse().unwrap();
        assert_eq!(uri.user.as_ref().unwrap().user, "user;par=u%40example.net");
        assert_eq!(uri.host().as_str(), "example.com");
    }

    #[test]
    fn rejects_junk() {
        assert!("".parse::<Uri>().is_err());
        assert!("sip:".parse::<SipUri>().is_err());
        assert!("1http:foo".parse::<Uri>().is_err());
    }
}
