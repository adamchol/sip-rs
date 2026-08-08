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

    /// URI equivalence for the purposes of SIP.
    ///
    /// SIP URIs compare per RFC 3261 §19.1.4 (see
    /// [`SipUri::equivalent`]); `tel:` URIs per RFC 3966 basic rules (see
    /// [`TelUri::equivalent`]); other URIs compare their scheme
    /// case-insensitively and the remainder byte-exactly. URIs of different
    /// schemes are never equivalent.
    pub fn equivalent(&self, other: &Uri) -> bool {
        match (self, other) {
            (Uri::Sip(a), Uri::Sip(b)) => a.equivalent(b),
            (Uri::Tel(a), Uri::Tel(b)) => a.equivalent(b),
            (Uri::Other(a), Uri::Other(b)) => {
                a.scheme.eq_ignore_ascii_case(&b.scheme) && a.rest == b.rest
            }
            _ => false,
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

    /// RFC 3261 §19.1.4 URI comparison.
    ///
    /// Two SIP URIs are equivalent when:
    ///
    /// - the scheme matches (`sip:` is never equivalent to `sips:`);
    /// - user and password match in percent-decoded form, case-sensitively;
    ///   a userinfo (or password) present in only one URI → not equivalent;
    /// - hosts match (names case-insensitively, address literals by parsed
    ///   address — `[2001:db8::1]` equals `[2001:0db8:0:0:0:0:0:1]`);
    /// - port presence and value match — no default is applied, so
    ///   `sip:h` and `sip:h:5060` are *not* equivalent;
    /// - any uri-parameter appearing in both URIs matches (names and values
    ///   case-insensitive, after percent-decoding); a `transport`, `user`,
    ///   `ttl`, `method` or `maddr` parameter appearing in only one URI →
    ///   not equivalent; any other parameter in only one URI is ignored;
    /// - any header appearing in either URI is present in both, with the
    ///   percent-decoded name matching case-insensitively and the
    ///   percent-decoded value matching case-sensitively.
    ///
    /// Note this relation is not transitive (ignored one-sided parameters),
    /// so it cannot back `PartialEq`/`Hash`; for map keys use
    /// [`canonical_aor`](SipUri::canonical_aor).
    pub fn equivalent(&self, other: &SipUri) -> bool {
        if self.secure != other.secure {
            return false;
        }
        match (&self.user, &other.user) {
            (None, None) => {}
            (Some(a), Some(b)) => {
                if a.user_decoded() != b.user_decoded() {
                    return false;
                }
                match (&a.password, &b.password) {
                    (None, None) => {}
                    (Some(x), Some(y)) => {
                        if parser::percent_decode(x) != parser::percent_decode(y) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
        if self.host_port != other.host_port {
            return false;
        }
        for (mine, theirs) in [(&self.params, &other.params), (&other.params, &self.params)] {
            for p in mine.iter() {
                let name = parser::percent_decode(p.name());
                match find_uri_param(theirs, &name) {
                    Some(q) => {
                        if !uri_params_match(p, q) {
                            return false;
                        }
                    }
                    None if is_significant_uri_param(&name) => return false,
                    None => {}
                }
            }
        }
        for (mine, theirs) in [
            (&self.headers, &other.headers),
            (&other.headers, &self.headers),
        ] {
            for h in mine.iter() {
                let matched = theirs.iter().any(|g| {
                    g.name_decoded().eq_ignore_ascii_case(&h.name_decoded())
                        && g.value_decoded() == h.value_decoded()
                });
                if !matched {
                    return false;
                }
            }
        }
        true
    }

    /// A normalized copy suitable as a registrar address-of-record key:
    /// keeps the `sips:` flag, the percent-decoded user (re-encoded
    /// canonically; any password is dropped), the canonical host
    /// ([`Host::canonical`]: lowercased name / normalized IP literal) and
    /// the port as-is (present or absent); strips all uri-parameters and
    /// headers.
    ///
    /// Two URIs whose `canonical_aor()`s are `==` (derived `PartialEq`) are
    /// equivalent for AOR purposes; conversely, [`equivalent`](SipUri::equivalent)
    /// URIs always produce `==` canonical AORs. The result encodes back to a
    /// valid URI (`canonical_aor().to_string()` works as a text key).
    pub fn canonical_aor(&self) -> SipUri {
        SipUri {
            secure: self.secure,
            user: self.user.as_ref().map(|u| UserInfo::new(&u.user_decoded())),
            host_port: HostPort {
                host: self.host_port.host.canonical(),
                port: self.host_port.port,
            },
            params: UriParams::new(),
            headers: UriHeaders::new(),
        }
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

/// Parameters that must appear in both URIs to be §19.1.4-equivalent.
fn is_significant_uri_param(decoded_name: &str) -> bool {
    ["transport", "user", "ttl", "method", "maddr"]
        .iter()
        .any(|s| decoded_name.eq_ignore_ascii_case(s))
}

/// Finds a parameter by its percent-decoded name, case-insensitively.
fn find_uri_param<'a>(params: &'a UriParams, decoded_name: &str) -> Option<&'a UriParam> {
    params
        .iter()
        .find(|p| parser::percent_decode(p.name()).eq_ignore_ascii_case(decoded_name))
}

/// The percent-decoded value a parameter compares by (`None` for flags).
fn uri_param_cmp_value(p: &UriParam) -> Option<Cow<'_, str>> {
    match p {
        UriParam::Transport(t) => Some(Cow::Borrowed(t.as_uri_param())),
        UriParam::User(u) => Some(Cow::Borrowed(u.as_str())),
        UriParam::Method(m) => Some(Cow::Borrowed(m.as_str())),
        UriParam::Ttl(t) => Some(Cow::Owned(t.to_string())),
        UriParam::Maddr(h) => Some(Cow::Borrowed(h.as_str())),
        UriParam::Lr | UriParam::Ob | UriParam::Gr(None) => None,
        UriParam::Gr(Some(v)) => Some(parser::percent_decode(v)),
        UriParam::Other(_, v) => v.as_deref().map(parser::percent_decode),
    }
}

/// §19.1.4 value comparison for two same-named parameters: values compare
/// case-insensitively after percent-decoding; a flag only matches a flag.
/// `maddr` hosts compare as hosts (IP literals by address).
fn uri_params_match(a: &UriParam, b: &UriParam) -> bool {
    if let (UriParam::Maddr(x), UriParam::Maddr(y)) = (a, b) {
        return x == y;
    }
    match (uri_param_cmp_value(a), uri_param_cmp_value(b)) {
        (Some(x), Some(y)) => x.eq_ignore_ascii_case(&y),
        (None, None) => true,
        _ => false,
    }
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

    fn sip(s: &str) -> SipUri {
        s.parse().unwrap()
    }

    #[test]
    fn equivalent_userinfo_password() {
        // decoded, case-sensitive
        assert!(sip("sip:%61lice@x.com").equivalent(&sip("sip:alice@x.com")));
        assert!(!sip("sip:Alice@x.com").equivalent(&sip("sip:alice@x.com")));
        assert!(!sip("sip:alice@x.com").equivalent(&sip("sip:x.com")));
        assert!(sip("sip:a:pw@x.com").equivalent(&sip("sip:a:pw@x.com")));
        assert!(!sip("sip:a:pw@x.com").equivalent(&sip("sip:a:PW@x.com")));
        assert!(!sip("sip:a:pw@x.com").equivalent(&sip("sip:a@x.com")));
    }

    #[test]
    fn equivalent_scheme_and_host() {
        assert!(!sip("sips:a@x.com").equivalent(&sip("sip:a@x.com")));
        assert!(sip("sip:a@X.CoM").equivalent(&sip("sip:a@x.com")));
        // IPv6 textual variants compare by address
        assert!(sip("sip:a@[2001:db8::1]").equivalent(&sip("sip:a@[2001:0db8:0:0:0:0:0:1]")));
        assert!(!sip("sip:a@[2001:db8::1]").equivalent(&sip("sip:a@[2001:db8::2]")));
    }

    #[test]
    fn equivalent_port_presence() {
        assert!(!sip("sip:a@x.com").equivalent(&sip("sip:a@x.com:5060")));
        assert!(sip("sip:a@x.com:5060").equivalent(&sip("sip:a@x.com:5060")));
        assert!(!sip("sip:a@x.com:5060").equivalent(&sip("sip:a@x.com:5061")));
    }

    #[test]
    fn equivalent_params() {
        // significant param in only one URI
        for p in [
            "transport=udp",
            "user=phone",
            "ttl=15",
            "method=INVITE",
            "maddr=x.com",
        ] {
            let with = sip(&format!("sip:a@x.com;{p}"));
            assert!(!with.equivalent(&sip("sip:a@x.com")), ";{p}");
            assert!(!sip("sip:a@x.com").equivalent(&with), ";{p}");
            assert!(with.equivalent(&with.clone()), ";{p}");
        }
        // other params in only one URI are ignored; values case-insensitive
        assert!(sip("sip:a@x.com;newparam=5").equivalent(&sip("sip:a@x.com;security=on")));
        assert!(sip("sip:a@x.com;foo=Bar").equivalent(&sip("sip:a@x.com;FOO=bar")));
        assert!(!sip("sip:a@x.com;foo=bar").equivalent(&sip("sip:a@x.com;foo=baz")));
        // flag vs valued param of the same name
        assert!(!sip("sip:a@x.com;foo").equivalent(&sip("sip:a@x.com;foo=1")));
        assert!(sip("sip:a@x.com;lr").equivalent(&sip("sip:a@x.com;lr")));
        // maddr IP literals compare by address
        assert!(
            sip("sip:a@x.com;maddr=[2001:db8::1]")
                .equivalent(&sip("sip:a@x.com;maddr=[2001:0db8::1]"))
        );
    }

    #[test]
    fn equivalent_headers() {
        assert!(!sip("sip:a@x.com").equivalent(&sip("sip:a@x.com?Subject=x")));
        assert!(!sip("sip:a@x.com?Subject=x").equivalent(&sip("sip:a@x.com")));
        // name case-insensitive, value case-sensitive, both decoded
        assert!(sip("sip:a@x.com?subject=x").equivalent(&sip("sip:a@x.com?SUBJECT=x")));
        assert!(!sip("sip:a@x.com?subject=X").equivalent(&sip("sip:a@x.com?subject=x")));
        assert!(sip("sip:a@x.com?subject=a%20b").equivalent(&sip("sip:a@x.com?subject=a%20b")));
    }

    #[test]
    fn canonical_aor_normalizes() {
        let aor =
            sip("sips:%61lice:secret@AtLanTa.CoM:5061;transport=tls;lr?Subject=x").canonical_aor();
        assert!(aor.secure);
        assert!(aor.params.is_empty() && aor.headers.is_empty());
        assert!(aor.user.as_ref().unwrap().password.is_none());
        assert_eq!(aor.to_string(), "sips:alice@atlanta.com:5061");
        // round-trips through parse to an equal value
        assert_eq!(aor.to_string().parse::<SipUri>().unwrap(), aor);
    }

    #[test]
    fn canonical_aor_equal_iff_aor_equivalent() {
        // equivalent URIs -> == canonical AORs
        let a = sip("sip:%61lice@AtLanTa.CoM;transport=TCP");
        let b = sip("sip:alice@atlanta.com;Transport=tcp;newparam=5");
        assert!(a.equivalent(&b));
        assert_eq!(a.canonical_aor(), b.canonical_aor());
        // IPv6 textual variants collapse
        assert_eq!(
            sip("sip:a@[2001:db8::1]").canonical_aor(),
            sip("sip:a@[2001:0db8:0:0:0:0:0:1]").canonical_aor()
        );
        // port presence and user case still distinguish
        assert_ne!(
            sip("sip:a@x.com").canonical_aor(),
            sip("sip:a@x.com:5060").canonical_aor()
        );
        assert_ne!(
            sip("sip:Alice@x.com").canonical_aor(),
            sip("sip:alice@x.com").canonical_aor()
        );
        // decoded user re-encodes canonically and stays valid
        let esc = sip("sip:alice%20wonder@x.com").canonical_aor();
        assert_eq!(esc.to_string(), "sip:alice%20wonder@x.com");
    }
}
