//! Authentication headers (RFC 3261 §20.6/§20.27/§20.28/§20.44, digest
//! scheme updated by RFC 8760): [`Credentials`], [`Challenge`],
//! [`DigestCredentials`], [`DigestChallenge`], [`AuthenticationInfo`].
//!
//! Auth parameters are comma-separated (`Digest username="bob", realm="x"`),
//! unlike the semicolon parameters used everywhere else in SIP.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::params::{Param, ParamValue};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// A digest algorithm token (RFC 7616 / RFC 8760).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Algorithm {
    /// `MD5` (the RFC 3261 default).
    Md5,
    /// `MD5-sess`
    Md5Sess,
    /// `SHA-256` (RFC 8760)
    Sha256,
    /// `SHA-256-sess`
    Sha256Sess,
    /// `SHA-512-256` (RFC 8760)
    Sha512_256,
    /// `SHA-512-256-sess`
    Sha512_256Sess,
    /// Any other token, preserved verbatim.
    Other(ByteStr),
}

impl Algorithm {
    /// The canonical wire form.
    pub fn as_str(&self) -> &str {
        match self {
            Algorithm::Md5 => "MD5",
            Algorithm::Md5Sess => "MD5-sess",
            Algorithm::Sha256 => "SHA-256",
            Algorithm::Sha256Sess => "SHA-256-sess",
            Algorithm::Sha512_256 => "SHA-512-256",
            Algorithm::Sha512_256Sess => "SHA-512-256-sess",
            Algorithm::Other(s) => s.as_str(),
        }
    }

    /// Parses an algorithm token, case-insensitively.
    pub fn from_token(token: ByteStr) -> Algorithm {
        if token.eq_ignore_ascii_case("MD5") {
            Algorithm::Md5
        } else if token.eq_ignore_ascii_case("MD5-sess") {
            Algorithm::Md5Sess
        } else if token.eq_ignore_ascii_case("SHA-256") {
            Algorithm::Sha256
        } else if token.eq_ignore_ascii_case("SHA-256-sess") {
            Algorithm::Sha256Sess
        } else if token.eq_ignore_ascii_case("SHA-512-256") {
            Algorithm::Sha512_256
        } else if token.eq_ignore_ascii_case("SHA-512-256-sess") {
            Algorithm::Sha512_256Sess
        } else {
            Algorithm::Other(token)
        }
    }
}

/// A quality-of-protection token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Qop {
    /// `auth` — authentication only.
    Auth,
    /// `auth-int` — authentication with integrity protection.
    AuthInt,
    /// Any other token.
    Other(ByteStr),
}

impl Qop {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            Qop::Auth => "auth",
            Qop::AuthInt => "auth-int",
            Qop::Other(s) => s.as_str(),
        }
    }

    /// Parses a qop token, case-insensitively.
    pub fn from_token(token: ByteStr) -> Qop {
        if token.eq_ignore_ascii_case("auth") {
            Qop::Auth
        } else if token.eq_ignore_ascii_case("auth-int") {
            Qop::AuthInt
        } else {
            Qop::Other(token)
        }
    }
}

/// The value of `Authorization` / `Proxy-Authorization`: credentials
/// presented by a client.
// Digest is by far the common case; boxing it would trade an allocation on
// every parsed Authorization for a smaller rare-case variant.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Digest credentials.
    Digest(DigestCredentials),
    /// Any other scheme, with its comma-separated parameters.
    Other {
        /// The scheme token.
        scheme: ByteStr,
        /// The auth parameters.
        params: AuthParams,
    },
}

impl Credentials {
    /// The digest credentials, if this uses the digest scheme.
    pub fn digest(&self) -> Option<&DigestCredentials> {
        match self {
            Credentials::Digest(d) => Some(d),
            Credentials::Other { .. } => None,
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Credentials, ParseError> {
        s.skip_lws();
        let scheme = s.take_token()?;
        s.skip_lws();
        let params = AuthParams::parse(s)?;
        if scheme.eq_ignore_ascii_case("Digest") {
            Ok(Credentials::Digest(DigestCredentials::from_params(params)))
        } else {
            Ok(Credentials::Other { scheme, params })
        }
    }
}

impl Encode for Credentials {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            Credentials::Digest(d) => d.encode(out),
            Credentials::Other { scheme, params } => {
                out.put_slice(scheme.as_bytes());
                out.put_u8(b' ');
                params.encode(out);
            }
        }
    }
}

/// The value of `WWW-Authenticate` / `Proxy-Authenticate`: a challenge
/// issued by a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Challenge {
    /// A digest challenge.
    Digest(DigestChallenge),
    /// Any other scheme.
    Other {
        /// The scheme token.
        scheme: ByteStr,
        /// The auth parameters.
        params: AuthParams,
    },
}

impl Challenge {
    /// The digest challenge, if this uses the digest scheme.
    pub fn digest(&self) -> Option<&DigestChallenge> {
        match self {
            Challenge::Digest(d) => Some(d),
            Challenge::Other { .. } => None,
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Challenge, ParseError> {
        s.skip_lws();
        let scheme = s.take_token()?;
        s.skip_lws();
        let params = AuthParams::parse(s)?;
        if scheme.eq_ignore_ascii_case("Digest") {
            Ok(Challenge::Digest(DigestChallenge::from_params(params)))
        } else {
            Ok(Challenge::Other { scheme, params })
        }
    }
}

impl Encode for Challenge {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            Challenge::Digest(d) => d.encode(out),
            Challenge::Other { scheme, params } => {
                out.put_slice(scheme.as_bytes());
                out.put_u8(b' ');
                params.encode(out);
            }
        }
    }
}

/// Digest credentials (`Authorization: Digest username="bob", ...`).
///
/// Every field is optional because real-world traffic omits arbitrary
/// subsets; [`missing_required`](DigestCredentials::missing_required) checks
/// RFC-required presence. Quoted values are stored unescaped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DigestCredentials {
    /// `username="bob"`
    pub username: Option<ByteStr>,
    /// `realm="atlanta.com"`
    pub realm: Option<ByteStr>,
    /// `nonce="..."` — the server nonce being answered.
    pub nonce: Option<ByteStr>,
    /// `uri="sip:bob@biloxi.com"` — the digest-uri.
    pub uri: Option<ByteStr>,
    /// `response="..."` — 32 (MD5) or 64 (SHA-256) lowercase hex digits.
    pub response: Option<ByteStr>,
    /// `algorithm=MD5`
    pub algorithm: Option<Algorithm>,
    /// `cnonce="..."` — client nonce (required with qop).
    pub cnonce: Option<ByteStr>,
    /// `opaque="..."` — echoed from the challenge.
    pub opaque: Option<ByteStr>,
    /// `qop=auth`
    pub qop: Option<Qop>,
    /// `nc=00000001` — nonce count, 8 hex digits, kept raw
    /// ([`nonce_count`](DigestCredentials::nonce_count) parses it).
    pub nc: Option<ByteStr>,
    /// Any other parameters (`userhash`, `auts`, …).
    pub params: AuthParams,
}

impl DigestCredentials {
    /// The nonce count as a number.
    pub fn nonce_count(&self) -> Option<u32> {
        u32::from_str_radix(self.nc.as_deref()?, 16).ok()
    }

    /// The RFC-required fields that are missing (empty when complete).
    pub fn missing_required(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        for (name, present) in [
            ("username", self.username.is_some()),
            ("realm", self.realm.is_some()),
            ("nonce", self.nonce.is_some()),
            ("uri", self.uri.is_some()),
            ("response", self.response.is_some()),
        ] {
            if !present {
                missing.push(name);
            }
        }
        missing
    }

    fn from_params(params: AuthParams) -> DigestCredentials {
        let mut d = DigestCredentials::default();
        for param in params.0 {
            let (name, value) = param.into_parts();
            let Some(v) = value.as_ref().map(unescaped) else {
                d.params.0.push(rebuild(name, value));
                continue;
            };
            if eq_ci(&name, "username") {
                d.username = Some(v);
            } else if eq_ci(&name, "realm") {
                d.realm = Some(v);
            } else if eq_ci(&name, "nonce") {
                d.nonce = Some(v);
            } else if eq_ci(&name, "uri") {
                d.uri = Some(v);
            } else if eq_ci(&name, "response") {
                d.response = Some(v);
            } else if eq_ci(&name, "algorithm") {
                d.algorithm = Some(Algorithm::from_token(v));
            } else if eq_ci(&name, "cnonce") {
                d.cnonce = Some(v);
            } else if eq_ci(&name, "opaque") {
                d.opaque = Some(v);
            } else if eq_ci(&name, "qop") {
                d.qop = Some(Qop::from_token(v));
            } else if eq_ci(&name, "nc") {
                d.nc = Some(v);
            } else {
                d.params.0.push(rebuild(name, value));
            }
        }
        d
    }
}

impl Encode for DigestCredentials {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(b"Digest ");
        let mut w = AuthWriter::new(out);
        w.quoted_opt("username", &self.username);
        w.quoted_opt("realm", &self.realm);
        w.quoted_opt("nonce", &self.nonce);
        w.quoted_opt("uri", &self.uri);
        w.quoted_opt("response", &self.response);
        if let Some(a) = &self.algorithm {
            w.token("algorithm", a.as_str());
        }
        w.quoted_opt("cnonce", &self.cnonce);
        w.quoted_opt("opaque", &self.opaque);
        if let Some(q) = &self.qop {
            w.token("qop", q.as_str());
        }
        if let Some(nc) = &self.nc {
            w.token("nc", nc);
        }
        w.rest(&self.params);
    }
}

/// A digest challenge (`WWW-Authenticate: Digest realm="...", ...`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DigestChallenge {
    /// `realm="atlanta.com"` — shown to the user, scopes credentials.
    pub realm: Option<ByteStr>,
    /// `domain="sip:boxesbybob.com"` — URIs the same credentials apply to.
    pub domain: Option<ByteStr>,
    /// `nonce="..."` — server nonce the client must answer.
    pub nonce: Option<ByteStr>,
    /// `opaque="..."` — server state echoed back unchanged.
    pub opaque: Option<ByteStr>,
    /// `stale=true` — the nonce expired but the credentials were valid, so
    /// the client can retry without re-prompting the user.
    pub stale: Option<bool>,
    /// `algorithm=MD5`
    pub algorithm: Option<Algorithm>,
    /// `qop="auth,auth-int"` — offered protection levels.
    pub qop: Vec<Qop>,
    /// Any other parameters (`charset`, `userhash`, …).
    pub params: AuthParams,
}

impl DigestChallenge {
    /// A minimal challenge for a realm and nonce.
    pub fn new(realm: impl Into<ByteStr>, nonce: impl Into<ByteStr>) -> DigestChallenge {
        DigestChallenge {
            realm: Some(realm.into()),
            nonce: Some(nonce.into()),
            ..DigestChallenge::default()
        }
    }

    fn from_params(params: AuthParams) -> DigestChallenge {
        let mut d = DigestChallenge::default();
        for param in params.0 {
            let (name, value) = param.into_parts();
            let Some(v) = value.as_ref().map(unescaped) else {
                d.params.0.push(rebuild(name, value));
                continue;
            };
            if eq_ci(&name, "realm") {
                d.realm = Some(v);
            } else if eq_ci(&name, "domain") {
                d.domain = Some(v);
            } else if eq_ci(&name, "nonce") {
                d.nonce = Some(v);
            } else if eq_ci(&name, "opaque") {
                d.opaque = Some(v);
            } else if eq_ci(&name, "stale") {
                if v.eq_ignore_ascii_case("true") {
                    d.stale = Some(true);
                } else if v.eq_ignore_ascii_case("false") {
                    d.stale = Some(false);
                } else {
                    d.params.0.push(Param::new("stale", ParamValue::token(v)));
                }
            } else if eq_ci(&name, "algorithm") {
                d.algorithm = Some(Algorithm::from_token(v));
            } else if eq_ci(&name, "qop") {
                d.qop = v
                    .split(',')
                    .map(|q| Qop::from_token(ByteStr::from(q.trim())))
                    .collect();
            } else {
                d.params.0.push(rebuild(name, value));
            }
        }
        d
    }
}

impl Encode for DigestChallenge {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(b"Digest ");
        let mut w = AuthWriter::new(out);
        w.quoted_opt("realm", &self.realm);
        w.quoted_opt("domain", &self.domain);
        w.quoted_opt("nonce", &self.nonce);
        w.quoted_opt("opaque", &self.opaque);
        if let Some(stale) = self.stale {
            w.token("stale", if stale { "true" } else { "false" });
        }
        if let Some(a) = &self.algorithm {
            w.token("algorithm", a.as_str());
        }
        if !self.qop.is_empty() {
            let list = self
                .qop
                .iter()
                .map(Qop::as_str)
                .collect::<Vec<_>>()
                .join(",");
            w.quoted("qop", &list);
        }
        w.rest(&self.params);
    }
}

/// The `Authentication-Info` header (RFC 3261 §20.6): success info such as
/// the next nonce. No scheme prefix.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthenticationInfo {
    /// `nextnonce="..."` — nonce for the next request.
    pub nextnonce: Option<ByteStr>,
    /// `qop=auth`
    pub qop: Option<Qop>,
    /// `rspauth="..."` — mutual-authentication response digest.
    pub rspauth: Option<ByteStr>,
    /// `cnonce="..."`
    pub cnonce: Option<ByteStr>,
    /// `nc=00000001`, kept raw.
    pub nc: Option<ByteStr>,
    /// Any other parameters.
    pub params: AuthParams,
}

impl AuthenticationInfo {
    pub(crate) fn parse(s: &mut Scanner) -> Result<AuthenticationInfo, ParseError> {
        let params = AuthParams::parse(s)?;
        let mut a = AuthenticationInfo::default();
        for param in params.0 {
            let (name, value) = param.into_parts();
            let Some(v) = value.as_ref().map(unescaped) else {
                a.params.0.push(rebuild(name, value));
                continue;
            };
            if eq_ci(&name, "nextnonce") {
                a.nextnonce = Some(v);
            } else if eq_ci(&name, "qop") {
                a.qop = Some(Qop::from_token(v));
            } else if eq_ci(&name, "rspauth") {
                a.rspauth = Some(v);
            } else if eq_ci(&name, "cnonce") {
                a.cnonce = Some(v);
            } else if eq_ci(&name, "nc") {
                a.nc = Some(v);
            } else {
                a.params.0.push(rebuild(name, value));
            }
        }
        Ok(a)
    }
}

impl Encode for AuthenticationInfo {
    fn encode(&self, out: &mut BytesMut) {
        let mut w = AuthWriter::new(out);
        w.quoted_opt("nextnonce", &self.nextnonce);
        if let Some(q) = &self.qop {
            w.token("qop", q.as_str());
        }
        w.quoted_opt("rspauth", &self.rspauth);
        w.quoted_opt("cnonce", &self.cnonce);
        if let Some(nc) = &self.nc {
            w.token("nc", nc);
        }
        w.rest(&self.params);
    }
}

fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn unescaped(v: &ParamValue) -> ByteStr {
    ByteStr::from(v.unescaped().into_owned())
}

fn rebuild(name: ByteStr, value: Option<ParamValue>) -> Param {
    match value {
        Some(v) => Param::new(name, v),
        None => Param::flag(name),
    }
}

/// A comma-separated auth parameter list (the wire shape shared by all
/// authentication headers).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthParams(pub(crate) Vec<Param>);

impl AuthParams {
    /// An empty list.
    pub const fn new() -> AuthParams {
        AuthParams(Vec::new())
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &Param> {
        self.0.iter()
    }

    /// The first parameter with this name (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&Param> {
        self.0.iter().find(|p| p.name().eq_ignore_ascii_case(name))
    }

    /// Appends a parameter.
    pub fn push(&mut self, param: Param) {
        self.0.push(param);
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<AuthParams, ParseError> {
        let mut params = AuthParams::new();
        s.skip_lws();
        if s.is_eof() {
            return Ok(params);
        }
        loop {
            s.skip_lws();
            let name = s.take_token()?;
            s.skip_lws();
            s.expect(b'=')
                .map_err(|e| ParseError::new(ParseErrorKind::InvalidParam, e.offset))?;
            s.skip_lws();
            let value = crate::params::parse_param_value(s)?;
            params.0.push(Param::new(name, value));
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b',') {
                s.set_pos(checkpoint);
                break;
            }
        }
        Ok(params)
    }
}

impl Encode for AuthParams {
    fn encode(&self, out: &mut BytesMut) {
        for (i, p) in self.0.iter().enumerate() {
            if i > 0 {
                out.put_slice(b", ");
            }
            p.encode(out);
        }
    }
}

/// Writes `name=value` pairs comma-separated, tracking whether a separator
/// is needed.
struct AuthWriter<'a> {
    out: &'a mut BytesMut,
    first: bool,
}

impl<'a> AuthWriter<'a> {
    fn new(out: &'a mut BytesMut) -> AuthWriter<'a> {
        AuthWriter { out, first: true }
    }

    fn sep(&mut self) {
        if !self.first {
            self.out.put_slice(b", ");
        }
        self.first = false;
    }

    fn quoted(&mut self, name: &str, value: &str) {
        self.sep();
        self.out.put_slice(name.as_bytes());
        self.out.put_u8(b'=');
        self.out.put_u8(b'"');
        self.out
            .put_slice(crate::parser::escape_quoted(value).as_bytes());
        self.out.put_u8(b'"');
    }

    fn quoted_opt(&mut self, name: &str, value: &Option<ByteStr>) {
        if let Some(v) = value {
            self.quoted(name, v);
        }
    }

    fn token(&mut self, name: &str, value: &str) {
        self.sep();
        self.out.put_slice(name.as_bytes());
        self.out.put_u8(b'=');
        self.out.put_slice(value.as_bytes());
    }

    fn rest(&mut self, params: &AuthParams) {
        for p in &params.0 {
            self.sep();
            p.encode(self.out);
        }
    }
}

macro_rules! auth_header {
    ($(#[$doc:meta])* $name:ident($inner:ident)) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(pub $inner);

        impl $name {
            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name($inner::parse(s)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = $inner;

            fn deref(&self) -> &$inner {
                &self.0
            }
        }

        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut $inner {
                &mut self.0
            }
        }

        impl From<$inner> for $name {
            fn from(inner: $inner) -> Self {
                $name(inner)
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                self.0.encode(out);
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                crate::parser::parse_complete(s, Self::parse)
            }
        }

        impl_display_via_encode!($name);
    };
}

auth_header! {
    /// The `Authorization` header: credentials for the realm of the
    /// requested resource.
    Authorization(Credentials)
}
auth_header! {
    /// The `Proxy-Authorization` header: credentials for a proxy on the
    /// path.
    ProxyAuthorization(Credentials)
}
auth_header! {
    /// The `WWW-Authenticate` header: a challenge in a 401 response.
    WwwAuthenticate(Challenge)
}
auth_header! {
    /// The `Proxy-Authenticate` header: a challenge in a 407 response.
    ProxyAuthenticate(Challenge)
}

impl_display_via_encode!(
    Credentials,
    Challenge,
    DigestCredentials,
    DigestChallenge,
    AuthenticationInfo,
    AuthParams
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3261_authorization() {
        let a: Authorization = concat!(
            "Digest username=\"bob\", realm=\"biloxi.com\", ",
            "nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", uri=\"sip:bob@biloxi.com\", ",
            "qop=auth, nc=00000001, cnonce=\"0a4f113b\", ",
            "response=\"6629fae49393a05397450978507c4ef1\", ",
            "opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""
        )
        .parse()
        .unwrap();
        let d = a.digest().unwrap();
        assert_eq!(d.username.as_deref(), Some("bob"));
        assert_eq!(d.realm.as_deref(), Some("biloxi.com"));
        assert_eq!(d.qop, Some(Qop::Auth));
        assert_eq!(d.nonce_count(), Some(1));
        assert!(d.missing_required().is_empty());
    }

    #[test]
    fn credential_round_trip_canonical() {
        let text = concat!(
            "Digest username=\"bob\", realm=\"biloxi.com\", nonce=\"abc\", ",
            "uri=\"sip:bob@biloxi.com\", response=\"deadbeef\", algorithm=SHA-256, ",
            "cnonce=\"xyz\", qop=auth, nc=00000002"
        );
        let a: Authorization = text.parse().unwrap();
        assert_eq!(a.to_string(), text);
        assert_eq!(a.digest().unwrap().algorithm, Some(Algorithm::Sha256));
    }

    #[test]
    fn challenge_with_qop_list_and_stale() {
        let c: WwwAuthenticate = concat!(
            "Digest realm=\"atlanta.com\", domain=\"sip:boxesbybob.com\", ",
            "qop=\"auth,auth-int\", nonce=\"f84f1cec41e6cbe5aea9c8e88d359\", ",
            "opaque=\"\", stale=FALSE, algorithm=MD5"
        )
        .parse()
        .unwrap();
        let d = c.digest().unwrap();
        assert_eq!(d.qop, vec![Qop::Auth, Qop::AuthInt]);
        assert_eq!(d.stale, Some(false));
        assert_eq!(d.opaque.as_deref(), Some(""));
        assert_eq!(d.algorithm, Some(Algorithm::Md5));
    }

    #[test]
    fn other_scheme_preserved() {
        let a: Authorization = "NTLM token=\"abc\", extra=1".parse().unwrap();
        match &a.0 {
            Credentials::Other { scheme, params } => {
                assert_eq!(scheme, "NTLM");
                assert_eq!(
                    params.get("token").unwrap().value().unwrap().unescaped(),
                    "abc"
                );
            }
            _ => panic!("expected other scheme"),
        }
        assert_eq!(a.to_string(), "NTLM token=\"abc\", extra=1");
    }

    #[test]
    fn authentication_info() {
        let a = crate::parser::parse_complete(
            "nextnonce=\"47364c23432d2e131a5fb210812c\", qop=auth, rspauth=\"55\"",
            AuthenticationInfo::parse,
        )
        .unwrap();
        assert_eq!(a.nextnonce.as_deref(), Some("47364c23432d2e131a5fb210812c"));
        assert_eq!(a.qop, Some(Qop::Auth));
    }

    #[test]
    fn escaped_quoted_values_unescape() {
        let a: Authorization = r#"Digest username="say \"hi\"", realm="r""#.parse().unwrap();
        assert_eq!(a.digest().unwrap().username.as_deref(), Some(r#"say "hi""#));
        // re-encode re-escapes
        assert!(a.to_string().contains(r#"username="say \"hi\"""#));
    }
}
