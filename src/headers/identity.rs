//! Cryptographic identity headers: [`Identity`] (RFC 8224, PASSporT/STIR)
//! and the legacy [`IdentityInfo`] (RFC 4474).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::params::Params;
use crate::parser::Scanner;
use crate::uri::Uri;
use bytes::{BufMut, BytesMut};

/// The `Identity` header (RFC 8224): a signed PASSporT protecting the
/// caller identity (STIR/SHAKEN).
///
/// ```
/// use sip_rs::Identity;
///
/// let i: Identity = "eyJhbGciOiJFUzI1NiJ9..VLBCIVDDFF;info=<https://cert.example.org/cert.cer>;alg=ES256;ppt=shaken"
///     .parse()
///     .unwrap();
/// assert_eq!(i.ppt(), Some("shaken"));
/// assert_eq!(i.alg(), Some("ES256"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The signed identity digest / full-form PASSporT (base64url with `.`
    /// separators), verbatim.
    pub signed: ByteStr,
    /// Parameters (`;info=`, `;alg=`, `;ppt=`, …), in wire order.
    pub params: Params,
}

impl Identity {
    /// Creates an `Identity` from a signed PASSporT string.
    pub fn new(signed: impl Into<ByteStr>) -> Identity {
        Identity {
            signed: signed.into(),
            params: Params::new(),
        }
    }

    /// The `;info=` URI (certificate location), with its angle brackets
    /// stripped.
    pub fn info(&self) -> Option<&str> {
        let raw = self.params.value_of("info")?;
        Some(
            raw.strip_prefix('<')
                .and_then(|r| r.strip_suffix('>'))
                .unwrap_or(raw),
        )
    }

    /// The `;alg=` signing algorithm (`ES256`).
    pub fn alg(&self) -> Option<&str> {
        self.params.value_of("alg")
    }

    /// The `;ppt=` PASSporT extension (`shaken`, `div`, `rph`, …).
    pub fn ppt(&self) -> Option<&str> {
        self.params.value_of("ppt")
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Identity, ParseError> {
        s.skip_lws();
        let signed = s.take_while(is_signed_identity_char);
        if signed.is_empty() {
            return Err(s.err(ParseErrorKind::MissingElement("signed identity")));
        }
        let params = parse_identity_params(s)?;
        Ok(Identity { signed, params })
    }
}

/// base64url plus `.` (JWS separators), `+`, `/`, `=` (legacy base64),
/// and `"` (RFC 4474 quoted the digest).
fn is_signed_identity_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=' | b'"')
}

/// Identity params: like generic params, but `info=` values are
/// `<uri>`-bracketed, which the generic value charset doesn't cover.
fn parse_identity_params(s: &mut Scanner) -> Result<Params, ParseError> {
    let mut params = Params::new();
    loop {
        let checkpoint = s.pos();
        s.skip_lws();
        if !s.eat(b';') {
            s.set_pos(checkpoint);
            break;
        }
        s.skip_lws();
        let name = s.take_token()?;
        if s.eat(b'=') {
            if s.peek() == Some(b'<') {
                let start = s.pos();
                s.bump();
                while s.peek().is_some_and(|b| b != b'>') {
                    s.bump();
                }
                s.expect(b'>')?;
                let raw = s.slice(start)?;
                params.push(crate::Param::new(name, crate::ParamValue::token(raw)));
            } else {
                let value = crate::params::parse_param_value(s)?;
                params.push(crate::Param::new(name, value));
            }
        } else {
            params.push(crate::Param::flag(name));
        }
    }
    Ok(params)
}

impl Encode for Identity {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.signed.as_bytes());
        self.params.encode(out);
    }
}

impl core::str::FromStr for Identity {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, Identity::parse)
    }
}

/// The legacy `Identity-Info` header (RFC 4474): where to fetch the
/// certificate that signed the (old-style) `Identity` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The certificate URI.
    pub uri: Uri,
    /// Parameters (`;alg=`).
    pub params: Params,
}

impl IdentityInfo {
    /// The `;alg=` parameter.
    pub fn alg(&self) -> Option<&str> {
        self.params.value_of("alg")
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<IdentityInfo, ParseError> {
        s.skip_lws();
        s.expect(b'<')?;
        let uri = Uri::parse(s, true)?;
        s.expect(b'>')?;
        let params = Params::parse(s)?;
        Ok(IdentityInfo { uri, params })
    }
}

impl Encode for IdentityInfo {
    fn encode(&self, out: &mut BytesMut) {
        out.put_u8(b'<');
        self.uri.encode(out);
        out.put_u8(b'>');
        self.params.encode(out);
    }
}

impl core::str::FromStr for IdentityInfo {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, IdentityInfo::parse)
    }
}

impl_display_via_encode!(Identity, IdentityInfo);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shaken_identity() {
        let text = "eyJhbGciOiJFUzI1NiIsInBwdCI6InNoYWtlbiJ9.eyJhdHRlc3QiOiJBIn0._sig;info=<https://cert.example.org/passport.cer>;alg=ES256;ppt=shaken";
        let i: Identity = text.parse().unwrap();
        assert!(i.signed.starts_with("eyJ"));
        assert_eq!(i.info(), Some("https://cert.example.org/passport.cer"));
        assert_eq!(i.alg(), Some("ES256"));
        assert_eq!(i.ppt(), Some("shaken"));
        assert_eq!(i.to_string(), text);
    }

    #[test]
    fn identity_info_legacy() {
        let i: IdentityInfo = "<https://atlanta.example.com/atlanta.cer>;alg=rsa-sha1"
            .parse()
            .unwrap();
        assert_eq!(i.alg(), Some("rsa-sha1"));
    }
}
