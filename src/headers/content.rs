//! Body-describing headers: [`MediaType`] (`Content-Type`),
//! [`ContentDisposition`], and friends.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::params::{ParamValue, Params};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// A media type (`application/sdp`, `multipart/mixed;boundary=...`), the
/// value of `Content-Type` and the element type of `Accept`.
///
/// ```
/// use sip_rs::MediaType;
///
/// let mt: MediaType = "application/sdp".parse().unwrap();
/// assert!(mt.is("application", "sdp"));
/// assert_eq!(mt, MediaType::sdp());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    /// The top-level type (`application`); `*` in Accept ranges.
    pub kind: ByteStr,
    /// The subtype (`sdp`); `*` in Accept ranges.
    pub subtype: ByteStr,
    /// Media parameters (`;charset=`, `;boundary=`, …).
    pub params: Params,
}

impl MediaType {
    /// Creates a media type.
    pub fn new(kind: impl Into<ByteStr>, subtype: impl Into<ByteStr>) -> MediaType {
        MediaType {
            kind: kind.into(),
            subtype: subtype.into(),
            params: Params::new(),
        }
    }

    /// `application/sdp`.
    pub fn sdp() -> MediaType {
        MediaType::new(
            ByteStr::from_static("application"),
            ByteStr::from_static("sdp"),
        )
    }

    /// `text/plain`.
    pub fn text_plain() -> MediaType {
        MediaType::new(ByteStr::from_static("text"), ByteStr::from_static("plain"))
    }

    /// `application/dtmf-relay` (INFO DTMF).
    pub fn dtmf_relay() -> MediaType {
        MediaType::new(
            ByteStr::from_static("application"),
            ByteStr::from_static("dtmf-relay"),
        )
    }

    /// `message/sipfrag` (REFER NOTIFY bodies, RFC 3420).
    pub fn sipfrag() -> MediaType {
        MediaType::new(
            ByteStr::from_static("message"),
            ByteStr::from_static("sipfrag"),
        )
    }

    /// Case-insensitive type/subtype comparison (parameters ignored).
    pub fn is(&self, kind: &str, subtype: &str) -> bool {
        self.kind.eq_ignore_ascii_case(kind) && self.subtype.eq_ignore_ascii_case(subtype)
    }

    /// Adds a parameter.
    pub fn with_param(mut self, name: impl Into<ByteStr>, value: ParamValue) -> MediaType {
        self.params.set(name, value);
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<MediaType, ParseError> {
        s.skip_lws();
        let kind = media_token(s)?;
        s.skip_lws();
        s.expect(b'/')?;
        s.skip_lws();
        let subtype = media_token(s)?;
        let params = Params::parse(s)?;
        Ok(MediaType {
            kind,
            subtype,
            params,
        })
    }
}

/// A type/subtype token, or the `*` wildcard (legal in Accept).
fn media_token(s: &mut Scanner) -> Result<ByteStr, ParseError> {
    if s.eat(b'*') {
        Ok(ByteStr::from_static("*"))
    } else {
        s.take_token()
    }
}

impl PartialEq<&str> for MediaType {
    /// Compares against `"type/subtype"`, case-insensitively, ignoring
    /// parameters.
    fn eq(&self, other: &&str) -> bool {
        other
            .split_once('/')
            .is_some_and(|(k, sub)| self.is(k, sub))
    }
}

impl Encode for MediaType {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.kind.as_bytes());
        out.put_u8(b'/');
        out.put_slice(self.subtype.as_bytes());
        self.params.encode(out);
    }
}

impl core::str::FromStr for MediaType {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, MediaType::parse)
    }
}

/// The `Content-Disposition` header (RFC 3261 §20.11): how the body should
/// be interpreted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentDisposition {
    /// The disposition type (`session`, `render`, `icon`, `alert`, …).
    pub disposition: ByteStr,
    /// Parameters (`;handling=optional`).
    pub params: Params,
}

impl ContentDisposition {
    /// Creates a disposition.
    pub fn new(disposition: impl Into<ByteStr>) -> ContentDisposition {
        ContentDisposition {
            disposition: disposition.into(),
            params: Params::new(),
        }
    }

    /// `session` — the body describes the session (SDP).
    pub fn session() -> ContentDisposition {
        ContentDisposition::new(ByteStr::from_static("session"))
    }

    /// The `;handling=` parameter (`optional` / `required`).
    pub fn handling(&self) -> Option<&str> {
        self.params.value_of("handling")
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ContentDisposition, ParseError> {
        s.skip_lws();
        let disposition = s.take_token()?;
        let params = Params::parse(s)?;
        Ok(ContentDisposition {
            disposition,
            params,
        })
    }
}

impl Encode for ContentDisposition {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.disposition.as_bytes());
        self.params.encode(out);
    }
}

impl core::str::FromStr for ContentDisposition {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, ContentDisposition::parse)
    }
}

impl_display_via_encode!(MediaType, ContentDisposition);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_with_params() {
        let mt: MediaType = "multipart/mixed;boundary=\"gc0p4Jq0M2Yt08jU534c0p\""
            .parse()
            .unwrap();
        assert!(mt.is("multipart", "MIXED"));
        assert_eq!(
            mt.params
                .get("boundary")
                .unwrap()
                .value()
                .unwrap()
                .unescaped(),
            "gc0p4Jq0M2Yt08jU534c0p"
        );
        assert_eq!(
            mt.to_string(),
            "multipart/mixed;boundary=\"gc0p4Jq0M2Yt08jU534c0p\""
        );
    }

    #[test]
    fn wildcards() {
        let mt: MediaType = "*/*".parse().unwrap();
        assert!(mt.is("*", "*"));
    }

    #[test]
    fn str_eq() {
        assert_eq!(MediaType::sdp(), "application/sdp");
        assert_ne!(MediaType::sdp(), "application/json");
    }

    #[test]
    fn disposition() {
        let d: ContentDisposition = "session;handling=optional".parse().unwrap();
        assert_eq!(d.disposition, ByteStr::from("session"));
        assert_eq!(d.handling(), Some("optional"));
    }
}
