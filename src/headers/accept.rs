//! Negotiation headers: `Accept` ([`MediaRange`]), `Accept-Encoding`
//! ([`Encoding`]), `Accept-Language` ([`LanguageRange`]).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::common::Q;
use crate::headers::content::MediaType;
use crate::params::Params;
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// One element of an `Accept` header: a media range (`application/sdp`,
/// `text/*`, `*/*`) with optional `;q=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRange {
    /// The media type (wildcards allowed); its `params` include any `q`.
    pub media: MediaType,
}

impl MediaRange {
    /// Creates a media range.
    pub fn new(media: MediaType) -> MediaRange {
        MediaRange { media }
    }

    /// The `;q=` preference, if present and well-formed.
    pub fn q(&self) -> Option<Q> {
        self.media.params.value_of("q")?.parse().ok()
    }

    /// Whether this range matches a concrete media type (wildcard-aware,
    /// parameters ignored).
    pub fn matches(&self, kind: &str, subtype: &str) -> bool {
        (self.media.kind == "*" || self.media.kind.eq_ignore_ascii_case(kind))
            && (self.media.subtype == "*" || self.media.subtype.eq_ignore_ascii_case(subtype))
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<MediaRange, ParseError> {
        Ok(MediaRange {
            media: MediaType::parse(s)?,
        })
    }
}

impl Encode for MediaRange {
    fn encode(&self, out: &mut BytesMut) {
        self.media.encode(out);
    }
}

/// One element of `Accept-Encoding` / `Content-Encoding`: a coding token
/// (`gzip`, `identity`, `*`) with parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoding {
    /// The content-coding token.
    pub coding: ByteStr,
    /// Parameters (`;q=`).
    pub params: Params,
}

impl Encoding {
    /// Creates a coding element.
    pub fn new(coding: impl Into<ByteStr>) -> Encoding {
        Encoding {
            coding: coding.into(),
            params: Params::new(),
        }
    }

    /// The `;q=` preference, if present and well-formed.
    pub fn q(&self) -> Option<Q> {
        self.params.value_of("q")?.parse().ok()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Encoding, ParseError> {
        s.skip_lws();
        let coding = if s.eat(b'*') {
            ByteStr::from_static("*")
        } else {
            s.take_token()?
        };
        let params = Params::parse(s)?;
        Ok(Encoding { coding, params })
    }
}

impl Encode for Encoding {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.coding.as_bytes());
        self.params.encode(out);
    }
}

/// One element of `Accept-Language`: a language range (`en`, `en-gb`, `*`)
/// with parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageRange {
    /// The language range token.
    pub range: ByteStr,
    /// Parameters (`;q=`).
    pub params: Params,
}

impl LanguageRange {
    /// Creates a language range.
    pub fn new(range: impl Into<ByteStr>) -> LanguageRange {
        LanguageRange {
            range: range.into(),
            params: Params::new(),
        }
    }

    /// The `;q=` preference, if present and well-formed.
    pub fn q(&self) -> Option<Q> {
        self.params.value_of("q")?.parse().ok()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<LanguageRange, ParseError> {
        s.skip_lws();
        let range = if s.eat(b'*') {
            ByteStr::from_static("*")
        } else {
            s.take_token()?
        };
        let params = Params::parse(s)?;
        Ok(LanguageRange { range, params })
    }
}

impl Encode for LanguageRange {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.range.as_bytes());
        self.params.encode(out);
    }
}

/// Parses a comma-separated list of `T` (one header line). The line may be
/// empty (`Accept:` with no value is legal and meaningful — RFC 4475).
pub(crate) fn parse_comma_list<T>(
    s: &mut Scanner,
    parse_one: impl Fn(&mut Scanner) -> Result<T, ParseError>,
) -> Result<Vec<T>, ParseError> {
    let mut out = Vec::new();
    s.skip_lws();
    if s.is_eof() {
        return Ok(out);
    }
    // tolerate leading commas
    loop {
        s.skip_lws();
        if !s.eat(b',') {
            break;
        }
    }
    if s.is_eof() {
        return Ok(out);
    }
    out.push(parse_one(s)?);
    loop {
        let checkpoint = s.pos();
        s.skip_lws();
        if !s.eat(b',') {
            s.set_pos(checkpoint);
            break;
        }
        // tolerate empty elements: ",,"
        loop {
            s.skip_lws();
            if !s.eat(b',') {
                break;
            }
        }
        s.skip_lws();
        if s.is_eof() {
            break; // trailing comma
        }
        out.push(parse_one(s)?);
    }
    Ok(out)
}

pub(crate) fn encode_comma_list<T: Encode>(items: &[T], out: &mut BytesMut) {
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.put_slice(b", ");
        }
        item.encode(out);
    }
}

/// Defines a distinct header type wrapping a `Vec` of negotiation elements.
macro_rules! accept_header {
    ($(#[$doc:meta])* $name:ident, $elem:ty) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<$elem>);

        impl $name {
            /// An empty header (meaning "nothing is acceptable").
            pub const fn new() -> Self {
                $name(Vec::new())
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(parse_comma_list(s, <$elem>::parse)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<$elem>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                encode_comma_list(&self.0, out);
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

accept_header! {
    /// The `Accept` header (RFC 3261 §20.1): acceptable body media types.
    Accept, MediaRange
}
accept_header! {
    /// The `Accept-Encoding` header (RFC 3261 §20.2): acceptable body
    /// codings.
    AcceptEncoding, Encoding
}
accept_header! {
    /// The `Accept-Language` header (RFC 3261 §20.3): acceptable languages
    /// for reason phrases and bodies.
    AcceptLanguage, LanguageRange
}

impl Accept {
    /// Whether the given concrete media type is acceptable per this header.
    pub fn accepts(&self, kind: &str, subtype: &str) -> bool {
        self.0
            .iter()
            .any(|r| r.matches(kind, subtype) && r.q() != Some(Q::MIN))
    }
}

impl_display_via_encode!(MediaRange, Encoding, LanguageRange);

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn parse_accept(input: &'static str) -> Vec<MediaRange> {
        let buf = Bytes::from_static(input.as_bytes());
        let mut s = Scanner::new(&buf);
        parse_comma_list(&mut s, MediaRange::parse).unwrap()
    }

    #[test]
    fn accept_list() {
        let list = parse_accept("application/sdp;level=1, application/x-private, text/html;q=0.2");
        assert_eq!(list.len(), 3);
        assert!(list[0].matches("application", "sdp"));
        assert_eq!(list[2].q(), Some(Q::new(200).unwrap()));
    }

    #[test]
    fn empty_line_is_empty_list() {
        assert!(parse_accept("").is_empty());
        assert!(parse_accept("   ").is_empty());
    }

    #[test]
    fn stray_commas_tolerated() {
        let list = parse_accept(", application/sdp,, text/html ,");
        assert_eq!(list.len(), 2);
    }

    #[test]
    fn wildcard_matching() {
        let list = parse_accept("*/*;q=0.1, text/*");
        assert!(list[0].matches("application", "sdp"));
        assert!(list[1].matches("text", "html"));
        assert!(!list[1].matches("audio", "basic"));
    }

    #[test]
    fn encodings_and_languages() {
        let buf = Bytes::from_static(b"gzip;q=1.0, identity;q=0.5, *;q=0");
        let mut s = Scanner::new(&buf);
        let list = parse_comma_list(&mut s, Encoding::parse).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[2].coding, ByteStr::from("*"));
        assert_eq!(list[2].q(), Some(Q::MIN));

        let buf = Bytes::from_static(b"da, en-gb;q=0.8, en;q=0.7");
        let mut s = Scanner::new(&buf);
        let list = parse_comma_list(&mut s, LanguageRange::parse).unwrap();
        assert_eq!(list[1].range, ByteStr::from("en-gb"));
    }
}
