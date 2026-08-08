//! Shared building blocks for header types: [`NameAddr`], [`DisplayName`],
//! [`Q`], [`Tag`].

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::parser::{self, Scanner};
use crate::uri::Uri;
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;

/// A display name (`"Bob A. Bitdiddle"` or bare tokens like `Bob`).
///
/// Remembers whether it was quoted on the wire; `raw` keeps escapes intact
/// for quoted names. [`value`](DisplayName::value) gives the logical text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayName {
    raw: ByteStr,
    quoted: bool,
}

impl DisplayName {
    /// Creates a display name from logical text, choosing quoting
    /// automatically (quoted unless the text is a safe run of tokens).
    pub fn new(text: impl AsRef<str>) -> DisplayName {
        let text = text.as_ref();
        let is_token_run = !text.is_empty()
            && text
                .split(' ')
                .all(|w| !w.is_empty() && w.bytes().all(parser::is_token_char));
        if is_token_run {
            DisplayName {
                raw: ByteStr::from(text),
                quoted: false,
            }
        } else {
            DisplayName {
                raw: ByteStr::from(parser::escape_quoted(text).into_owned()),
                quoted: true,
            }
        }
    }

    pub(crate) fn from_wire(raw: ByteStr, quoted: bool) -> DisplayName {
        DisplayName { raw, quoted }
    }

    /// The logical text (quoted-string escapes resolved).
    pub fn value(&self) -> Cow<'_, str> {
        if self.quoted {
            parser::unescape_quoted(&self.raw)
        } else {
            Cow::Borrowed(self.raw.as_str())
        }
    }

    /// Whether this name is written as a quoted string.
    pub fn is_quoted(&self) -> bool {
        self.quoted
    }
}

impl Encode for DisplayName {
    fn encode(&self, out: &mut BytesMut) {
        if self.quoted {
            out.put_u8(b'"');
            out.put_slice(self.raw.as_bytes());
            out.put_u8(b'"');
        } else {
            out.put_slice(self.raw.as_bytes());
        }
    }
}

/// `name-addr / addr-spec`: an optional display name plus a URI
/// (`"Bob" <sips:bob@biloxi.com>`).
///
/// `bracketed` records whether the URI was inside `<...>` on the wire, which
/// matters for round-tripping and for where `;parameters` bind. Encoding
/// always brackets when a display name is present (required by grammar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAddr {
    /// The display name, if present.
    pub display_name: Option<DisplayName>,
    /// The URI.
    pub uri: Uri,
    /// Whether the URI is enclosed in `<...>`.
    pub bracketed: bool,
}

impl NameAddr {
    /// A bracketed name-addr with no display name: `<uri>`.
    pub fn new(uri: impl Into<Uri>) -> NameAddr {
        NameAddr {
            display_name: None,
            uri: uri.into(),
            bracketed: true,
        }
    }

    /// Adds a display name (auto-quoted as needed).
    pub fn with_display_name(mut self, name: impl AsRef<str>) -> NameAddr {
        self.display_name = Some(DisplayName::new(name));
        self.bracketed = true;
        self
    }

    /// Parses `( name-addr / addr-spec )`.
    ///
    /// For a bare addr-spec, trailing `;params` / `?headers` are *not*
    /// consumed — they belong to the surrounding header (RFC 3261 §20.10).
    pub(crate) fn parse(s: &mut Scanner) -> Result<NameAddr, ParseError> {
        s.skip_lws();
        // Quoted display name?
        if s.peek() == Some(b'"') {
            let raw = s.take_quoted_string()?;
            let display_name = Some(DisplayName::from_wire(raw, true));
            s.skip_lws();
            let uri = parse_bracketed_uri(s)?;
            return Ok(NameAddr {
                display_name,
                uri,
                bracketed: true,
            });
        }
        // Bare '<'?
        if s.peek() == Some(b'<') {
            let uri = parse_bracketed_uri(s)?;
            return Ok(NameAddr {
                display_name: None,
                uri,
                bracketed: true,
            });
        }
        // Either an unquoted token-run display name followed by '<', or a
        // bare addr-spec. Probe for the '<'.
        let checkpoint = s.pos();
        let mut last_token_end = checkpoint;
        loop {
            let t = s.take_while(parser::is_token_char);
            if !t.is_empty() {
                last_token_end = s.pos();
            }
            s.skip_lws();
            if s.peek() == Some(b'<') {
                let display_name = if last_token_end > checkpoint {
                    // slice the token run, excluding trailing LWS
                    let save = s.pos();
                    s.set_pos(last_token_end);
                    let raw = s.slice(checkpoint)?;
                    s.set_pos(save);
                    Some(DisplayName::from_wire(raw, false))
                } else {
                    None
                };
                let uri = parse_bracketed_uri(s)?;
                return Ok(NameAddr {
                    display_name,
                    uri,
                    bracketed: true,
                });
            }
            if t.is_empty() {
                break;
            }
        }
        // Not a name-addr: back up and parse as bare addr-spec.
        s.set_pos(checkpoint);
        let uri = Uri::parse(s, false)?;
        Ok(NameAddr {
            display_name: None,
            uri,
            bracketed: false,
        })
    }
}

fn parse_bracketed_uri(s: &mut Scanner) -> Result<Uri, ParseError> {
    s.expect(b'<')?;
    let uri = Uri::parse(s, true)?;
    s.expect(b'>')
        .map_err(|e| ParseError::new(ParseErrorKind::UnclosedAngleBracket, e.offset))?;
    Ok(uri)
}

impl Encode for NameAddr {
    fn encode(&self, out: &mut BytesMut) {
        let bracketed = self.bracketed || self.display_name.is_some();
        if let Some(name) = &self.display_name {
            name.encode(out);
            out.put_u8(b' ');
        }
        if bracketed {
            out.put_u8(b'<');
        }
        self.uri.encode(out);
        if bracketed {
            out.put_u8(b'>');
        }
    }
}

impl From<Uri> for NameAddr {
    fn from(uri: Uri) -> NameAddr {
        NameAddr::new(uri)
    }
}

impl From<crate::SipUri> for NameAddr {
    fn from(uri: crate::SipUri) -> NameAddr {
        NameAddr::new(Uri::Sip(uri))
    }
}

impl core::str::FromStr for NameAddr {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, NameAddr::parse)
    }
}

/// A q-value (relative preference, RFC 3261 §20.10): `0` to `1` with at most
/// three decimal places, stored exactly in thousandths.
///
/// ```
/// use sip_rs::Q;
///
/// assert_eq!(Q::new(700).unwrap().to_string(), "0.7");
/// assert_eq!("0.75".parse::<Q>().unwrap(), Q::new(750).unwrap());
/// assert_eq!(Q::MAX.to_string(), "1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Q(u16);

impl Q {
    /// `q=1` — highest preference.
    pub const MAX: Q = Q(1000);
    /// `q=0` — lowest preference.
    pub const MIN: Q = Q(0);

    /// From thousandths: `Q::new(700)` is `0.7`. Rejects values over 1000.
    pub fn new(thousandths: u16) -> Result<Q, ParseError> {
        if thousandths <= 1000 {
            Ok(Q(thousandths))
        } else {
            Err(ParseError::new(ParseErrorKind::OutOfRange, 0))
        }
    }

    /// From a float, clamped into `[0, 1]` and rounded to thousandths.
    pub fn from_f32(q: f32) -> Q {
        Q((q.clamp(0.0, 1.0) * 1000.0).round() as u16)
    }

    /// The value in thousandths (`0..=1000`).
    pub fn thousandths(self) -> u16 {
        self.0
    }

    /// The value as a float.
    pub fn as_f32(self) -> f32 {
        f32::from(self.0) / 1000.0
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Q, ParseError> {
        let start = s.pos();
        let int = s.parse_u8()?;
        if int > 1 {
            return Err(ParseError::new(ParseErrorKind::OutOfRange, start));
        }
        let mut milli: u16 = u16::from(int) * 1000;
        if s.eat(b'.') {
            let mut scale = 100u16;
            while let Some(b @ b'0'..=b'9') = s.peek() {
                milli += u16::from(b - b'0') * scale;
                scale /= 10;
                s.bump();
                if scale == 0 {
                    break;
                }
            }
        }
        if milli > 1000 {
            return Err(ParseError::new(ParseErrorKind::OutOfRange, start));
        }
        Ok(Q(milli))
    }
}

impl Encode for Q {
    fn encode(&self, out: &mut BytesMut) {
        if self.0 == 1000 {
            out.put_u8(b'1');
            return;
        }
        out.put_slice(b"0");
        if self.0 > 0 {
            out.put_u8(b'.');
            let mut rem = self.0;
            let mut scale = 100;
            while rem > 0 {
                out.put_u8(b'0' + (rem / scale) as u8);
                rem %= scale;
                scale /= 10;
            }
        }
    }
}

impl core::str::FromStr for Q {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Q::parse)
    }
}

/// A dialog tag (`;tag=1928301774` on From/To).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tag(pub ByteStr);

impl Tag {
    /// Creates a tag from a token.
    pub fn new(tag: impl Into<ByteStr>) -> Tag {
        Tag(tag.into())
    }

    /// The tag text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<&str> for Tag {
    fn from(t: &str) -> Tag {
        Tag(ByteStr::from(t))
    }
}

impl From<String> for Tag {
    fn from(t: String) -> Tag {
        Tag(ByteStr::from(t))
    }
}

impl From<ByteStr> for Tag {
    fn from(t: ByteStr) -> Tag {
        Tag(t)
    }
}

impl Encode for Tag {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.0.as_bytes());
    }
}

impl_display_via_encode!(DisplayName, NameAddr, Q, Tag);

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> NameAddr {
        input.parse().unwrap()
    }

    #[test]
    fn quoted_display_name() {
        let na = parse(r#""Bob \"Ace\" B" <sips:bob@biloxi.com>"#);
        assert_eq!(na.display_name.as_ref().unwrap().value(), r#"Bob "Ace" B"#);
        assert_eq!(na.uri.scheme(), "sips");
        assert!(na.bracketed);
        assert_eq!(na.to_string(), r#""Bob \"Ace\" B" <sips:bob@biloxi.com>"#);
    }

    #[test]
    fn unquoted_display_name() {
        let na = parse("Bob A Bitdiddle <sip:bob@biloxi.com>");
        assert_eq!(na.display_name.as_ref().unwrap().value(), "Bob A Bitdiddle");
        assert!(!na.display_name.as_ref().unwrap().is_quoted());
        assert_eq!(na.to_string(), "Bob A Bitdiddle <sip:bob@biloxi.com>");
    }

    #[test]
    fn bare_addr_spec_leaves_params() {
        let buf = bytes::Bytes::from_static(b"sip:bob@biloxi.com;tag=a6c85cf");
        let mut s = Scanner::new(&buf);
        let na = NameAddr::parse(&mut s).unwrap();
        assert!(!na.bracketed);
        // the ;tag stays for the header parser
        assert_eq!(s.rest(), b";tag=a6c85cf");
        assert_eq!(na.to_string(), "sip:bob@biloxi.com");
    }

    #[test]
    fn bracketed_uri_owns_params() {
        let na = parse("<sip:bob@biloxi.com;transport=tcp>");
        let uri = na.uri.sip().unwrap();
        assert_eq!(uri.params.transport(), Some(&crate::Transport::Tcp));
    }

    #[test]
    fn display_name_auto_quoting() {
        assert_eq!(DisplayName::new("Bob").to_string(), "Bob");
        assert_eq!(DisplayName::new("Bob, Sr.").to_string(), "\"Bob, Sr.\"");
        assert_eq!(
            NameAddr::new("sip:a@b.c".parse::<Uri>().unwrap())
                .with_display_name("Mr. Watson, come here")
                .to_string(),
            "\"Mr. Watson, come here\" <sip:a@b.c>"
        );
    }

    #[test]
    fn q_values() {
        assert_eq!("0.7".parse::<Q>().unwrap().thousandths(), 700);
        assert_eq!("0.755".parse::<Q>().unwrap().thousandths(), 755);
        assert_eq!("1".parse::<Q>().unwrap(), Q::MAX);
        assert_eq!("1.000".parse::<Q>().unwrap(), Q::MAX);
        assert!("1.1".parse::<Q>().is_err());
        assert!("2".parse::<Q>().is_err());
        assert_eq!(Q::new(50).unwrap().to_string(), "0.05");
        assert_eq!(Q::new(0).unwrap().to_string(), "0");
        assert_eq!(Q::from_f32(0.33).to_string(), "0.33");
    }
}
