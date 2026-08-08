//! [`UriHeaders`]: the `?name=value&...` headers embedded in a SIP URI.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::parser::{self, Scanner};
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;

/// One embedded URI header: name and value kept in their wire
/// (percent-encoded) form; use the `*_decoded` accessors for logical values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriHeader {
    /// Percent-encoded name.
    pub name: ByteStr,
    /// Percent-encoded value (may be empty).
    pub value: ByteStr,
}

impl UriHeader {
    /// The name with percent-escapes decoded.
    pub fn name_decoded(&self) -> Cow<'_, str> {
        parser::percent_decode(&self.name)
    }

    /// The value with percent-escapes decoded.
    pub fn value_decoded(&self) -> Cow<'_, str> {
        parser::percent_decode(&self.value)
    }
}

/// The headers of a SIP URI (`sip:bob@host?Replaces=...&Require=replaces`).
///
/// These become headers of the request constructed from the URI (RFC 3261
/// §19.1.5) — most famously `Replaces` inside a REFER's `Refer-To`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UriHeaders(Vec<UriHeader>);

impl UriHeaders {
    /// An empty header list.
    pub const fn new() -> Self {
        UriHeaders(Vec::new())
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
    pub fn iter(&self) -> impl Iterator<Item = &UriHeader> {
        self.0.iter()
    }

    /// The first header whose *decoded* name matches, case-insensitively
    /// (header names in URIs denote SIP headers, which are case-insensitive).
    pub fn get(&self, name: &str) -> Option<&UriHeader> {
        self.0
            .iter()
            .find(|h| h.name_decoded().eq_ignore_ascii_case(name))
    }

    /// The decoded value of the first header matching `name`.
    pub fn get_decoded(&self, name: &str) -> Option<Cow<'_, str>> {
        self.get(name).map(UriHeader::value_decoded)
    }

    /// Appends a header, percent-encoding the given logical name and value.
    pub fn push_encoding(&mut self, name: &str, value: &str) {
        let name = parser::percent_encode(name, is_uri_header_char).into_owned();
        let value = parser::percent_encode(value, is_uri_header_char).into_owned();
        self.0.push(UriHeader {
            name: ByteStr::from(name),
            value: ByteStr::from(value),
        });
    }

    /// Appends a header whose name and value are already percent-encoded.
    pub fn push_raw(&mut self, name: impl Into<ByteStr>, value: impl Into<ByteStr>) {
        self.0.push(UriHeader {
            name: name.into(),
            value: value.into(),
        });
    }

    /// Parses `headers = "?" header *( "&" header )`; cursor must be on `?`.
    pub(crate) fn parse(s: &mut Scanner) -> Result<UriHeaders, ParseError> {
        let mut headers = UriHeaders::new();
        if !s.eat(b'?') {
            return Ok(headers);
        }
        loop {
            let name = s.take_while(|b| is_uri_header_char(b) && b != b'=');
            if name.is_empty() {
                break;
            }
            let value = if s.eat(b'=') {
                s.take_while(|b| is_uri_header_char(b) && b != b'&')
            } else {
                ByteStr::new()
            };
            headers.push_raw(name, value);
            if !s.eat(b'&') {
                break;
            }
        }
        Ok(headers)
    }
}

/// `hnv-unreserved / unreserved / escaped`:
/// `[ ] / ? : + $` plus alphanum, mark, `%`.
pub(crate) fn is_uri_header_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' // mark
            | b'[' | b']' | b'/' | b'?' | b':' | b'+' | b'$' // hnv-unreserved
            | b'%'
        )
}

impl Encode for UriHeaders {
    fn encode(&self, out: &mut BytesMut) {
        for (i, h) in self.0.iter().enumerate() {
            out.put_u8(if i == 0 { b'?' } else { b'&' });
            out.put_slice(h.name.as_bytes());
            out.put_u8(b'=');
            out.put_slice(h.value.as_bytes());
        }
    }
}

impl_display_via_encode!(UriHeaders);

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn parses_and_decodes() {
        let buf = Bytes::from_static(b"?Replaces=abc%3Bfrom-tag%3D1&Require=replaces");
        let mut s = Scanner::new(&buf);
        let h = UriHeaders::parse(&mut s).unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h.get_decoded("replaces").unwrap(), "abc;from-tag=1");
        assert_eq!(h.get_decoded("Require").unwrap(), "replaces");
    }

    #[test]
    fn encoding_round_trip() {
        let mut h = UriHeaders::new();
        h.push_encoding("Replaces", "cid;to-tag=a;from-tag=b");
        assert_eq!(h.to_string(), "?Replaces=cid%3Bto-tag%3Da%3Bfrom-tag%3Db");
        assert_eq!(
            h.get_decoded("Replaces").unwrap(),
            "cid;to-tag=a;from-tag=b"
        );
    }
}
