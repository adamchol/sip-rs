//! The [`CallId`] header value (RFC 3261 §20.8), also used by `In-Reply-To`.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::parser::{self, Scanner};
use bytes::BytesMut;

/// A `Call-ID`: `word [ "@" word ]`, globally unique per call.
///
/// Compared case-sensitively (RFC 3261 §20.8).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallId(pub ByteStr);

impl CallId {
    /// Creates a Call-ID from an identifier string.
    pub fn new(id: impl Into<ByteStr>) -> CallId {
        CallId(id.into())
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<CallId, ParseError> {
        s.skip_lws();
        let start = s.pos();
        let left = s.take_while(parser::is_word_char);
        if left.is_empty() {
            return Err(s.err(ParseErrorKind::MissingElement("Call-ID")));
        }
        if s.eat(b'@') {
            let right = s.take_while(parser::is_word_char);
            if right.is_empty() {
                return Err(s.err(ParseErrorKind::MissingElement("Call-ID host part")));
            }
        }
        Ok(CallId(s.slice(start)?))
    }
}

impl Encode for CallId {
    fn encode(&self, out: &mut BytesMut) {
        out.extend_from_slice(self.0.as_bytes());
    }
}

impl core::str::FromStr for CallId {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, CallId::parse)
    }
}

impl From<&str> for CallId {
    fn from(s: &str) -> CallId {
        CallId::new(s)
    }
}

/// The `In-Reply-To` header (RFC 3261 §20.21): Call-IDs this call returns
/// or refers to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InReplyTo(pub Vec<CallId>);

impl InReplyTo {
    pub(crate) fn parse(s: &mut Scanner) -> Result<InReplyTo, ParseError> {
        Ok(InReplyTo(crate::headers::accept::parse_comma_list(
            s,
            CallId::parse,
        )?))
    }
}

impl core::ops::Deref for InReplyTo {
    type Target = Vec<CallId>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Encode for InReplyTo {
    fn encode(&self, out: &mut BytesMut) {
        crate::headers::accept::encode_comma_list(&self.0, out);
    }
}

impl core::str::FromStr for InReplyTo {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, InReplyTo::parse)
    }
}

impl_display_via_encode!(CallId, InReplyTo);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_forms() {
        assert_eq!(
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf6@foo.bar.com"
                .parse::<CallId>()
                .unwrap()
                .as_str(),
            "f81d4fae-7dec-11d0-a765-00a0c91e6bf6@foo.bar.com"
        );
        assert_eq!("332basdd".parse::<CallId>().unwrap().as_str(), "332basdd");
    }

    #[test]
    fn case_sensitive() {
        let a: CallId = "abc@host".parse().unwrap();
        let b: CallId = "ABC@host".parse().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_empty_and_dangling_at() {
        assert!("".parse::<CallId>().is_err());
        assert!("abc@".parse::<CallId>().is_err());
    }
}
