//! Remaining headers: [`Warning`]/[`Warnings`], [`RetryAfter`], [`Date`],
//! [`Join`], and the free-text headers (`Subject`, `Server`, `User-Agent`,
//! `Organization`, `Priority`).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::{ParseError, ParseErrorKind};
use crate::headers::accept::{encode_comma_list, parse_comma_list};
use crate::headers::refer::Replaces;
use crate::params::Params;
use crate::parser::{self, Scanner};
use bytes::{BufMut, BytesMut};

/// One `Warning` value (RFC 3261 §20.43): a three-digit code, the warning
/// agent, and quoted text.
///
/// ```
/// use sip_rs::Warning;
///
/// let w: Warning = "307 isi.edu \"Session parameter 'foo' not understood\"".parse().unwrap();
/// assert_eq!(w.code, 307);
/// assert_eq!(w.agent.as_str(), "isi.edu");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The three-digit warn-code (3xx).
    pub code: u16,
    /// The warn-agent: a host\[:port\] or pseudonym.
    pub agent: ByteStr,
    /// The warn-text (unescaped).
    pub text: ByteStr,
}

impl Warning {
    /// Creates a warning.
    pub fn new(code: u16, agent: impl Into<ByteStr>, text: impl Into<ByteStr>) -> Warning {
        Warning {
            code,
            agent: agent.into(),
            text: text.into(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Warning, ParseError> {
        s.skip_lws();
        let code = s.parse_u16()?;
        s.skip_lws();
        let agent = s.take_while(|b| b != b' ' && b != b'\t' && b != b'"');
        if agent.is_empty() {
            return Err(s.err(ParseErrorKind::MissingElement("warn-agent")));
        }
        s.skip_lws();
        let raw = s.take_quoted_string()?;
        let text = ByteStr::from(parser::unescape_quoted(&raw).into_owned());
        Ok(Warning { code, agent, text })
    }
}

impl Encode for Warning {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.code));
        out.put_u8(b' ');
        out.put_slice(self.agent.as_bytes());
        out.put_slice(b" \"");
        out.put_slice(parser::escape_quoted(&self.text).as_bytes());
        out.put_u8(b'"');
    }
}

impl core::str::FromStr for Warning {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Warning::parse)
    }
}

/// The `Warning` header line: one or more comma-separated [`Warning`]s.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Warnings(pub Vec<Warning>);

impl Warnings {
    /// A single-warning header.
    pub fn single(warning: Warning) -> Warnings {
        Warnings(vec![warning])
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Warnings, ParseError> {
        Ok(Warnings(parse_comma_list(s, Warning::parse)?))
    }
}

impl core::ops::Deref for Warnings {
    type Target = Vec<Warning>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Encode for Warnings {
    fn encode(&self, out: &mut BytesMut) {
        encode_comma_list(&self.0, out);
    }
}

impl core::str::FromStr for Warnings {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Warnings::parse)
    }
}

/// The `Retry-After` header (RFC 3261 §20.33): when to retry, in seconds,
/// with an optional comment and `;duration=`.
///
/// ```
/// use sip_rs::RetryAfter;
///
/// let r: RetryAfter = "18000;duration=3600".parse().unwrap();
/// assert_eq!(r.delay, 18000);
/// assert_eq!(r.duration(), Some(3600));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryAfter {
    /// Seconds to wait.
    pub delay: u32,
    /// The parenthesized comment, if any (shown to the user).
    pub comment: Option<ByteStr>,
    /// Parameters (`;duration=`).
    pub params: Params,
}

impl RetryAfter {
    /// Creates a `Retry-After`.
    pub fn new(delay: u32) -> RetryAfter {
        RetryAfter {
            delay,
            comment: None,
            params: Params::new(),
        }
    }

    /// The `;duration=` parameter: how long the callee will be reachable
    /// once available.
    pub fn duration(&self) -> Option<u32> {
        self.params.value_of("duration")?.parse().ok()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<RetryAfter, ParseError> {
        s.skip_lws();
        let delay = s.parse_u32()?;
        s.skip_lws();
        let comment = if s.peek() == Some(b'(') {
            Some(parse_comment(s)?)
        } else {
            None
        };
        let params = Params::parse(s)?;
        Ok(RetryAfter {
            delay,
            comment,
            params,
        })
    }
}

/// Parses a `(comment)` (nesting and `\` escapes per RFC 3261), returning
/// the inner text with escapes resolved and nesting kept.
fn parse_comment(s: &mut Scanner) -> Result<ByteStr, ParseError> {
    s.expect(b'(')?;
    let mut depth = 1u32;
    let mut out = String::new();
    loop {
        match s.bump() {
            Some(b'(') => {
                depth += 1;
                out.push('(');
            }
            Some(b')') => {
                depth -= 1;
                if depth == 0 {
                    return Ok(ByteStr::from(out));
                }
                out.push(')');
            }
            Some(b'\\') => match s.bump() {
                Some(b) => out.push(b as char),
                None => return Err(s.err(ParseErrorKind::UnexpectedEof)),
            },
            Some(b) if b < 0x80 => out.push(b as char),
            Some(b) => {
                // multi-byte UTF-8: collect continuation bytes
                let mut bytes = vec![b];
                while s.peek().is_some_and(|n| (0x80..0xc0).contains(&n)) {
                    bytes.push(s.bump().unwrap());
                }
                match core::str::from_utf8(&bytes) {
                    Ok(text) => out.push_str(text),
                    Err(_) => return Err(s.err(ParseErrorKind::Utf8)),
                }
            }
            None => return Err(s.err(ParseErrorKind::UnexpectedEof)),
        }
    }
}

impl Encode for RetryAfter {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.delay));
        if let Some(comment) = &self.comment {
            out.put_slice(b" (");
            for c in comment.chars() {
                if c == '\\' {
                    out.put_slice(b"\\\\");
                } else {
                    let mut buf = [0u8; 4];
                    out.put_slice(c.encode_utf8(&mut buf).as_bytes());
                }
            }
            out.put_u8(b')');
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for RetryAfter {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, RetryAfter::parse)
    }
}

/// The `Join` header (RFC 3911): join an existing dialog (three-way
/// calling, barge-in). Same wire shape as [`Replaces`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Join(pub Replaces);

impl Join {
    pub(crate) fn parse(s: &mut Scanner) -> Result<Join, ParseError> {
        Ok(Join(Replaces::parse(s)?))
    }
}

impl core::ops::Deref for Join {
    type Target = Replaces;

    fn deref(&self) -> &Replaces {
        &self.0
    }
}

impl Encode for Join {
    fn encode(&self, out: &mut BytesMut) {
        self.0.encode(out);
    }
}

impl core::str::FromStr for Join {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Join::parse)
    }
}

/// Consumes the rest of the value verbatim (free-text headers).
fn take_rest(s: &mut Scanner) -> Result<ByteStr, ParseError> {
    let start = s.pos();
    while s.bump().is_some() {}
    s.slice(start)
}

macro_rules! text_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub ByteStr);

        impl $name {
            /// Creates the header from text.
            pub fn new(text: impl Into<ByteStr>) -> Self {
                $name(text.into())
            }

            /// The text.
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(take_rest(s)?))
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                out.put_slice(self.0.as_bytes());
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                // free text: take verbatim (no LWS trimming beyond framing)
                Ok($name(ByteStr::from(s)))
            }
        }

        impl_display_via_encode!($name);
    };
}

text_header! {
    /// The `Subject` header (RFC 3261 §20.36): a summary of the call.
    Subject
}
text_header! {
    /// The `Server` header (RFC 3261 §20.35): software of the responding UA.
    Server
}
text_header! {
    /// The `User-Agent` header (RFC 3261 §20.41): software of the
    /// requesting UA.
    UserAgent
}
text_header! {
    /// The `Organization` header (RFC 3261 §20.25).
    Organization
}
text_header! {
    /// The `Priority` header (RFC 3261 §20.26): `emergency`, `urgent`,
    /// `normal`, or `non-urgent`.
    Priority
}
text_header! {
    /// The `Date` header (RFC 3261 §20.17): an RFC 1123 date
    /// (`Sat, 13 Nov 2010 23:29:00 GMT`), kept verbatim.
    Date
}

impl_display_via_encode!(Warning, Warnings, RetryAfter, Join);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings() {
        let w: Warnings =
            "307 isi.edu \"Session parameter 'foo' not understood\", 301 isi.edu \"Incompatible network address type 'E.164'\""
                .parse()
                .unwrap();
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].code, 307);
        assert_eq!(
            w.to_string(),
            "307 isi.edu \"Session parameter 'foo' not understood\", 301 isi.edu \"Incompatible network address type 'E.164'\""
        );
    }

    #[test]
    fn retry_after_forms() {
        let r: RetryAfter = "120 (I'm in a meeting)".parse().unwrap();
        assert_eq!(r.delay, 120);
        assert_eq!(r.comment.as_deref(), Some("I'm in a meeting"));
        assert_eq!(r.to_string(), "120 (I'm in a meeting)");

        let r: RetryAfter = "18000;duration=3600".parse().unwrap();
        assert_eq!(r.duration(), Some(3600));
    }

    #[test]
    fn join_shares_replaces_shape() {
        let j: Join = "12adf2f34456gs5;to-tag=12345;from-tag=54321"
            .parse()
            .unwrap();
        assert_eq!(j.call_id.as_str(), "12adf2f34456gs5");
        assert_eq!(j.to_tag.as_str(), "12345");
    }

    #[test]
    fn free_text() {
        let s: Subject = "Where is the Moscone?".parse().unwrap();
        assert_eq!(s.as_str(), "Where is the Moscone?");
        let ua = UserAgent::new("sip-rs/0.1");
        assert_eq!(ua.to_string(), "sip-rs/0.1");
        let d: Date = "Sat, 13 Nov 2010 23:29:00 GMT".parse().unwrap();
        assert_eq!(d.as_str(), "Sat, 13 Nov 2010 23:29:00 GMT");
    }
}
