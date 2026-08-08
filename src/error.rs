//! Parse error types.
//!
//! Errors carry the byte offset where parsing failed. Message-level parsing
//! distinguishes *fatal* errors (broken start line or framing — the whole
//! message is rejected) from *recoverable* per-header errors, which downgrade
//! the offending header to [`Header::Invalid`](crate::Header::Invalid) so one
//! damaged header never poisons the message.

use core::fmt;

/// An error produced while parsing SIP syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Byte offset into the parsed buffer (or header value) where the error occurred.
    pub offset: usize,
}

impl ParseError {
    pub(crate) fn new(kind: ParseErrorKind, offset: usize) -> Self {
        ParseError { kind, offset }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for ParseError {}

/// The specific kind of parse failure.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ParseErrorKind {
    // ---- fatal, message-level ----
    /// The request/status line is not valid SIP.
    InvalidStartLine,
    /// The SIP-Version is not `SIP/2.0`.
    UnsupportedVersion,
    /// A header line has no colon separating name and value.
    MissingColon,
    /// A header name contains characters outside the token charset.
    InvalidHeaderName,
    /// The buffer ended before `Content-Length` bytes of body were available.
    ///
    /// For stream transports this signals "read more and retry".
    BodyTooShort {
        /// Bytes promised by `Content-Length`.
        expected: usize,
        /// Bytes actually available after the header section.
        actual: usize,
    },
    /// The buffer ended in the middle of the header section.
    UnexpectedEof,

    // ---- value-level, recoverable at message level ----
    /// Expected a token (RFC 3261 `token` charset).
    ExpectedToken,
    /// Expected a decimal digit.
    ExpectedDigit,
    /// A numeric field overflowed its type.
    IntegerOverflow,
    /// A numeric field exceeded its allowed range.
    OutOfRange,
    /// A quoted string was never terminated.
    UnterminatedQuote,
    /// A `<` was never matched by `>`.
    UnclosedAngleBracket,
    /// Expected a specific character that was not found.
    ExpectedChar(char),
    /// A host, IPv4 or IPv6 literal is malformed.
    InvalidHost,
    /// The URI scheme is missing or malformed.
    InvalidUriScheme,
    /// A `;name=value` or auth parameter is malformed.
    InvalidParam,
    /// A required element of the header grammar is missing.
    MissingElement(&'static str),
    /// Trailing bytes were left after a complete value.
    TrailingCharacters,
    /// The bytes are not valid UTF-8.
    Utf8,
}

impl ParseErrorKind {
    /// Whether this error must reject the whole message (as opposed to
    /// downgrading a single header to `Header::Invalid`).
    pub fn is_fatal(&self) -> bool {
        matches!(
            self,
            ParseErrorKind::InvalidStartLine
                | ParseErrorKind::UnsupportedVersion
                | ParseErrorKind::MissingColon
                | ParseErrorKind::InvalidHeaderName
                | ParseErrorKind::BodyTooShort { .. }
                | ParseErrorKind::UnexpectedEof
        )
    }
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseErrorKind::InvalidStartLine => f.write_str("invalid start line"),
            ParseErrorKind::UnsupportedVersion => f.write_str("unsupported SIP version"),
            ParseErrorKind::MissingColon => f.write_str("header line missing ':'"),
            ParseErrorKind::InvalidHeaderName => f.write_str("invalid header name"),
            ParseErrorKind::BodyTooShort { expected, actual } => {
                write!(f, "body too short: Content-Length {expected}, got {actual}")
            }
            ParseErrorKind::UnexpectedEof => f.write_str("unexpected end of input"),
            ParseErrorKind::ExpectedToken => f.write_str("expected token"),
            ParseErrorKind::ExpectedDigit => f.write_str("expected digit"),
            ParseErrorKind::IntegerOverflow => f.write_str("integer overflow"),
            ParseErrorKind::OutOfRange => f.write_str("value out of range"),
            ParseErrorKind::UnterminatedQuote => f.write_str("unterminated quoted string"),
            ParseErrorKind::UnclosedAngleBracket => f.write_str("unclosed '<'"),
            ParseErrorKind::ExpectedChar(c) => write!(f, "expected '{c}'"),
            ParseErrorKind::InvalidHost => f.write_str("invalid host"),
            ParseErrorKind::InvalidUriScheme => f.write_str("invalid URI scheme"),
            ParseErrorKind::InvalidParam => f.write_str("invalid parameter"),
            ParseErrorKind::MissingElement(what) => write!(f, "missing {what}"),
            ParseErrorKind::TrailingCharacters => f.write_str("trailing characters after value"),
            ParseErrorKind::Utf8 => f.write_str("invalid UTF-8"),
        }
    }
}

/// The error stored inside [`Header::Invalid`](crate::Header::Invalid):
/// why a known header's value failed its typed grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderParseError {
    /// What went wrong.
    pub kind: ParseErrorKind,
    /// Byte offset *within the header value* where parsing failed.
    pub offset: usize,
}

impl From<ParseError> for HeaderParseError {
    fn from(e: ParseError) -> Self {
        HeaderParseError {
            kind: e.kind,
            offset: e.offset,
        }
    }
}

impl fmt::Display for HeaderParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at value byte {}", self.kind, self.offset)
    }
}

impl std::error::Error for HeaderParseError {}
