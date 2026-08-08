//! Internal byte-cursor over a [`Bytes`] buffer that every parser builds on.

use crate::ByteStr;
use crate::error::{ParseError, ParseErrorKind};
use bytes::Bytes;

/// A cursor over a `Bytes` buffer producing zero-copy [`ByteStr`] slices.
///
/// All per-header parse functions have the shape
/// `fn parse(s: &mut Scanner) -> Result<T, ParseError>` so they compose both
/// under message parsing and standalone `FromStr` impls.
pub(crate) struct Scanner<'a> {
    buf: &'a Bytes,
    pos: usize,
}

impl<'a> Scanner<'a> {
    pub fn new(buf: &'a Bytes) -> Self {
        Scanner { buf, pos: 0 }
    }

    /// The bytes still ahead of the cursor.
    #[cfg(test)]
    pub fn rest(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn set_pos(&mut self, pos: usize) {
        debug_assert!(pos <= self.buf.len());
        self.pos = pos;
    }

    pub fn peek(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    pub fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    /// Consumes `b` if it is next; returns whether it did.
    pub fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    pub fn expect(&mut self, b: u8) -> Result<(), ParseError> {
        if self.eat(b) {
            Ok(())
        } else {
            Err(self.err(ParseErrorKind::ExpectedChar(b as char)))
        }
    }

    /// Consumes the ASCII-case-insensitive `prefix` if it is next.
    pub fn eat_str_ci(&mut self, prefix: &str) -> bool {
        let end = self.pos + prefix.len();
        if end <= self.buf.len() && self.buf[self.pos..end].eq_ignore_ascii_case(prefix.as_bytes())
        {
            self.pos = end;
            true
        } else {
            false
        }
    }

    /// Zero-copy slice from `from` to the current position, validated as UTF-8.
    pub fn slice(&self, from: usize) -> Result<ByteStr, ParseError> {
        ByteStr::slice_of(self.buf, from..self.pos)
            .map_err(|e| ParseError::new(ParseErrorKind::Utf8, from + e.valid_up_to()))
    }

    /// Takes bytes while `pred` holds. The predicate is only consulted for
    /// ASCII bytes (anything ≥ 0x80 stops the scan), so the result is always
    /// valid UTF-8 without a validation pass.
    pub fn take_while(&mut self, pred: impl Fn(u8) -> bool) -> ByteStr {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b < 0x80 && pred(b) {
                self.pos += 1;
            } else {
                break;
            }
        }
        // ASCII-only content: infallible
        self.slice(start).expect("ascii is valid utf-8")
    }

    /// Takes one or more RFC 3261 `token` characters.
    pub fn take_token(&mut self) -> Result<ByteStr, ParseError> {
        let t = self.take_while(super::is_token_char);
        if t.is_empty() {
            Err(self.err(ParseErrorKind::ExpectedToken))
        } else {
            Ok(t)
        }
    }

    /// Parses a `quoted-string` (cursor must be on the opening `"`).
    /// Returns the content between the quotes with escape sequences intact.
    pub fn take_quoted_string(&mut self) -> Result<ByteStr, ParseError> {
        self.expect(b'"')?;
        let start = self.pos;
        loop {
            match self.bump() {
                Some(b'"') => {
                    let end = self.pos - 1;
                    return ByteStr::slice_of(self.buf, start..end).map_err(|e| {
                        ParseError::new(ParseErrorKind::Utf8, start + e.valid_up_to())
                    });
                }
                Some(b'\\') => {
                    if self.bump().is_none() {
                        return Err(self.err(ParseErrorKind::UnterminatedQuote));
                    }
                }
                Some(_) => {}
                None => return Err(self.err(ParseErrorKind::UnterminatedQuote)),
            }
        }
    }

    /// Skips SP and HT.
    pub fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ') | Some(b'\t')) {
            self.pos += 1;
        }
    }

    /// Skips linear whitespace: SP, HT, and CRLF/LF when followed by SP or HT
    /// (line folding, for values parsed standalone).
    pub fn skip_lws(&mut self) {
        loop {
            match self.peek() {
                Some(b' ') | Some(b'\t') => self.pos += 1,
                Some(b'\r') | Some(b'\n') => {
                    // consume a line break only if the next line starts with WSP
                    let mut probe = self.pos;
                    if self.buf.get(probe) == Some(&b'\r') {
                        probe += 1;
                    }
                    if self.buf.get(probe) == Some(&b'\n') {
                        probe += 1;
                    }
                    if probe > self.pos && matches!(self.buf.get(probe), Some(b' ') | Some(b'\t')) {
                        self.pos = probe + 1;
                    } else {
                        break;
                    }
                }
                _ => break,
            }
        }
    }

    /// Parses a decimal `u64`, overflow-checked.
    pub fn parse_u64(&mut self) -> Result<u64, ParseError> {
        let mut n: u64 = 0;
        let mut any = false;
        while let Some(b @ b'0'..=b'9') = self.peek() {
            any = true;
            n = n
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(b - b'0')))
                .ok_or_else(|| self.err(ParseErrorKind::IntegerOverflow))?;
            self.pos += 1;
        }
        if any {
            Ok(n)
        } else {
            Err(self.err(ParseErrorKind::ExpectedDigit))
        }
    }

    pub fn parse_u32(&mut self) -> Result<u32, ParseError> {
        let start = self.pos;
        u32::try_from(self.parse_u64()?)
            .map_err(|_| ParseError::new(ParseErrorKind::IntegerOverflow, start))
    }

    pub fn parse_u16(&mut self) -> Result<u16, ParseError> {
        let start = self.pos;
        u16::try_from(self.parse_u64()?)
            .map_err(|_| ParseError::new(ParseErrorKind::IntegerOverflow, start))
    }

    pub fn parse_u8(&mut self) -> Result<u8, ParseError> {
        let start = self.pos;
        u8::try_from(self.parse_u64()?)
            .map_err(|_| ParseError::new(ParseErrorKind::IntegerOverflow, start))
    }

    /// Skips LWS and errors with `TrailingCharacters` unless at end of input.
    pub fn expect_eof(&mut self) -> Result<(), ParseError> {
        self.skip_lws();
        if self.is_eof() {
            Ok(())
        } else {
            Err(self.err(ParseErrorKind::TrailingCharacters))
        }
    }

    pub fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError::new(kind, self.pos)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(s: &'static str) -> (Bytes, usize) {
        (Bytes::from_static(s.as_bytes()), 0)
    }

    #[test]
    fn tokens_and_ws() {
        let (buf, _) = scan("INVITE  sip:x");
        let mut s = Scanner::new(&buf);
        assert_eq!(s.take_token().unwrap(), "INVITE");
        s.skip_ws();
        assert_eq!(s.peek(), Some(b's'));
    }

    #[test]
    fn quoted_string_with_escapes() {
        let (buf, _) = scan(r#""Bob \"the\" Builder" rest"#);
        let mut s = Scanner::new(&buf);
        let q = s.take_quoted_string().unwrap();
        assert_eq!(q, r#"Bob \"the\" Builder"#);
        assert_eq!(s.rest(), b" rest");
    }

    #[test]
    fn unterminated_quote() {
        let (buf, _) = scan(r#""never ends"#);
        let mut s = Scanner::new(&buf);
        assert_eq!(
            s.take_quoted_string().unwrap_err().kind,
            ParseErrorKind::UnterminatedQuote
        );
    }

    #[test]
    fn numbers_overflow_checked() {
        let (buf, _) = scan("4294967296");
        let mut s = Scanner::new(&buf);
        assert_eq!(
            s.parse_u32().unwrap_err().kind,
            ParseErrorKind::IntegerOverflow
        );
    }

    #[test]
    fn lws_folding() {
        let (buf, _) = scan("a \r\n\t b");
        let mut s = Scanner::new(&buf);
        s.bump();
        s.skip_lws();
        assert_eq!(s.peek(), Some(b'b'));
    }

    #[test]
    fn lws_stops_at_bare_crlf() {
        let (buf, _) = scan("a\r\nb");
        let mut s = Scanner::new(&buf);
        s.bump();
        s.skip_lws();
        assert_eq!(s.peek(), Some(b'\r'));
    }

    #[test]
    fn take_while_stops_at_non_ascii() {
        let buf = Bytes::from_static("ab\u{00e9}cd".as_bytes());
        let mut s = Scanner::new(&buf);
        let t = s.take_while(|b| b.is_ascii_alphanumeric());
        assert_eq!(t, "ab");
    }
}
