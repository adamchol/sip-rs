//! Grammar helpers shared by every parser: character classes, quoting,
//! percent-encoding, and `FromStr` plumbing.

use crate::error::ParseError;
use crate::parser::Scanner;
use bytes::Bytes;

/// RFC 3261 `token` charset:
/// `alphanum / "-" / "." / "!" / "%" / "*" / "_" / "+" / "`" / "'" / "~"`.
pub(crate) fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
        )
}

/// RFC 3261 `word` charset (Call-ID, tags): token chars plus
/// `( ) < > : \ " / [ ] ? { }`.
pub(crate) fn is_word_char(b: u8) -> bool {
    is_token_char(b)
        || matches!(
            b,
            b'(' | b')'
                | b'<'
                | b'>'
                | b':'
                | b'\\'
                | b'"'
                | b'/'
                | b'['
                | b']'
                | b'?'
                | b'{'
                | b'}'
        )
}

/// Runs a `Scanner`-based parser over a standalone `&str`, requiring it to
/// consume the whole input (surrounding LWS tolerated). Backs `FromStr` impls.
pub(crate) fn parse_complete<T>(
    input: &str,
    parse: impl FnOnce(&mut Scanner) -> Result<T, ParseError>,
) -> Result<T, ParseError> {
    let buf = Bytes::copy_from_slice(input.as_bytes());
    let mut s = Scanner::new(&buf);
    s.skip_lws();
    let value = parse(&mut s)?;
    s.expect_eof()?;
    Ok(value)
}

/// Unescapes a quoted-string body (`\X` → `X`). Returns a borrowed slice when
/// no escapes are present.
pub(crate) fn unescape_quoted(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('\\') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Escapes a string for use inside a quoted-string (`"` and `\` get a
/// backslash). Returns the input unchanged when nothing needs escaping.
pub(crate) fn escape_quoted(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains(['"', '\\']) {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len() + 2);
    for c in raw.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    std::borrow::Cow::Owned(out)
}

/// Decodes `%XX` percent-escapes. Malformed escapes are left as-is rather
/// than erroring (leniency for wild traffic). Non-UTF-8 decodes become
/// U+FFFD replacement characters.
pub(crate) fn percent_decode(raw: &str) -> std::borrow::Cow<'_, str> {
    if !raw.contains('%') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => std::borrow::Cow::Owned(s),
        Err(e) => std::borrow::Cow::Owned(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

/// Percent-encodes every byte for which `is_allowed` is false ('%' is always
/// encoded). Returns the input unchanged when nothing needs encoding.
pub(crate) fn percent_encode(
    raw: &str,
    is_allowed: impl Fn(u8) -> bool,
) -> std::borrow::Cow<'_, str> {
    let needs = raw.bytes().any(|b| b == b'%' || !is_allowed(b));
    if !needs {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for b in raw.bytes() {
        if b != b'%' && is_allowed(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(
                char::from_digit(u32::from(b >> 4), 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            out.push(
                char::from_digit(u32::from(b & 0xf), 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_roundtrip() {
        assert_eq!(percent_decode("alice%40home"), "alice@home");
        assert_eq!(percent_decode("no-escapes"), "no-escapes");
        assert_eq!(percent_decode("bad%zz"), "bad%zz"); // malformed left alone
        assert_eq!(
            percent_encode("alice@home", |b| b.is_ascii_alphanumeric()),
            "alice%40home"
        );
    }

    #[test]
    fn unescape_and_escape() {
        assert_eq!(unescape_quoted(r#"a\"b\\c"#), r#"a"b\c"#);
        assert_eq!(escape_quoted(r#"a"b\c"#), r#"a\"b\\c"#);
        assert!(matches!(
            unescape_quoted("plain"),
            std::borrow::Cow::Borrowed(_)
        ));
    }
}
