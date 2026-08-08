//! Generic `;name=value` parameter machinery shared by URIs and headers.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::parser::{self, Scanner};
use bytes::{BufMut, BytesMut};
use std::borrow::Cow;

/// The value of a [`Param`].
///
/// Remembers whether the value was a quoted string on the wire so encoding
/// restores the original form. For quoted values, `raw` is the content
/// between the quotes with backslash escapes intact;
/// [`unescaped`](ParamValue::unescaped) gives the logical value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamValue {
    raw: ByteStr,
    quoted: bool,
}

impl ParamValue {
    /// An unquoted token value.
    pub fn token(raw: impl Into<ByteStr>) -> Self {
        ParamValue {
            raw: raw.into(),
            quoted: false,
        }
    }

    /// A quoted-string value. `content` is the *unescaped* logical value;
    /// escaping is applied on encode.
    pub fn quoted(content: impl AsRef<str>) -> Self {
        let escaped = parser::escape_quoted(content.as_ref()).into_owned();
        ParamValue {
            raw: ByteStr::from(escaped),
            quoted: true,
        }
    }

    /// The raw value: for quoted values, escapes are still present.
    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    /// The logical value with quoted-string escapes resolved.
    pub fn unescaped(&self) -> Cow<'_, str> {
        if self.quoted {
            parser::unescape_quoted(self.raw.as_str())
        } else {
            Cow::Borrowed(self.raw.as_str())
        }
    }

    /// Whether the value was (or will be) a quoted string on the wire.
    pub fn is_quoted(&self) -> bool {
        self.quoted
    }
}

impl Encode for ParamValue {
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

/// One `;name` or `;name=value` parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    name: ByteStr,
    value: Option<ParamValue>,
}

impl Param {
    /// A valueless flag parameter (`;lr`).
    pub fn flag(name: impl Into<ByteStr>) -> Self {
        Param {
            name: name.into(),
            value: None,
        }
    }

    /// A `;name=value` parameter.
    pub fn new(name: impl Into<ByteStr>, value: ParamValue) -> Self {
        Param {
            name: name.into(),
            value: Some(value),
        }
    }

    /// The parameter name (case-insensitive on the wire).
    pub fn name(&self) -> &str {
        self.name.as_str()
    }

    /// The value, or `None` for flag parameters.
    pub fn value(&self) -> Option<&ParamValue> {
        self.value.as_ref()
    }

    pub(crate) fn into_parts(self) -> (ByteStr, Option<ParamValue>) {
        (self.name, self.value)
    }
}

impl Encode for Param {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.name.as_bytes());
        if let Some(v) = &self.value {
            out.put_u8(b'=');
            v.encode(out);
        }
    }
}

/// An ordered collection of generic `;name=value` parameters.
///
/// Typed header structs pull grammar-significant parameters out into real
/// fields; `Params` holds whatever else was present, in wire order. Name
/// lookup is case-insensitive (RFC 3261 §7.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Params(Vec<Param>);

impl Params {
    /// An empty parameter list.
    pub const fn new() -> Self {
        Params(Vec::new())
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The first parameter with this name (case-insensitive).
    pub fn get(&self, name: &str) -> Option<&Param> {
        self.0.iter().find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// The raw value of `name`, if the parameter exists and has a value.
    pub fn value_of(&self, name: &str) -> Option<&str> {
        self.get(name)?.value().map(ParamValue::as_str)
    }

    /// Whether a parameter with this name exists (flag or valued).
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// Appends a parameter as-is.
    pub fn push(&mut self, param: Param) {
        self.0.push(param);
    }

    /// Sets `name` to `value`, replacing an existing parameter of that name
    /// or appending.
    pub fn set(&mut self, name: impl Into<ByteStr>, value: ParamValue) {
        let name = name.into();
        match self
            .0
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&name))
        {
            Some(p) => p.value = Some(value),
            None => self.0.push(Param::new(name, value)),
        }
    }

    /// Sets a flag parameter (idempotent).
    pub fn set_flag(&mut self, name: impl Into<ByteStr>) {
        let name = name.into();
        if !self.contains(&name) {
            self.0.push(Param::flag(name));
        }
    }

    /// Removes and returns the first parameter with this name.
    pub fn remove(&mut self, name: &str) -> Option<Param> {
        let idx = self
            .0
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(name))?;
        Some(self.0.remove(idx))
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &Param> {
        self.0.iter()
    }

    /// Parses zero or more `;name[=value]` groups (leading `;` required for
    /// each). Stops at the first byte that cannot start another parameter.
    pub(crate) fn parse(s: &mut Scanner) -> Result<Params, ParseError> {
        let mut params = Params::new();
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b';') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            let param = parse_one_param(s)?;
            params.push(param);
        }
        Ok(params)
    }
}

/// Parses `name[=value]` where name is a token and value is a token-ish run
/// or a quoted string. Used for header field parameters.
pub(crate) fn parse_one_param(s: &mut Scanner) -> Result<Param, ParseError> {
    let name = s
        .take_token()
        .map_err(|e| ParseError::new(ParseErrorKind::InvalidParam, e.offset))?;
    let checkpoint = s.pos();
    s.skip_lws();
    if !s.eat(b'=') {
        s.set_pos(checkpoint);
        return Ok(Param { name, value: None });
    }
    s.skip_lws();
    let value = parse_param_value(s)?;
    Ok(Param {
        name,
        value: Some(value),
    })
}

/// Parses a parameter value: quoted string, or a liberal unquoted run
/// (`gen-value = token / host / quoted-string`, so `:`/`[`/`]` must be
/// accepted for values like IPv6 `received=` addresses).
pub(crate) fn parse_param_value(s: &mut Scanner) -> Result<ParamValue, ParseError> {
    if s.peek() == Some(b'"') {
        let raw = s.take_quoted_string()?;
        return Ok(ParamValue { raw, quoted: true });
    }
    let raw = s.take_while(is_param_value_char);
    if raw.is_empty() {
        return Err(s.err(ParseErrorKind::InvalidParam));
    }
    Ok(ParamValue { raw, quoted: false })
}

pub(crate) fn is_param_value_char(b: u8) -> bool {
    parser::is_token_char(b) || matches!(b, b':' | b'[' | b']' | b'/' | b'@' | b'&' | b'$')
}

impl Encode for Params {
    fn encode(&self, out: &mut BytesMut) {
        for p in &self.0 {
            out.put_u8(b';');
            p.encode(out);
        }
    }
}

impl_display_via_encode!(Params, Param, ParamValue);

impl FromIterator<Param> for Params {
    fn from_iter<T: IntoIterator<Item = Param>>(iter: T) -> Self {
        Params(iter.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn parse_str(input: &'static str) -> Params {
        let buf = Bytes::from_static(input.as_bytes());
        let mut s = Scanner::new(&buf);
        Params::parse(&mut s).unwrap()
    }

    #[test]
    fn parses_mixed_params() {
        let p = parse_str(";lr;transport=tcp;note=\"a;b\"");
        assert!(p.contains("lr"));
        assert!(p.contains("LR")); // case-insensitive
        assert_eq!(p.value_of("transport"), Some("tcp"));
        assert_eq!(p.get("note").unwrap().value().unwrap().unescaped(), "a;b");
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn round_trips() {
        let p = parse_str(";lr;maddr=[2001:db8::1];q=0.5;name=\"say \\\"hi\\\"\"");
        assert_eq!(
            p.to_string(),
            ";lr;maddr=[2001:db8::1];q=0.5;name=\"say \\\"hi\\\"\""
        );
    }

    #[test]
    fn stops_at_non_param() {
        let buf = Bytes::from_static(b";lr, <sip:next>");
        let mut s = Scanner::new(&buf);
        let p = Params::parse(&mut s).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(s.rest(), b", <sip:next>");
    }

    #[test]
    fn quoted_builder_escapes() {
        let v = ParamValue::quoted("say \"hi\"");
        assert_eq!(v.to_string(), "\"say \\\"hi\\\"\"");
        assert_eq!(v.unescaped(), "say \"hi\"");
    }

    #[test]
    fn set_and_remove() {
        let mut p = Params::new();
        p.set("expires", ParamValue::token("3600"));
        p.set_flag("lr");
        p.set("expires", ParamValue::token("60"));
        assert_eq!(p.value_of("expires"), Some("60"));
        assert_eq!(p.len(), 2);
        p.remove("lr");
        assert!(!p.contains("lr"));
    }
}
