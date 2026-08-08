//! [`TelUri`]: `tel:` URIs (RFC 3966), modeled minimally.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::params::{Param, ParamValue, Params};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// A `tel:` URI (RFC 3966): a telephone number plus parameters.
///
/// ```
/// use sip_rs::TelUri;
///
/// let uri: TelUri = "tel:+1-201-555-0123".parse().unwrap();
/// assert!(uri.is_global());
/// assert_eq!(uri.number(), "+1-201-555-0123");
/// assert_eq!(uri.digits(), "12015550123");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelUri {
    /// The telephone number as written, visual separators included
    /// (`+1-201-555-0123`).
    pub number: ByteStr,
    /// URI parameters (`;phone-context=`, `;ext=`, …).
    pub params: Params,
}

impl TelUri {
    /// Creates a `tel:` URI from a number (`+`-prefixed for global numbers).
    pub fn new(number: impl Into<ByteStr>) -> TelUri {
        TelUri {
            number: number.into(),
            params: Params::new(),
        }
    }

    /// Whether this is a global number (starts with `+`).
    pub fn is_global(&self) -> bool {
        self.number.starts_with('+')
    }

    /// The number as written.
    pub fn number(&self) -> &str {
        self.number.as_str()
    }

    /// The dialable digits: visual separators (`-`, `.`, `(`, `)`) and the
    /// leading `+` stripped.
    pub fn digits(&self) -> String {
        self.number
            .chars()
            .filter(|c| !matches!(c, '+' | '-' | '.' | '(' | ')'))
            .collect()
    }

    /// The `;phone-context=` parameter, required for local numbers.
    pub fn phone_context(&self) -> Option<&str> {
        self.params.value_of("phone-context")
    }

    /// The `;ext=` extension parameter.
    pub fn extension(&self) -> Option<&str> {
        self.params.value_of("ext")
    }

    /// Sets `;phone-context=`.
    pub fn with_phone_context(mut self, context: impl Into<ByteStr>) -> TelUri {
        self.params
            .set("phone-context", ParamValue::token(context.into()));
        self
    }

    /// RFC 3966 §3 comparison, kept to the basic rules: both URIs must be of
    /// the same kind (global/local); numbers compare by their dialable
    /// [`digits`](TelUri::digits) (visual separators stripped,
    /// case-insensitive); local numbers additionally require an identical
    /// (case-insensitive) `;phone-context=`. A local number without a
    /// `phone-context` compares equivalent to nothing. Other parameters are
    /// not considered.
    pub fn equivalent(&self, other: &TelUri) -> bool {
        if self.is_global() != other.is_global()
            || !self.digits().eq_ignore_ascii_case(&other.digits())
        {
            return false;
        }
        if self.is_global() {
            return true;
        }
        match (self.phone_context(), other.phone_context()) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        }
    }

    /// Parses the part after `tel:`.
    pub(crate) fn parse(s: &mut Scanner) -> Result<TelUri, ParseError> {
        let number = s.take_while(is_tel_number_char);
        if number.is_empty() {
            return Err(s.err(ParseErrorKind::MissingElement("telephone number")));
        }
        // tel: parameters share the generic ;name=value shape; values may
        // contain tel-specific chars ('+', '.') which are token chars already.
        let mut params = Params::new();
        while s.eat(b';') {
            let name = s.take_while(|b| crate::parser::is_token_char(b) && b != b'=');
            if name.is_empty() {
                break;
            }
            if s.eat(b'=') {
                let value = s.take_while(is_tel_param_value_char);
                params.push(Param::new(name, ParamValue::token(value)));
            } else {
                params.push(Param::flag(name));
            }
        }
        Ok(TelUri { number, params })
    }
}

/// Digits, `+`, visual separators, and hex/pause/wait chars for local numbers.
fn is_tel_number_char(b: u8) -> bool {
    b.is_ascii_hexdigit()
        || matches!(
            b,
            b'+' | b'-' | b'.' | b'(' | b')' | b'*' | b'#' | b'p' | b'w'
        )
}

fn is_tel_param_value_char(b: u8) -> bool {
    crate::parser::is_token_char(b) || matches!(b, b'+' | b':' | b'[' | b']' | b'/')
}

impl core::str::FromStr for TelUri {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, |sc| {
            if !sc.eat_str_ci("tel:") {
                return Err(sc.err(ParseErrorKind::InvalidUriScheme));
            }
            TelUri::parse(sc)
        })
    }
}

impl Encode for TelUri {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(b"tel:");
        out.put_slice(self.number.as_bytes());
        self.params.encode(out);
    }
}

impl_display_via_encode!(TelUri);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_number() {
        let uri: TelUri = "tel:+1-201-555-0123".parse().unwrap();
        assert!(uri.is_global());
        assert_eq!(uri.digits(), "12015550123");
        assert_eq!(uri.to_string(), "tel:+1-201-555-0123");
    }

    #[test]
    fn local_number_with_context() {
        let uri: TelUri = "tel:7042;phone-context=example.com".parse().unwrap();
        assert!(!uri.is_global());
        assert_eq!(uri.phone_context(), Some("example.com"));
        assert_eq!(uri.to_string(), "tel:7042;phone-context=example.com");
    }

    #[test]
    fn rejects_empty() {
        assert!("tel:".parse::<TelUri>().is_err());
    }

    fn tel(s: &str) -> TelUri {
        s.parse().unwrap()
    }

    #[test]
    fn equivalence() {
        // RFC 3966 §4 example pair
        assert!(tel("tel:+1-201-555-0123").equivalent(&tel("tel:+12015550123")));
        assert!(!tel("tel:+12015550123").equivalent(&tel("tel:+12015550124")));
        // local numbers need matching phone-context
        assert!(
            tel("tel:7042;phone-context=example.com")
                .equivalent(&tel("tel:70.42;phone-context=EXAMPLE.COM"))
        );
        assert!(
            !tel("tel:7042;phone-context=example.com")
                .equivalent(&tel("tel:7042;phone-context=example.net"))
        );
        assert!(!tel("tel:7042").equivalent(&tel("tel:7042")));
        // global vs local never match
        assert!(!tel("tel:+7042").equivalent(&tel("tel:7042;phone-context=example.com")));
    }
}
