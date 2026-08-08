//! Answer-mode headers (RFC 5373): [`AnswerMode`], [`PrivAnswerMode`] —
//! requesting automatic or manual answering (intercom, push-to-talk).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::params::Params;
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// The value token of an answer-mode header.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnswerModeValue {
    /// `Manual` — a human should answer.
    Manual,
    /// `Auto` — the UA should answer automatically.
    Auto,
    /// Any other token.
    Other(ByteStr),
}

impl AnswerModeValue {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            AnswerModeValue::Manual => "Manual",
            AnswerModeValue::Auto => "Auto",
            AnswerModeValue::Other(s) => s.as_str(),
        }
    }

    fn from_token(token: ByteStr) -> AnswerModeValue {
        if token.eq_ignore_ascii_case("manual") {
            AnswerModeValue::Manual
        } else if token.eq_ignore_ascii_case("auto") {
            AnswerModeValue::Auto
        } else {
            AnswerModeValue::Other(token)
        }
    }
}

/// The `Answer-Mode` header (RFC 5373).
///
/// ```
/// use sip_rs::{AnswerMode, AnswerModeValue};
///
/// let a: AnswerMode = "Auto;require".parse().unwrap();
/// assert_eq!(a.mode, AnswerModeValue::Auto);
/// assert!(a.require);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerMode {
    /// The requested mode.
    pub mode: AnswerModeValue,
    /// The `;require` flag: reject the request if the mode cannot be
    /// honored.
    pub require: bool,
    /// Any other parameters.
    pub params: Params,
}

impl AnswerMode {
    /// Creates an `Answer-Mode`.
    pub fn new(mode: AnswerModeValue) -> AnswerMode {
        AnswerMode {
            mode,
            require: false,
            params: Params::new(),
        }
    }

    /// Sets the `;require` flag.
    pub fn required(mut self) -> AnswerMode {
        self.require = true;
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<AnswerMode, ParseError> {
        s.skip_lws();
        let mode = AnswerModeValue::from_token(s.take_token()?);
        let mut params = Params::parse(s)?;
        let require = params.remove("require").is_some();
        Ok(AnswerMode {
            mode,
            require,
            params,
        })
    }
}

impl Encode for AnswerMode {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.mode.as_str().as_bytes());
        if self.require {
            out.put_slice(b";require");
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for AnswerMode {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, AnswerMode::parse)
    }
}

/// The `Priv-Answer-Mode` header (RFC 5373): like [`AnswerMode`] but for
/// privileged answering services.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivAnswerMode(pub AnswerMode);

impl PrivAnswerMode {
    pub(crate) fn parse(s: &mut Scanner) -> Result<PrivAnswerMode, ParseError> {
        Ok(PrivAnswerMode(AnswerMode::parse(s)?))
    }
}

impl core::ops::Deref for PrivAnswerMode {
    type Target = AnswerMode;

    fn deref(&self) -> &AnswerMode {
        &self.0
    }
}

impl core::ops::DerefMut for PrivAnswerMode {
    fn deref_mut(&mut self) -> &mut AnswerMode {
        &mut self.0
    }
}

impl Encode for PrivAnswerMode {
    fn encode(&self, out: &mut BytesMut) {
        self.0.encode(out);
    }
}

impl core::str::FromStr for PrivAnswerMode {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, PrivAnswerMode::parse)
    }
}

impl_display_via_encode!(AnswerMode, PrivAnswerMode);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_round_trip() {
        let a: AnswerMode = "Manual".parse().unwrap();
        assert_eq!(a.mode, AnswerModeValue::Manual);
        assert!(!a.require);
        assert_eq!(a.to_string(), "Manual");

        let a: PrivAnswerMode = "Auto;require".parse().unwrap();
        assert!(a.require);
        assert_eq!(a.to_string(), "Auto;require");
    }
}
