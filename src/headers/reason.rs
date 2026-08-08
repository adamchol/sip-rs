//! The `Reason` header (RFC 3326): [`Reason`], [`ReasonProtocol`],
//! [`Reasons`].

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::ParseError;
use crate::params::Params;
use crate::parser::{self, Scanner};
use bytes::{BufMut, BytesMut};

/// The protocol namespace of a [`Reason`] value.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReasonProtocol {
    /// `SIP` — the cause is a SIP status code.
    Sip,
    /// `Q.850` — the cause is an ISDN/ISUP cause code.
    Q850,
    /// Any other token.
    Other(ByteStr),
}

impl ReasonProtocol {
    /// The wire form.
    pub fn as_str(&self) -> &str {
        match self {
            ReasonProtocol::Sip => "SIP",
            ReasonProtocol::Q850 => "Q.850",
            ReasonProtocol::Other(s) => s.as_str(),
        }
    }

    fn from_token(token: ByteStr) -> ReasonProtocol {
        if token.eq_ignore_ascii_case("SIP") {
            ReasonProtocol::Sip
        } else if token.eq_ignore_ascii_case("Q.850") {
            ReasonProtocol::Q850
        } else {
            ReasonProtocol::Other(token)
        }
    }
}

/// One `Reason` value (RFC 3326): why a request (usually BYE or CANCEL) was
/// generated.
///
/// ```
/// use sip_rs::{Reason, ReasonProtocol};
///
/// let r: Reason = "Q.850;cause=16;text=\"Terminated\"".parse().unwrap();
/// assert_eq!(r.protocol, ReasonProtocol::Q850);
/// assert_eq!(r.cause, Some(16));
/// assert_eq!(r.text.as_deref(), Some("Terminated"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    /// The protocol namespace of the cause code.
    pub protocol: ReasonProtocol,
    /// The `;cause=` code (SIP status or Q.850 cause).
    pub cause: Option<u16>,
    /// The `;text=` human-readable explanation (unescaped).
    pub text: Option<ByteStr>,
    /// Any other parameters.
    pub params: Params,
}

impl Reason {
    /// A SIP-protocol reason with a status cause.
    pub fn sip(cause: u16) -> Reason {
        Reason {
            protocol: ReasonProtocol::Sip,
            cause: Some(cause),
            text: None,
            params: Params::new(),
        }
    }

    /// A Q.850 reason with a cause code.
    pub fn q850(cause: u16) -> Reason {
        Reason {
            protocol: ReasonProtocol::Q850,
            cause: Some(cause),
            text: None,
            params: Params::new(),
        }
    }

    /// Sets `;text=`.
    pub fn with_text(mut self, text: impl Into<ByteStr>) -> Reason {
        self.text = Some(text.into());
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Reason, ParseError> {
        s.skip_lws();
        let protocol = ReasonProtocol::from_token(s.take_token()?);
        let mut params = Params::parse(s)?;
        let cause = match params.remove("cause") {
            Some(p) => match p.value().and_then(|v| v.as_str().parse().ok()) {
                Some(c) => Some(c),
                None => {
                    params.push(p);
                    None
                }
            },
            None => None,
        };
        let text = params
            .remove("text")
            .and_then(|p| p.value().map(|v| ByteStr::from(v.unescaped().into_owned())));
        Ok(Reason {
            protocol,
            cause,
            text,
            params,
        })
    }
}

impl Encode for Reason {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.protocol.as_str().as_bytes());
        if let Some(cause) = self.cause {
            out.put_slice(b";cause=");
            put_u64(out, u64::from(cause));
        }
        if let Some(text) = &self.text {
            out.put_slice(b";text=\"");
            out.put_slice(parser::escape_quoted(text).as_bytes());
            out.put_u8(b'"');
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for Reason {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Reason::parse)
    }
}

/// The `Reason` header line: one or more comma-separated [`Reason`] values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Reasons(pub Vec<Reason>);

impl Reasons {
    /// A single-value header.
    pub fn single(reason: Reason) -> Reasons {
        Reasons(vec![reason])
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Reasons, ParseError> {
        Ok(Reasons(super::accept::parse_comma_list(s, Reason::parse)?))
    }
}

impl core::ops::Deref for Reasons {
    type Target = Vec<Reason>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for Reasons {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Encode for Reasons {
    fn encode(&self, out: &mut BytesMut) {
        super::accept::encode_comma_list(&self.0, out);
    }
}

impl core::str::FromStr for Reasons {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Reasons::parse)
    }
}

impl From<Reason> for Reasons {
    fn from(r: Reason) -> Reasons {
        Reasons::single(r)
    }
}

impl_display_via_encode!(Reason, Reasons);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_protocols() {
        let r: Reasons = "SIP;cause=200;text=\"Call completed elsewhere\", Q.850;cause=16"
            .parse()
            .unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].protocol, ReasonProtocol::Sip);
        assert_eq!(r[0].cause, Some(200));
        assert_eq!(r[0].text.as_deref(), Some("Call completed elsewhere"));
        assert_eq!(r[1].protocol, ReasonProtocol::Q850);
    }

    #[test]
    fn round_trip() {
        let text = "SIP;cause=486;text=\"Busy Here\"";
        let r: Reason = text.parse().unwrap();
        assert_eq!(r.to_string(), text);
    }

    #[test]
    fn builder() {
        let r = Reason::q850(31).with_text("Normal, unspecified");
        assert_eq!(r.to_string(), "Q.850;cause=31;text=\"Normal, unspecified\"");
    }
}
