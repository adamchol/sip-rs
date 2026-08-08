//! The `From` / `To` header value type [`FromTo`] (RFC 3261 §20.20/§20.39).

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::common::{NameAddr, Tag};
use crate::params::Params;
use crate::parser::Scanner;
use crate::uri::Uri;
use bytes::BytesMut;

/// The value of a `From` or `To` header: an address plus the dialog `;tag=`.
///
/// ```
/// use sip_rs::FromTo;
///
/// let from: FromTo = "\"Alice\" <sip:alice@atlanta.com>;tag=1928301774".parse().unwrap();
/// assert_eq!(from.tag.as_ref().unwrap().as_str(), "1928301774");
/// assert_eq!(from.uri().scheme(), "sip");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromTo {
    /// The address (display name + URI).
    pub addr: NameAddr,
    /// The dialog tag, if present.
    pub tag: Option<Tag>,
    /// Any other parameters, in wire order.
    pub params: Params,
}

impl FromTo {
    /// Creates a `From`/`To` value for a URI (no tag).
    pub fn new(addr: impl Into<NameAddr>) -> FromTo {
        FromTo {
            addr: addr.into(),
            tag: None,
            params: Params::new(),
        }
    }

    /// Adds a `;tag=`.
    pub fn with_tag(mut self, tag: impl Into<Tag>) -> FromTo {
        self.tag = Some(tag.into());
        self
    }

    /// The URI.
    pub fn uri(&self) -> &Uri {
        &self.addr.uri
    }

    /// Sets the `;tag=` in place.
    pub fn set_tag(&mut self, tag: impl Into<Tag>) {
        self.tag = Some(tag.into());
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<FromTo, ParseError> {
        let addr = NameAddr::parse(s)?;
        let mut params = Params::parse(s)?;
        let tag = params
            .remove("tag")
            .and_then(|p| p.value().map(|v| Tag::new(v.as_str())));
        Ok(FromTo { addr, tag, params })
    }
}

impl Encode for FromTo {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        if let Some(tag) = &self.tag {
            out.extend_from_slice(b";tag=");
            tag.encode(out);
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for FromTo {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, FromTo::parse)
    }
}

impl From<NameAddr> for FromTo {
    fn from(addr: NameAddr) -> FromTo {
        FromTo::new(addr)
    }
}

impl_display_via_encode!(FromTo);

/// The `Reply-To` header (RFC 3261 §20.31): where the user (not the
/// protocol) prefers replies to go. Same shape as [`FromTo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyTo(pub FromTo);

impl ReplyTo {
    /// Creates a `Reply-To` for an address.
    pub fn new(addr: impl Into<NameAddr>) -> ReplyTo {
        ReplyTo(FromTo::new(addr))
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ReplyTo, ParseError> {
        Ok(ReplyTo(FromTo::parse(s)?))
    }
}

impl core::ops::Deref for ReplyTo {
    type Target = FromTo;

    fn deref(&self) -> &FromTo {
        &self.0
    }
}

impl core::ops::DerefMut for ReplyTo {
    fn deref_mut(&mut self) -> &mut FromTo {
        &mut self.0
    }
}

impl Encode for ReplyTo {
    fn encode(&self, out: &mut BytesMut) {
        self.0.encode(out);
    }
}

impl core::str::FromStr for ReplyTo {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, ReplyTo::parse)
    }
}

impl_display_via_encode!(ReplyTo);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_from_with_tag() {
        let f: FromTo = "Alice <sip:alice@atlanta.com>;tag=88sja8x;x-extra=1"
            .parse()
            .unwrap();
        assert_eq!(f.tag.as_ref().unwrap().as_str(), "88sja8x");
        assert_eq!(f.params.value_of("x-extra"), Some("1"));
        assert!(!f.params.contains("tag")); // hoisted out of params
    }

    #[test]
    fn bare_addr_spec_params_are_header_params() {
        // Without <>, the ;tag belongs to the header, not the URI
        let f: FromTo = "sip:bob@biloxi.com;tag=a6c85cf".parse().unwrap();
        assert_eq!(f.tag.as_ref().unwrap().as_str(), "a6c85cf");
        assert!(f.uri().sip().unwrap().params.is_empty());
        assert_eq!(f.to_string(), "sip:bob@biloxi.com;tag=a6c85cf");
    }

    #[test]
    fn round_trip_preserves_order() {
        let text = "\"A. G. Bell\" <sip:agb@bell-telephone.com>;tag=a48s;day=tuesday";
        let f: FromTo = text.parse().unwrap();
        assert_eq!(f.to_string(), text);
    }

    #[test]
    fn builder() {
        let f = FromTo::new("sip:alice@atlanta.com".parse::<crate::SipUri>().unwrap())
            .with_tag("1928301774");
        assert_eq!(f.to_string(), "<sip:alice@atlanta.com>;tag=1928301774");
    }
}
