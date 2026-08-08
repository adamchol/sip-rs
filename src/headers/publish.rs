//! Event-state publication headers (RFC 3903): [`SipETag`], [`SipIfMatch`].

use crate::encode::{impl_display_via_encode, Encode};
use crate::error::ParseError;
use crate::parser::Scanner;
use crate::ByteStr;
use bytes::BytesMut;

macro_rules! entity_tag_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        pub struct $name(pub ByteStr);

        impl $name {
            /// Creates the header from an entity-tag token.
            pub fn new(tag: impl Into<ByteStr>) -> Self {
                $name(tag.into())
            }

            /// The entity-tag.
            pub fn as_str(&self) -> &str {
                self.0.as_str()
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                s.skip_lws();
                Ok($name(s.take_token()?))
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                out.extend_from_slice(self.0.as_bytes());
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                crate::parser::parse_complete(s, Self::parse)
            }
        }

        impl_display_via_encode!($name);
    };
}

entity_tag_header! {
    /// The `SIP-ETag` header (RFC 3903): entity-tag assigned to a
    /// publication, returned in the 2xx to PUBLISH.
    SipETag
}

entity_tag_header! {
    /// The `SIP-If-Match` header (RFC 3903): the entity-tag of the
    /// publication a PUBLISH refreshes, modifies or removes.
    SipIfMatch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode() {
        let e: SipETag = "dx200xyz".parse().unwrap();
        assert_eq!(e.as_str(), "dx200xyz");
        assert_eq!(e.to_string(), "dx200xyz");
        let m: SipIfMatch = "dx200xyz".parse().unwrap();
        assert_eq!(m.0, e.0);
    }

    #[test]
    fn rejects_non_token() {
        assert!("two tokens".parse::<SipETag>().is_err());
    }
}
