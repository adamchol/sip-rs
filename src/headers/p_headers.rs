//! Private-extension headers for trusted networks (RFC 3325):
//! `P-Asserted-Identity`, `P-Preferred-Identity`, plus `Privacy` (RFC 3323).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::accept::{encode_comma_list, parse_comma_list};
use crate::headers::common::NameAddr;
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

macro_rules! identity_list_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<NameAddr>);

        impl $name {
            /// A single-identity header.
            pub fn single(addr: impl Into<NameAddr>) -> Self {
                $name(vec![addr.into()])
            }

            /// The first `sip:`/`sips:` identity, if any.
            pub fn sip_identity(&self) -> Option<&crate::SipUri> {
                self.0.iter().find_map(|a| a.uri.sip())
            }

            /// The first `tel:` identity, if any.
            pub fn tel_identity(&self) -> Option<&crate::TelUri> {
                self.0.iter().find_map(|a| a.uri.tel())
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(parse_comma_list(s, NameAddr::parse)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<NameAddr>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                encode_comma_list(&self.0, out);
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

identity_list_header! {
    /// The `P-Asserted-Identity` header (RFC 3325): the identity a trusted
    /// proxy has verified for the sender.
    PAssertedIdentity
}
identity_list_header! {
    /// The `P-Preferred-Identity` header (RFC 3325): the identity the
    /// sender asks a trusted proxy to assert.
    PPreferredIdentity
}

/// The `Privacy` header (RFC 3323): privacy services the user requests,
/// as a `;`-separated list of tokens.
///
/// ```
/// use sip_rs::Privacy;
///
/// let p: Privacy = "id;critical".parse().unwrap();
/// assert!(p.contains(Privacy::ID));
/// assert!(p.is_critical());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Privacy(pub Vec<ByteStr>);

impl Privacy {
    /// `header` — hide headers that reveal identity.
    pub const HEADER: &'static str = "header";
    /// `session` — anonymize session (media) information.
    pub const SESSION: &'static str = "session";
    /// `user` — apply user-level privacy.
    pub const USER: &'static str = "user";
    /// `none` — no privacy must be applied.
    pub const NONE: &'static str = "none";
    /// `critical` — reject the request if privacy cannot be provided.
    pub const CRITICAL: &'static str = "critical";
    /// `id` — hide P-Asserted-Identity outside the trust domain (RFC 3325).
    pub const ID: &'static str = "id";

    /// Builds a `Privacy` header from tokens.
    pub fn from_tokens<I, T>(tokens: I) -> Privacy
    where
        I: IntoIterator<Item = T>,
        T: Into<ByteStr>,
    {
        Privacy(tokens.into_iter().map(Into::into).collect())
    }

    /// Case-insensitive membership test.
    pub fn contains(&self, token: &str) -> bool {
        self.0.iter().any(|t| t.eq_ignore_ascii_case(token))
    }

    /// Whether `critical` is present.
    pub fn is_critical(&self) -> bool {
        self.contains(Privacy::CRITICAL)
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Privacy, ParseError> {
        s.skip_lws();
        let mut values = vec![s.take_token()?];
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b';') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            values.push(s.take_token()?);
        }
        Ok(Privacy(values))
    }
}

impl Encode for Privacy {
    fn encode(&self, out: &mut BytesMut) {
        for (i, v) in self.0.iter().enumerate() {
            if i > 0 {
                out.put_u8(b';');
            }
            out.put_slice(v.as_bytes());
        }
    }
}

impl core::str::FromStr for Privacy {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, Privacy::parse)
    }
}

impl_display_via_encode!(Privacy);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asserted_identity_list() {
        let p: PAssertedIdentity = "\"Cullen Jennings\" <sip:fluffy@cisco.com>, tel:+14085264000"
            .parse()
            .unwrap();
        assert_eq!(p.len(), 2);
        assert_eq!(p.sip_identity().unwrap().host().as_str(), "cisco.com");
        assert_eq!(p.tel_identity().unwrap().number(), "+14085264000");
        assert_eq!(
            p.to_string(),
            "\"Cullen Jennings\" <sip:fluffy@cisco.com>, tel:+14085264000"
        );
    }

    #[test]
    fn privacy_tokens() {
        let p: Privacy = "id;header;critical".parse().unwrap();
        assert!(p.contains("ID"));
        assert!(p.is_critical());
        assert_eq!(p.to_string(), "id;header;critical");
    }
}
