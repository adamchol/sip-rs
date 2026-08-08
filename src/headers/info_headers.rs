//! Informational URI headers sharing the `<uri> *(;params)` shape:
//! `Alert-Info`, `Call-Info`, `Error-Info` (RFC 3261 §20.4/§20.9/§20.18).

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::accept::{encode_comma_list, parse_comma_list};
use crate::params::Params;
use crate::parser::Scanner;
use crate::uri::Uri;
use bytes::{BufMut, BytesMut};

/// One `<uri>;params` element of an informational header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UriWithParams {
    /// The referenced URI (ring tone, photo, error explanation page, …).
    pub uri: Uri,
    /// Parameters (`;purpose=icon` on Call-Info, …).
    pub params: Params,
}

impl UriWithParams {
    /// Creates an element for a URI.
    pub fn new(uri: impl Into<Uri>) -> UriWithParams {
        UriWithParams {
            uri: uri.into(),
            params: Params::new(),
        }
    }

    /// The `;purpose=` parameter of a Call-Info element (`icon`, `info`,
    /// `card`).
    pub fn purpose(&self) -> Option<&str> {
        self.params.value_of("purpose")
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<UriWithParams, ParseError> {
        s.skip_lws();
        s.expect(b'<')?;
        let uri = Uri::parse(s, true)?;
        s.expect(b'>')?;
        let params = Params::parse(s)?;
        Ok(UriWithParams { uri, params })
    }
}

impl Encode for UriWithParams {
    fn encode(&self, out: &mut BytesMut) {
        out.put_u8(b'<');
        self.uri.encode(out);
        out.put_u8(b'>');
        self.params.encode(out);
    }
}

macro_rules! uri_list_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<UriWithParams>);

        impl $name {
            /// A single-element header.
            pub fn single(entry: UriWithParams) -> Self {
                $name(vec![entry])
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(parse_comma_list(s, UriWithParams::parse)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<UriWithParams>;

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

uri_list_header! {
    /// The `Alert-Info` header (RFC 3261 §20.4): alternative ring
    /// tone / alerting content.
    AlertInfo
}
uri_list_header! {
    /// The `Call-Info` header (RFC 3261 §20.9): additional information
    /// about the caller or callee (`;purpose=icon|info|card`).
    CallInfo
}
uri_list_header! {
    /// The `Error-Info` header (RFC 3261 §20.18): pointer to additional
    /// information about an error response.
    ErrorInfo
}

impl_display_via_encode!(UriWithParams);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_info() {
        let a: AlertInfo = "<http://www.example.com/sounds/moo.wav>".parse().unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].uri.scheme(), "http");
        assert_eq!(a.to_string(), "<http://www.example.com/sounds/moo.wav>");
    }

    #[test]
    fn call_info_with_purpose() {
        let c: CallInfo =
            "<http://wwww.example.com/alice/photo.jpg>;purpose=icon, <http://www.example.com/alice/>;purpose=info"
                .parse()
                .unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].purpose(), Some("icon"));
        assert_eq!(c[1].purpose(), Some("info"));
    }
}
