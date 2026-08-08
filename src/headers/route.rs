//! Routing headers sharing the `name-addr *(;params)` shape: `Route`,
//! `Record-Route` (RFC 3261), `Path` (RFC 3327), `Service-Route` (RFC 3608).

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::common::NameAddr;
use crate::params::Params;
use crate::parser::Scanner;
use crate::uri::Uri;
use bytes::{BufMut, BytesMut};

/// One entry of a `Route` / `Record-Route` / `Path` / `Service-Route`
/// header.
///
/// ```
/// use sip_rs::RouteEntry;
///
/// let r: RouteEntry = "<sip:proxy.example.com;lr>".parse().unwrap();
/// assert!(r.is_loose_router());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    /// The route target.
    pub addr: NameAddr,
    /// Header parameters of this entry (not URI parameters).
    pub params: Params,
}

impl RouteEntry {
    /// Creates a route entry for a URI.
    pub fn new(addr: impl Into<NameAddr>) -> RouteEntry {
        RouteEntry {
            addr: addr.into(),
            params: Params::new(),
        }
    }

    /// The route target URI.
    pub fn uri(&self) -> &Uri {
        &self.addr.uri
    }

    /// Whether the target URI carries `;lr` (loose routing).
    pub fn is_loose_router(&self) -> bool {
        self.addr.uri.sip().is_some_and(|u| u.params.lr())
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<RouteEntry, ParseError> {
        let addr = NameAddr::parse(s)?;
        let params = Params::parse(s)?;
        Ok(RouteEntry { addr, params })
    }
}

impl Encode for RouteEntry {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        self.params.encode(out);
    }
}

pub(crate) fn encode_route_list(entries: &[RouteEntry], out: &mut BytesMut) {
    for (i, e) in entries.iter().enumerate() {
        if i > 0 {
            out.put_slice(b", ");
        }
        e.encode(out);
    }
}

/// Defines a distinct header type wrapping `Vec<RouteEntry>` for the four
/// route-shaped headers.
macro_rules! route_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<RouteEntry>);

        impl $name {
            /// An empty list.
            pub const fn new() -> Self {
                $name(Vec::new())
            }

            /// A single-entry header.
            pub fn single(entry: impl Into<RouteEntry>) -> Self {
                $name(vec![entry.into()])
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(crate::headers::accept::parse_comma_list(
                    s,
                    RouteEntry::parse,
                )?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<RouteEntry>;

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
                encode_route_list(&self.0, out);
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

route_header! {
    /// The `Route` header (RFC 3261 §20.34): forced route set for a request.
    Route
}
route_header! {
    /// The `Record-Route` header (RFC 3261 §20.30): proxies that want to
    /// stay in the dialog path.
    RecordRoute
}
route_header! {
    /// The `Path` header (RFC 3327): proxies between UA and registrar.
    Path
}
route_header! {
    /// The `Service-Route` header (RFC 3608): route set toward services,
    /// returned by a registrar.
    ServiceRoute
}

impl core::str::FromStr for RouteEntry {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, RouteEntry::parse)
    }
}

impl From<NameAddr> for RouteEntry {
    fn from(addr: NameAddr) -> RouteEntry {
        RouteEntry::new(addr)
    }
}

impl_display_via_encode!(RouteEntry);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_list() {
        let list: Route = "<sip:p1.example.com;lr>, <sip:p2.domain.com;lr>;x=1"
            .parse()
            .unwrap();
        assert_eq!(list.len(), 2);
        assert!(list[0].is_loose_router());
        assert_eq!(list[1].params.value_of("x"), Some("1"));
    }

    #[test]
    fn round_trip() {
        let r: RouteEntry = "<sip:ss1.example.com;lr>".parse().unwrap();
        assert_eq!(r.to_string(), "<sip:ss1.example.com;lr>");
    }
}
