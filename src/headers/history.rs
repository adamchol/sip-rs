//! Retargeting-history headers: `History-Info` (RFC 7044/4244) and
//! `Diversion` (RFC 5806).

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::accept::{encode_comma_list, parse_comma_list};
use crate::headers::common::NameAddr;
use crate::params::Params;
use crate::parser::Scanner;
use bytes::BytesMut;

/// One entry of a `History-Info` or `Diversion` header: an address the
/// request was retargeted from/through, plus parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    /// The address.
    pub addr: NameAddr,
    /// Entry parameters, in wire order.
    pub params: Params,
}

impl HistoryEntry {
    /// Creates an entry.
    pub fn new(addr: impl Into<NameAddr>) -> HistoryEntry {
        HistoryEntry {
            addr: addr.into(),
            params: Params::new(),
        }
    }

    /// The `;index=` parameter of a History-Info entry (`1`, `1.1`, …).
    pub fn index(&self) -> Option<&str> {
        self.params.value_of("index")
    }

    /// The `;rc=` parameter (RFC 7044): index of the entry this one was
    /// retargeted from with the same Request-URI.
    pub fn rc(&self) -> Option<&str> {
        self.params.value_of("rc")
    }

    /// The `;mp=` parameter (RFC 7044): index of the entry this one is a
    /// mapping of.
    pub fn mp(&self) -> Option<&str> {
        self.params.value_of("mp")
    }

    /// The `;reason=` parameter (Diversion: why the call was diverted).
    pub fn reason(&self) -> Option<&str> {
        self.params.value_of("reason")
    }

    /// The `;counter=` parameter of a Diversion entry.
    pub fn counter(&self) -> Option<u32> {
        self.params.value_of("counter")?.parse().ok()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<HistoryEntry, ParseError> {
        let addr = NameAddr::parse(s)?;
        let params = Params::parse(s)?;
        Ok(HistoryEntry { addr, params })
    }
}

impl Encode for HistoryEntry {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        self.params.encode(out);
    }
}

macro_rules! history_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<HistoryEntry>);

        impl $name {
            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(parse_comma_list(s, HistoryEntry::parse)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<HistoryEntry>;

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

history_header! {
    /// The `History-Info` header (RFC 7044): the chain of URIs a request
    /// was retargeted through, with hierarchical `;index=` values.
    HistoryInfo
}
history_header! {
    /// The `Diversion` header (RFC 5806): legacy call-diversion history,
    /// still common in carrier interop.
    Diversion
}

impl_display_via_encode!(HistoryEntry);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_info() {
        let h: HistoryInfo =
            "<sip:bob@example.com>;index=1, <sip:office@example.com>;index=1.1;rc=1"
                .parse()
                .unwrap();
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].index(), Some("1"));
        assert_eq!(h[1].rc(), Some("1"));
    }

    #[test]
    fn diversion() {
        let d: Diversion = "<sip:vm@example.com>;reason=no-answer;counter=1;privacy=off"
            .parse()
            .unwrap();
        assert_eq!(d[0].reason(), Some("no-answer"));
        assert_eq!(d[0].counter(), Some(1));
        assert_eq!(
            d.to_string(),
            "<sip:vm@example.com>;reason=no-answer;counter=1;privacy=off"
        );
    }
}
