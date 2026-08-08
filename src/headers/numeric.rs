//! Numeric-valued headers: [`MaxForwards`], [`Expires`], [`MinExpires`],
//! [`ContentLength`], [`MimeVersion`], [`TimestampHeader`].

use crate::encode::{impl_display_via_encode, put_u64, Encode};
use crate::error::ParseError;
use crate::parser::Scanner;
use crate::ByteStr;
use bytes::{BufMut, BytesMut};

macro_rules! numeric_header {
    ($(#[$doc:meta])* $name:ident, $int:ty, $parse:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $int);

        impl $name {
            pub(crate) fn parse(s: &mut Scanner) -> Result<$name, ParseError> {
                s.skip_lws();
                Ok($name(s.$parse()?))
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                put_u64(out, u64::from(self.0));
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                crate::parser::parse_complete(s, $name::parse)
            }
        }

        impl From<$int> for $name {
            fn from(v: $int) -> $name {
                $name(v)
            }
        }

        impl PartialEq<$int> for $name {
            fn eq(&self, other: &$int) -> bool {
                self.0 == *other
            }
        }
    };
}

numeric_header! {
    /// The `Max-Forwards` header (RFC 3261 §20.22): remaining hop count.
    /// The RFC recommends an initial value of 70.
    MaxForwards, u8, parse_u8
}

numeric_header! {
    /// The `Expires` header (RFC 3261 §20.19): message/registration
    /// lifetime in seconds.
    Expires, u32, parse_u32
}

numeric_header! {
    /// The `Min-Expires` header (RFC 3261 §20.23): minimum refresh interval
    /// a registrar accepts, in seconds.
    MinExpires, u32, parse_u32
}

numeric_header! {
    /// The `Content-Length` header (RFC 3261 §20.14): body size in bytes.
    ContentLength, u64, parse_u64
}

numeric_header! {
    /// The `Flow-Timer` header (RFC 5626): keep-alive interval in seconds
    /// for a registered flow.
    FlowTimer, u32, parse_u32
}

impl MaxForwards {
    /// The RFC 3261 recommended initial value (70).
    pub const DEFAULT: MaxForwards = MaxForwards(70);

    /// Decrements by one, saturating at zero.
    pub fn decrement(self) -> MaxForwards {
        MaxForwards(self.0.saturating_sub(1))
    }
}

/// The `MIME-Version` header (`1.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MimeVersion {
    /// Major version.
    pub major: u8,
    /// Minor version.
    pub minor: u8,
}

impl MimeVersion {
    /// `1.0`.
    pub const V1_0: MimeVersion = MimeVersion { major: 1, minor: 0 };

    pub(crate) fn parse(s: &mut Scanner) -> Result<MimeVersion, ParseError> {
        s.skip_lws();
        let major = s.parse_u8()?;
        s.expect(b'.')?;
        let minor = s.parse_u8()?;
        Ok(MimeVersion { major, minor })
    }
}

impl Encode for MimeVersion {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.major));
        out.put_u8(b'.');
        put_u64(out, u64::from(self.minor));
    }
}

impl core::str::FromStr for MimeVersion {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, MimeVersion::parse)
    }
}

/// The `Timestamp` header (RFC 3261 §20.38): when the request was sent,
/// with an optional response delay. Values are decimals with arbitrary
/// fractional digits, so they are kept as written; use
/// [`seconds`](TimestampHeader::seconds) for a float view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampHeader {
    /// The timestamp as written (`54.21`).
    pub value: ByteStr,
    /// The optional delay as written.
    pub delay: Option<ByteStr>,
}

impl TimestampHeader {
    /// The timestamp as a float.
    pub fn seconds(&self) -> Option<f64> {
        self.value.parse().ok()
    }

    /// The delay as a float.
    pub fn delay_seconds(&self) -> Option<f64> {
        self.delay.as_ref()?.parse().ok()
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<TimestampHeader, ParseError> {
        s.skip_lws();
        let value = take_decimal(s)?;
        s.skip_lws();
        let delay = take_decimal(s).ok();
        Ok(TimestampHeader { value, delay })
    }
}

fn take_decimal(s: &mut Scanner) -> Result<ByteStr, ParseError> {
    let start = s.pos();
    s.parse_u64()?;
    if s.eat(b'.') {
        while matches!(s.peek(), Some(b'0'..=b'9')) {
            s.bump();
        }
    }
    s.slice(start)
}

impl Encode for TimestampHeader {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.value.as_bytes());
        if let Some(delay) = &self.delay {
            out.put_u8(b' ');
            out.put_slice(delay.as_bytes());
        }
    }
}

impl_display_via_encode!(MaxForwards, Expires, MinExpires, ContentLength, MimeVersion, TimestampHeader);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_basics() {
        assert_eq!("70".parse::<MaxForwards>().unwrap(), MaxForwards::DEFAULT);
        assert_eq!(MaxForwards::DEFAULT.decrement().0, 69);
        assert!("256".parse::<MaxForwards>().is_err());
        assert_eq!("3600".parse::<Expires>().unwrap().0, 3600);
        assert_eq!("349".parse::<ContentLength>().unwrap().0, 349);
    }

    #[test]
    fn mime_version() {
        assert_eq!("1.0".parse::<MimeVersion>().unwrap(), MimeVersion::V1_0);
        assert_eq!(MimeVersion::V1_0.to_string(), "1.0");
    }

    #[test]
    fn timestamp_preserves_precision() {
        let t: TimestampHeader = crate::parser::parse_complete(
            "54.2100 0.50",
            TimestampHeader::parse,
        )
        .unwrap();
        assert_eq!(t.value, "54.2100");
        assert_eq!(t.seconds(), Some(54.21));
        assert_eq!(t.to_string(), "54.2100 0.50"); // exact digits kept
    }
}
