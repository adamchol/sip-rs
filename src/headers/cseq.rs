//! Sequence-number headers: [`CSeq`] (RFC 3261), [`RSeq`] and [`RAck`]
//! (RFC 3262 reliable provisional responses).

use crate::encode::{impl_display_via_encode, put_u64, Encode};
use crate::error::ParseError;
use crate::parser::Scanner;
use crate::Method;
use bytes::{BufMut, BytesMut};

/// The `CSeq` header: sequence number plus request method.
///
/// ```
/// use sip_rs::{CSeq, Method};
///
/// let cseq: CSeq = "4711 INVITE".parse().unwrap();
/// assert_eq!(cseq.seq, 4711);
/// assert_eq!(cseq.method, Method::Invite);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CSeq {
    /// The sequence number (32 bits, RFC 3261 §20.16).
    pub seq: u32,
    /// The method of the request this sequences.
    pub method: Method,
}

impl CSeq {
    /// Creates a `CSeq`.
    pub fn new(seq: u32, method: Method) -> CSeq {
        CSeq { seq, method }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<CSeq, ParseError> {
        s.skip_lws();
        let seq = s.parse_u32()?;
        s.skip_lws();
        let method = Method::from_token(s.take_token()?);
        Ok(CSeq { seq, method })
    }
}

impl Encode for CSeq {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.seq));
        out.put_u8(b' ');
        out.put_slice(self.method.as_str().as_bytes());
    }
}

impl core::str::FromStr for CSeq {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, CSeq::parse)
    }
}

/// The `RSeq` header (RFC 3262): sequence number of a reliable provisional
/// response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RSeq(pub u32);

impl RSeq {
    pub(crate) fn parse(s: &mut Scanner) -> Result<RSeq, ParseError> {
        s.skip_lws();
        Ok(RSeq(s.parse_u32()?))
    }
}

impl Encode for RSeq {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.0));
    }
}

/// The `RAck` header (RFC 3262), sent in PRACK: acknowledges the reliable
/// provisional response identified by `rseq` + `cseq` + `method`.
///
/// ```
/// use sip_rs::{Method, RAck};
///
/// let rack: RAck = "776656 1 INVITE".parse().unwrap();
/// assert_eq!(rack.rseq, 776656);
/// assert_eq!(rack.cseq, 1);
/// assert_eq!(rack.method, Method::Invite);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RAck {
    /// The `RSeq` value being acknowledged.
    pub rseq: u32,
    /// The `CSeq` number of the original request.
    pub cseq: u32,
    /// The `CSeq` method of the original request.
    pub method: Method,
}

impl RAck {
    /// Creates an `RAck`.
    pub fn new(rseq: u32, cseq: u32, method: Method) -> RAck {
        RAck { rseq, cseq, method }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<RAck, ParseError> {
        s.skip_lws();
        let rseq = s.parse_u32()?;
        s.skip_lws();
        let cseq = s.parse_u32()?;
        s.skip_lws();
        let method = Method::from_token(s.take_token()?);
        Ok(RAck { rseq, cseq, method })
    }
}

impl Encode for RAck {
    fn encode(&self, out: &mut BytesMut) {
        put_u64(out, u64::from(self.rseq));
        out.put_u8(b' ');
        put_u64(out, u64::from(self.cseq));
        out.put_u8(b' ');
        out.put_slice(self.method.as_str().as_bytes());
    }
}

impl core::str::FromStr for RAck {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, RAck::parse)
    }
}

impl core::str::FromStr for RSeq {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, RSeq::parse)
    }
}

impl_display_via_encode!(CSeq, RSeq, RAck);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cseq_round_trip() {
        let c: CSeq = "314159 INVITE".parse().unwrap();
        assert_eq!(c, CSeq::new(314159, Method::Invite));
        assert_eq!(c.to_string(), "314159 INVITE");
    }

    #[test]
    fn cseq_rejects_garbage() {
        assert!("INVITE".parse::<CSeq>().is_err());
        assert!("1".parse::<CSeq>().is_err());
        assert!("4294967297 INVITE".parse::<CSeq>().is_err()); // > u32
    }

    #[test]
    fn rack_round_trip() {
        let r: RAck = "776656 1 INVITE".parse().unwrap();
        assert_eq!(r.to_string(), "776656 1 INVITE");
    }

    #[test]
    fn rseq() {
        assert_eq!("988789".parse::<RSeq>().unwrap().0, 988789);
    }
}
