//! Message types: [`SipMessage`], [`Request`], [`Response`].

mod builder;
mod request;
mod response;

pub use builder::{RequestBuilder, ResponseBuilder, Violation};
pub use request::Request;
pub use response::Response;

use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::Headers;
use bytes::{Bytes, BytesMut};

/// A parsed SIP message: request or response.
///
/// ```
/// use sip_rs::{Method, SipMessage};
/// use bytes::Bytes;
///
/// let raw = Bytes::from_static(
///     b"OPTIONS sip:carol@chicago.com SIP/2.0\r\n\
///       Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n\
///       Max-Forwards: 70\r\n\
///       To: <sip:carol@chicago.com>\r\n\
///       From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
///       Call-ID: a84b4c76e66710\r\n\
///       CSeq: 63104 OPTIONS\r\n\
///       Content-Length: 0\r\n\
///       \r\n",
/// );
/// let msg = SipMessage::parse(raw).unwrap();
/// let req = msg.request().unwrap();
/// assert_eq!(req.method, Method::Options);
/// assert_eq!(req.headers.cseq().unwrap().seq, 63104);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SipMessage {
    /// A request.
    Request(Request),
    /// A response.
    Response(Response),
}

impl SipMessage {
    /// Parses a complete message from a buffer.
    ///
    /// Damaged individual headers do not fail the parse (they become
    /// [`Header::Invalid`](crate::Header::Invalid)); only a broken start
    /// line, header framing, or missing body bytes do. With `Content-Length`
    /// present, extra bytes after the body are ignored (datagram semantics);
    /// missing bytes fail with
    /// [`BodyTooShort`](crate::ParseErrorKind::BodyTooShort), which a stream
    /// transport can treat as "read more and retry".
    pub fn parse(buf: impl Into<Bytes>) -> Result<SipMessage, ParseError> {
        crate::parser::parse_message(buf.into())
    }

    /// The request, if this is one.
    pub fn request(&self) -> Option<&Request> {
        match self {
            SipMessage::Request(r) => Some(r),
            SipMessage::Response(_) => None,
        }
    }

    /// The response, if this is one.
    pub fn response(&self) -> Option<&Response> {
        match self {
            SipMessage::Request(_) => None,
            SipMessage::Response(r) => Some(r),
        }
    }

    /// Whether this is a request.
    pub fn is_request(&self) -> bool {
        matches!(self, SipMessage::Request(_))
    }

    /// The header section.
    pub fn headers(&self) -> &Headers {
        match self {
            SipMessage::Request(r) => &r.headers,
            SipMessage::Response(r) => &r.headers,
        }
    }

    /// Mutable header section.
    pub fn headers_mut(&mut self) -> &mut Headers {
        match self {
            SipMessage::Request(r) => &mut r.headers,
            SipMessage::Response(r) => &mut r.headers,
        }
    }

    /// The message body.
    pub fn body(&self) -> &Bytes {
        match self {
            SipMessage::Request(r) => &r.body,
            SipMessage::Response(r) => &r.body,
        }
    }

    /// Serializes the message to wire bytes. Untouched parsed headers are
    /// reproduced byte-for-byte.
    pub fn to_bytes(&self) -> Bytes {
        match self {
            SipMessage::Request(r) => r.to_bytes(),
            SipMessage::Response(r) => r.to_bytes(),
        }
    }
}

impl Encode for SipMessage {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            SipMessage::Request(r) => r.encode(out),
            SipMessage::Response(r) => r.encode(out),
        }
    }
}

impl From<Request> for SipMessage {
    fn from(r: Request) -> SipMessage {
        SipMessage::Request(r)
    }
}

impl From<Response> for SipMessage {
    fn from(r: Response) -> SipMessage {
        SipMessage::Response(r)
    }
}

impl core::str::FromStr for SipMessage {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        SipMessage::parse(Bytes::copy_from_slice(s.as_bytes()))
    }
}

pub(crate) fn estimate_capacity(headers: &Headers, body_len: usize) -> usize {
    64 + headers.len() * 48 + body_len
}

impl_display_via_encode!(SipMessage);
