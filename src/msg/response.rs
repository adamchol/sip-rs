//! [`Response`].

use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::ParseError;
use crate::headers::{ContentLength, Headers, MediaType};
use crate::version::Version;
use crate::{ByteStr, StatusCode};
use bytes::{BufMut, Bytes, BytesMut};

/// A SIP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The protocol version (always `SIP/2.0`).
    pub version: Version,
    /// The status code.
    pub status: StatusCode,
    /// The reason phrase exactly as received (or chosen when built).
    pub reason: ByteStr,
    /// The header section.
    pub headers: Headers,
    /// The body (empty `Bytes` when absent).
    pub body: Bytes,
}

impl Response {
    /// Creates a response with the canonical reason phrase for `status`,
    /// an empty header section and no body.
    pub fn new(status: StatusCode) -> Response {
        Response {
            version: Version::sip_2_0(),
            status,
            reason: status
                .canonical_reason()
                .map(ByteStr::from_static)
                .unwrap_or_default(),
            headers: Headers::new(),
            body: Bytes::new(),
        }
    }

    /// Overrides the reason phrase.
    pub fn with_reason(mut self, reason: impl Into<ByteStr>) -> Response {
        self.reason = reason.into();
        self
    }

    /// Parses a response. Fails with
    /// [`InvalidStartLine`](crate::ParseErrorKind::InvalidStartLine) if the
    /// buffer holds a request.
    pub fn parse(buf: impl Into<Bytes>) -> Result<Response, ParseError> {
        match super::SipMessage::parse(buf)? {
            super::SipMessage::Response(r) => Ok(r),
            super::SipMessage::Request(_) => {
                Err(ParseError::new(crate::ParseErrorKind::InvalidStartLine, 0))
            }
        }
    }

    /// Sets the body and updates `Content-Type` and `Content-Length`
    /// accordingly.
    pub fn set_body(&mut self, media_type: MediaType, body: impl Into<Bytes>) {
        let body = body.into();
        self.headers.set::<MediaType>(media_type);
        self.headers.set(ContentLength(body.len() as u64));
        self.body = body;
    }

    /// Serializes to wire bytes.
    pub fn to_bytes(&self) -> Bytes {
        let mut out =
            BytesMut::with_capacity(super::estimate_capacity(&self.headers, self.body.len()));
        self.encode(&mut out);
        out.freeze()
    }
}

impl Encode for Response {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.version.as_str().as_bytes());
        out.put_u8(b' ');
        put_u64(out, u64::from(self.status.code()));
        out.put_u8(b' ');
        out.put_slice(self.reason.as_bytes());
        out.put_slice(b"\r\n");
        self.headers
            .encode_with_content_length(out, self.body.len() as u64);
        out.put_slice(b"\r\n");
        out.put_slice(&self.body);
    }
}

impl_display_via_encode!(Response);
