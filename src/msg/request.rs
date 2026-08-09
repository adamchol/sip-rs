//! [`Request`].

use crate::Method;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::ParseError;
use crate::headers::{ContentLength, Headers, MediaType};
use crate::uri::Uri;
use crate::version::Version;
use bytes::{BufMut, Bytes, BytesMut};

/// A SIP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The request method.
    pub method: Method,
    /// The Request-URI.
    pub uri: Uri,
    /// The protocol version (always `SIP/2.0`).
    pub version: Version,
    /// The header section.
    pub headers: Headers,
    /// The body (empty `Bytes` when absent).
    pub body: Bytes,
}

impl Request {
    /// Creates a request with an empty header section and no body.
    pub fn new(method: Method, uri: impl Into<Uri>) -> Request {
        Request {
            method,
            uri: uri.into(),
            version: Version::sip_2_0(),
            headers: Headers::new(),
            body: Bytes::new(),
        }
    }

    /// Parses a request. Fails with
    /// [`InvalidStartLine`](crate::ParseErrorKind::InvalidStartLine) if the
    /// buffer holds a response.
    pub fn parse(buf: impl Into<Bytes>) -> Result<Request, ParseError> {
        match super::SipMessage::parse(buf)? {
            super::SipMessage::Request(r) => Ok(r),
            super::SipMessage::Response(_) => {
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

impl Encode for Request {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.method.as_str().as_bytes());
        out.put_u8(b' ');
        self.uri.encode(out);
        out.put_u8(b' ');
        out.put_slice(self.version.as_str().as_bytes());
        out.put_slice(b"\r\n");
        self.headers
            .encode_with_content_length(out, self.body.len() as u64);
        out.put_slice(b"\r\n");
        out.put_slice(&self.body);
    }
}

impl_display_via_encode!(Request);
