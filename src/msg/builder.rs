//! Fluent builders for [`Request`] and [`Response`], plus advisory
//! [`validate`](Request::validate) checks.

use crate::headers::{
    CSeq, CallId, ContactAddr, ContactHeader, ContentLength, FromTo, Header, HeaderType,
    MaxForwards, MediaType, StdHeaderName, Via,
};
use crate::msg::{Request, Response};
use crate::uri::Uri;
use crate::{ByteStr, Method, StatusCode};
use bytes::Bytes;

/// Builds a [`Request`] fluently. Created by [`Request::builder`].
///
/// `build()` is infallible and performs no validation — use
/// [`Request::validate`] for an advisory check.
///
/// ```
/// use sip_rs::{FromTo, HostPort, Method, Request, Tag, Transport, Via};
///
/// let req = Request::builder(Method::Invite, "sip:bob@biloxi.com".parse::<sip_rs::Uri>().unwrap())
///     .via(Via::new(Transport::Udp, HostPort::try_from(("192.0.2.1", 5060)).unwrap())
///         .with_branch("z9hG4bK-524287-1"))
///     .from(FromTo::new("sip:alice@atlanta.com".parse::<sip_rs::SipUri>().unwrap())
///         .with_tag(Tag::new("1928301774")))
///     .to(FromTo::new("sip:bob@biloxi.com".parse::<sip_rs::SipUri>().unwrap()))
///     .call_id("a84b4c76e66710@pc33.atlanta.com")
///     .cseq(314159, Method::Invite)
///     .max_forwards(70)
///     .build();
/// assert!(req.validate().is_empty());
/// ```
#[derive(Debug)]
pub struct RequestBuilder {
    req: Request,
}

impl Request {
    /// Starts building a request.
    pub fn builder(method: Method, uri: impl Into<Uri>) -> RequestBuilder {
        RequestBuilder {
            req: Request::new(method, uri),
        }
    }

    /// Advisory conformance check: returns everything questionable about
    /// this request (RFC 3261 §8.1.1 mandatory headers and consistency).
    /// Empty means clean.
    pub fn validate(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        for (name, present) in [
            (StdHeaderName::Via, self.headers.via().is_some()),
            (StdHeaderName::From, self.headers.from().is_some()),
            (StdHeaderName::To, self.headers.to().is_some()),
            (StdHeaderName::CallId, self.headers.call_id().is_some()),
            (StdHeaderName::CSeq, self.headers.cseq().is_some()),
            (
                StdHeaderName::MaxForwards,
                self.headers.max_forwards().is_some(),
            ),
        ] {
            if !present {
                v.push(Violation::MissingHeader(name));
            }
        }
        if let Some(cseq) = self.headers.cseq()
            && cseq.method != self.method
        {
            v.push(Violation::CSeqMethodMismatch {
                cseq: cseq.method.clone(),
                request: self.method.clone(),
            });
        }
        if let Some(declared) = self.headers.content_length()
            && declared != self.body.len() as u64
        {
            v.push(Violation::ContentLengthMismatch {
                declared,
                actual: self.body.len() as u64,
            });
        }
        for invalid in self.headers.invalid() {
            v.push(Violation::InvalidHeader(invalid.name.clone()));
        }
        v
    }
}

impl Response {
    /// Advisory conformance check: returns everything questionable about
    /// this response (RFC 3261 §8.2.6 mandatory headers and consistency).
    /// Empty means clean.
    pub fn validate(&self) -> Vec<Violation> {
        let mut v = Vec::new();
        for (name, present) in [
            (StdHeaderName::Via, self.headers.via().is_some()),
            (StdHeaderName::From, self.headers.from().is_some()),
            (StdHeaderName::To, self.headers.to().is_some()),
            (StdHeaderName::CallId, self.headers.call_id().is_some()),
            (StdHeaderName::CSeq, self.headers.cseq().is_some()),
        ] {
            if !present {
                v.push(Violation::MissingHeader(name));
            }
        }
        if let Some(declared) = self.headers.content_length()
            && declared != self.body.len() as u64
        {
            v.push(Violation::ContentLengthMismatch {
                declared,
                actual: self.body.len() as u64,
            });
        }
        for invalid in self.headers.invalid() {
            v.push(Violation::InvalidHeader(invalid.name.clone()));
        }
        v
    }
}

impl RequestBuilder {
    /// Appends a `Via` line.
    pub fn via(mut self, via: Via) -> RequestBuilder {
        self.req.headers.push_header(Header::Via(vec![via]));
        self
    }

    /// Sets the `From` header.
    pub fn from(mut self, from: FromTo) -> RequestBuilder {
        self.req.headers.set_from(from);
        self
    }

    /// Sets the `To` header.
    pub fn to(mut self, to: FromTo) -> RequestBuilder {
        self.req.headers.set_to(to);
        self
    }

    /// Sets the `Call-ID` header.
    pub fn call_id(mut self, call_id: impl Into<ByteStr>) -> RequestBuilder {
        self.req.headers.set(CallId(call_id.into()));
        self
    }

    /// Sets the `CSeq` header.
    pub fn cseq(mut self, seq: u32, method: Method) -> RequestBuilder {
        self.req.headers.set(CSeq::new(seq, method));
        self
    }

    /// Sets the `Max-Forwards` header.
    pub fn max_forwards(mut self, hops: u8) -> RequestBuilder {
        self.req.headers.set(MaxForwards(hops));
        self
    }

    /// Appends a `Contact` line.
    pub fn contact(mut self, contact: impl Into<ContactHeader>) -> RequestBuilder {
        self.req.headers.push(contact.into());
        self
    }

    /// Appends any typed header — the generic escape hatch.
    pub fn header<T: HeaderType>(mut self, header: T) -> RequestBuilder {
        self.req.headers.push(header);
        self
    }

    /// Appends a header by name and raw value (parsed eagerly).
    pub fn raw_header(
        mut self,
        name: impl Into<crate::HeaderName>,
        value: impl Into<ByteStr>,
    ) -> RequestBuilder {
        self.req.headers.push_raw(name, value);
        self
    }

    /// Sets the body plus matching `Content-Type` and `Content-Length`.
    pub fn body(mut self, media_type: MediaType, body: impl Into<Bytes>) -> RequestBuilder {
        self.req.set_body(media_type, body);
        self
    }

    /// Finishes building. Infallible; run [`Request::validate`] if you want
    /// a conformance check.
    pub fn build(mut self) -> Request {
        if self.req.headers.content_length().is_none() {
            self.req
                .headers
                .set(ContentLength(self.req.body.len() as u64));
        }
        self.req
    }
}

/// One advisory problem found by [`Request::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Violation {
    /// A header required by RFC 3261 §8.1.1 is missing.
    MissingHeader(StdHeaderName),
    /// The `CSeq` method does not match the request method.
    CSeqMethodMismatch {
        /// Method in the CSeq header.
        cseq: Method,
        /// Method in the request line.
        request: Method,
    },
    /// `Content-Length` does not match the actual body size.
    ContentLengthMismatch {
        /// Declared length.
        declared: u64,
        /// Actual body length.
        actual: u64,
    },
    /// A known header failed its typed grammar
    /// ([`Header::Invalid`](crate::Header::Invalid)).
    InvalidHeader(crate::HeaderName),
}

/// Builds a [`Response`] fluently. Created by [`Response::builder`].
///
/// ```
/// use sip_rs::{Response, StatusCode};
/// # use bytes::Bytes;
/// # let req = sip_rs::Request::parse(Bytes::from_static(
/// #   b"OPTIONS sip:a@b.c SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=z9hG4bK1\r\nFrom: <sip:x@y.z>;tag=1\r\nTo: <sip:a@b.c>\r\nCall-ID: 1@h\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")).unwrap();
/// let resp = Response::builder(StatusCode::OK)
///     .copied_from(&req)   // echoes Via, From, To, Call-ID, CSeq byte-exactly
///     .build();
/// assert_eq!(resp.headers.cseq().unwrap().seq, 1);
/// ```
#[derive(Debug)]
pub struct ResponseBuilder {
    resp: Response,
}

impl Response {
    /// Starts building a response; the reason phrase defaults to the
    /// canonical one for `status`.
    pub fn builder(status: StatusCode) -> ResponseBuilder {
        ResponseBuilder {
            resp: Response::new(status),
        }
    }
}

impl ResponseBuilder {
    /// Overrides the reason phrase.
    pub fn reason(mut self, reason: impl Into<ByteStr>) -> ResponseBuilder {
        self.resp.reason = reason.into();
        self
    }

    /// Appends a header from raw text (parsed eagerly like received
    /// headers).
    pub fn raw_header(
        mut self,
        name: impl Into<crate::HeaderName>,
        value: impl Into<ByteStr>,
    ) -> ResponseBuilder {
        self.resp.headers.push_raw(name, value);
        self
    }

    /// Copies `Via` (all of them), `From`, `To`, `Call-ID` and `CSeq` from
    /// the request being answered, byte-exactly (RFC 3261 §8.2.6.2).
    pub fn copied_from(mut self, req: &Request) -> ResponseBuilder {
        for name in [
            StdHeaderName::Via,
            StdHeaderName::From,
            StdHeaderName::To,
            StdHeaderName::CallId,
            StdHeaderName::CSeq,
        ] {
            self.resp.headers.copy_from(&req.headers, name);
        }
        self
    }

    /// Sets the `To` header (e.g. to add the local tag).
    pub fn to(mut self, to: FromTo) -> ResponseBuilder {
        self.resp.headers.set_to(to);
        self
    }

    /// Appends a `Contact` address.
    pub fn contact(mut self, contact: ContactAddr) -> ResponseBuilder {
        self.resp.headers.push(ContactHeader::from(contact));
        self
    }

    /// Appends any typed header.
    pub fn header<T: HeaderType>(mut self, header: T) -> ResponseBuilder {
        self.resp.headers.push(header);
        self
    }

    /// Sets the body plus matching `Content-Type` and `Content-Length`.
    pub fn body(mut self, media_type: MediaType, body: impl Into<Bytes>) -> ResponseBuilder {
        self.resp.set_body(media_type, body);
        self
    }

    /// Finishes building.
    pub fn build(mut self) -> Response {
        if self.resp.headers.content_length().is_none() {
            self.resp
                .headers
                .set(ContentLength(self.resp.body.len() as u64));
        }
        self.resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SipUri, Tag, Transport};

    fn alice_uri() -> SipUri {
        "sip:alice@atlanta.com".parse().unwrap()
    }

    #[test]
    fn build_valid_invite() {
        let req = Request::builder(Method::Invite, "sip:bob@biloxi.com".parse::<Uri>().unwrap())
            .via(
                Via::new(
                    Transport::Udp,
                    crate::HostPort::try_from(("192.0.2.1", 5060)).unwrap(),
                )
                .with_branch("z9hG4bK-1"),
            )
            .from(FromTo::new(alice_uri()).with_tag(Tag::new("88")))
            .to(FromTo::new("sip:bob@biloxi.com".parse::<SipUri>().unwrap()))
            .call_id("cid-1@atlanta.com")
            .cseq(1, Method::Invite)
            .max_forwards(70)
            .contact(ContactAddr::new(alice_uri()))
            .body(MediaType::sdp(), &b"v=0\r\n"[..])
            .build();
        assert!(req.validate().is_empty());
        let text = String::from_utf8(req.to_bytes().to_vec()).unwrap();
        assert!(text.starts_with("INVITE sip:bob@biloxi.com SIP/2.0\r\n"));
        assert!(text.contains("Content-Length: 5\r\n"));
        assert!(text.contains("Content-Type: application/sdp\r\n"));
        // re-parses to an equivalent message
        let reparsed = Request::parse(req.to_bytes()).unwrap();
        assert_eq!(reparsed.headers.cseq().unwrap().seq, 1);
    }

    #[test]
    fn validate_catches_problems() {
        let req = Request::builder(Method::Invite, "sip:bob@b.c".parse::<Uri>().unwrap())
            .cseq(1, Method::Bye)
            .build();
        let violations = req.validate();
        assert!(violations.contains(&Violation::MissingHeader(StdHeaderName::Via)));
        assert!(
            violations
                .iter()
                .any(|v| matches!(v, Violation::CSeqMethodMismatch { .. }))
        );
    }

    #[test]
    fn response_echoes_request_headers() {
        let raw = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
V: SIP/2.0/UDP h1;branch=z9hG4bK1\r\n\
Via: SIP/2.0/UDP h2;branch=z9hG4bK2\r\n\
From: <sip:alice@atlanta.com>;tag=88\r\n\
To: <sip:bob@biloxi.com>\r\n\
Call-ID: cid@h\r\n\
CSeq: 7 INVITE\r\n\
Content-Length: 0\r\n\r\n";
        let req = Request::parse(bytes::Bytes::from_static(raw)).unwrap();
        let resp = Response::builder(StatusCode::RINGING)
            .copied_from(&req)
            .build();
        let text = String::from_utf8(resp.to_bytes().to_vec()).unwrap();
        assert!(text.starts_with("SIP/2.0 180 Ringing\r\n"));
        // compact 'V:' spelling and order preserved
        assert!(text.contains("V: SIP/2.0/UDP h1;branch=z9hG4bK1\r\n"));
        assert!(text.contains("Via: SIP/2.0/UDP h2;branch=z9hG4bK2\r\n"));
        assert_eq!(resp.headers.vias().count(), 2);
        assert_eq!(resp.headers.cseq().unwrap().method, Method::Invite);
    }
}
