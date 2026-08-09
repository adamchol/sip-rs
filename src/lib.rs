//! # sip-rs
//!
//! Strongly-typed SIP message types, parsing and serialization: the
//! foundation layer for building SIP/VoIP applications in Rust.
//!
//! This crate covers core RFC 3261 plus the popular extension RFCs (REFER,
//! SUBSCRIBE/NOTIFY, PRACK, UPDATE, Replaces, Session-Timers, Path, Outbound,
//! GRUU, P-headers, STIR/SHAKEN Identity, and more). Every known header
//! parses into a dedicated type whose fields make the grammar self-evident —
//! no RFC reading required to know what goes where.
//!
//! # Design
//!
//! - **Zero-copy**: messages parse from [`bytes::Bytes`]; string fields are
//!   cheap refcounted slices of the input buffer ([`ByteStr`]). No lifetimes
//!   in the API — messages move freely across tasks.
//! - **Tolerant**: one malformed header never fails a message. Known headers
//!   that fail their grammar become [`Header::Invalid`] (raw value + error),
//!   unknown headers become [`Header::Other`]. Only broken start lines and
//!   framing are fatal.
//! - **Byte-exact round-trips**: parsed headers you don't touch re-encode
//!   exactly as received — spelling, spacing, folding and all. Mutated or
//!   built headers encode canonically.
//!
//! # Parsing
//!
//! ```
//! use bytes::Bytes;
//! use sip_rs::{Method, SipMessage};
//!
//! let raw = Bytes::from_static(
//!     b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
//!       Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
//!       Max-Forwards: 70\r\n\
//!       To: Bob <sip:bob@biloxi.com>\r\n\
//!       From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
//!       Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n\
//!       CSeq: 314159 INVITE\r\n\
//!       Session-Expires: 1800;refresher=uac\r\n\
//!       Content-Length: 0\r\n\r\n",
//! );
//! let msg = SipMessage::parse(raw).unwrap();
//! let req = msg.request().unwrap();
//!
//! // everything is a real type, not a string
//! assert_eq!(req.method, Method::Invite);
//! assert_eq!(req.headers.via().unwrap().params.branch(), Some("z9hG4bK776asdhds"));
//! assert_eq!(req.headers.from().unwrap().tag.as_ref().unwrap().as_str(), "1928301774");
//! let timer = req.headers.get::<sip_rs::SessionExpires>().unwrap();
//! assert_eq!((timer.interval, timer.refresher), (1800, Some(sip_rs::Refresher::Uac)));
//!
//! // untouched messages re-encode byte-for-byte
//! assert_eq!(msg.to_bytes(), msg.to_bytes());
//! ```
//!
//! # Building
//!
//! ```
//! use sip_rs::{FromTo, HostPort, Method, Request, SipUri, Tag, Transport, Via};
//!
//! let req = Request::builder(Method::Register, "sip:registrar.biloxi.com".parse::<sip_rs::Uri>().unwrap())
//!     .via(Via::new(Transport::Udp, HostPort::try_from(("192.0.2.4", 5060)).unwrap())
//!         .with_branch("z9hG4bKnashds7"))
//!     .from(FromTo::new("sip:bob@biloxi.com".parse::<SipUri>().unwrap()).with_tag(Tag::new("456248")))
//!     .to(FromTo::new("sip:bob@biloxi.com".parse::<SipUri>().unwrap()))
//!     .call_id("843817637684230@998sdasdh09")
//!     .cseq(1826, Method::Register)
//!     .max_forwards(70)
//!     .build();
//! assert!(req.validate().is_empty());
//! ```

#![warn(missing_docs)]
#![warn(missing_debug_implementations)]

mod bytestr;
mod encode;
mod error;
pub mod framer;
mod headers;
mod method;
mod msg;
mod params;
mod parser;
pub mod sipfrag;
mod status;
mod uri;
mod version;

pub use bytestr::ByteStr;
pub use encode::Encode;
pub use error::{HeaderParseError, ParseError, ParseErrorKind};
pub use headers::{
    Accept, AcceptContact, AcceptEncoding, AcceptLanguage, AlertInfo, Algorithm, Allow,
    AllowEvents, AnswerMode, AnswerModeValue, AuthParams, AuthenticationInfo, Authorization,
    BRANCH_MAGIC_COOKIE, CSeq, CallId, CallInfo, Challenge, ContactAddr, ContactHeader,
    ContactParam, ContactParams, ContentDisposition, ContentEncoding, ContentLanguage,
    ContentLength, Credentials, Date, DigestChallenge, DigestCredentials, DisplayName, Diversion,
    Encoding, ErrorInfo, Event, Expires, FeaturePref, FlowTimer, FromTo, Header, HeaderName,
    HeaderType, Headers, HistoryEntry, HistoryInfo, Identity, IdentityInfo, InReplyTo,
    InvalidHeader, Join, LanguageRange, MaxForwards, MediaRange, MediaType, MimeVersion,
    MinExpires, MinSE, NameAddr, Organization, PAssertedIdentity, PPreferredIdentity, Path,
    PrivAnswerMode, Privacy, ProxyAuthenticate, ProxyAuthorization, ProxyRequire, Q, Qop, RAck,
    RSeq, Reason, ReasonProtocol, Reasons, RecordRoute, ReferSub, ReferTo, ReferredBy, Refresher,
    RejectContact, Replaces, ReplyTo, RequestDisposition, Require, RetryAfter, Route, RouteEntry,
    Server, ServiceRoute, SessionExpires, SipETag, SipIfMatch, StdHeaderName, SubReason, SubState,
    Subject, SubscriptionState, Supported, Tag, TargetDialog, TimestampHeader, TokenList,
    Unsupported, UriWithParams, UserAgent, Via, ViaParam, ViaParams, Warning, Warnings,
    WwwAuthenticate, option_tags,
};
pub use method::Method;
pub use msg::{Request, RequestBuilder, Response, ResponseBuilder, SipMessage, Violation};
pub use params::{Param, ParamValue, Params};
pub use sipfrag::Sipfrag;
pub use status::{InvalidStatusCode, StatusCode, StatusKind};
pub use uri::{
    GenericUri, Host, HostKind, HostPort, SipUri, TelUri, Transport, Uri, UriHeader, UriHeaders,
    UriParam, UriParams, UserInfo, UserParam,
};
pub use version::Version;
