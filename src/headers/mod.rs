//! Typed SIP headers: one module per header family, the [`Header`] enum,
//! and the [`Headers`] collection.

pub(crate) mod accept;
pub(crate) mod answer_mode;
pub(crate) mod auth;
pub(crate) mod caller_prefs;
pub(crate) mod callid;
pub(crate) mod common;
pub(crate) mod contact;
pub(crate) mod content;
pub(crate) mod cseq;
pub(crate) mod events;
pub(crate) mod fromto;
pub(crate) mod history;
pub(crate) mod identity;
pub(crate) mod info_headers;
pub(crate) mod misc;
pub(crate) mod name;
pub(crate) mod numeric;
pub(crate) mod p_headers;
pub(crate) mod publish;
pub(crate) mod reason;
pub(crate) mod refer;
pub(crate) mod route;
pub(crate) mod session_timer;
pub(crate) mod token_list;
pub(crate) mod traits;
pub(crate) mod via;

pub use accept::{Accept, AcceptEncoding, AcceptLanguage, Encoding, LanguageRange, MediaRange};
pub use answer_mode::{AnswerMode, AnswerModeValue, PrivAnswerMode};
pub use auth::{
    Algorithm, AuthParams, AuthenticationInfo, Authorization, Challenge, Credentials,
    DigestChallenge, DigestCredentials, ProxyAuthenticate, ProxyAuthorization, Qop,
    WwwAuthenticate,
};
pub use caller_prefs::{AcceptContact, FeaturePref, RejectContact};
pub use callid::{CallId, InReplyTo};
pub use common::{DisplayName, NameAddr, Q, Tag};
pub use contact::{ContactAddr, ContactHeader, ContactParam, ContactParams};
pub use content::{ContentDisposition, MediaType};
pub use cseq::{CSeq, RAck, RSeq};
pub use events::{Event, SubReason, SubState, SubscriptionState};
pub use fromto::{FromTo, ReplyTo};
pub use history::{Diversion, HistoryEntry, HistoryInfo};
pub use identity::{Identity, IdentityInfo};
pub use info_headers::{AlertInfo, CallInfo, ErrorInfo, UriWithParams};
pub use misc::{
    Date, Join, Organization, Priority, RetryAfter, Server, Subject, UserAgent, Warning, Warnings,
};
pub use name::{HeaderName, StdHeaderName};
pub use numeric::{
    ContentLength, Expires, FlowTimer, MaxForwards, MimeVersion, MinExpires, TimestampHeader,
};
pub use p_headers::{PAssertedIdentity, PPreferredIdentity, Privacy};
pub use publish::{SipETag, SipIfMatch};
pub use reason::{Reason, ReasonProtocol, Reasons};
pub use refer::{ReferSub, ReferTo, ReferredBy, Replaces, TargetDialog};
pub use route::{Path, RecordRoute, Route, RouteEntry, ServiceRoute};
pub use session_timer::{MinSE, Refresher, SessionExpires};
pub use token_list::{
    Allow, AllowEvents, ContentEncoding, ContentLanguage, ProxyRequire, RequestDisposition,
    Require, Supported, TokenList, Unsupported, option_tags,
};
pub use traits::HeaderType;
pub use via::{BRANCH_MAGIC_COOKIE, Via, ViaParam, ViaParams};

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{HeaderParseError, ParseError};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// One parsed header value, covering every header this library types.
///
/// A `Header` corresponds to one wire header *line*; list-valued headers
/// (`Via`, `Route`, …) hold every value that shared the line, preserving
/// the original grouping.
///
/// Unknown headers land in [`Header::Other`]; known headers whose value
/// failed its typed grammar land in [`Header::Invalid`] (with the raw value
/// and the error) so one damaged header never fails the whole message.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Header {
    /// `Via` — one line, possibly several comma-separated values.
    Via(Vec<Via>),
    /// `From`
    From(FromTo),
    /// `To`
    To(FromTo),
    /// `Call-ID`
    CallId(CallId),
    /// `CSeq`
    CSeq(CSeq),
    /// `Max-Forwards`
    MaxForwards(MaxForwards),
    /// `Contact`
    Contact(ContactHeader),
    /// `Route`
    Route(Route),
    /// `Record-Route`
    RecordRoute(RecordRoute),
    /// `Path` (RFC 3327)
    Path(Path),
    /// `Service-Route` (RFC 3608)
    ServiceRoute(ServiceRoute),
    /// `Content-Type`
    ContentType(MediaType),
    /// `Content-Length`
    ContentLength(ContentLength),
    /// `Content-Disposition`
    ContentDisposition(ContentDisposition),
    /// `Content-Encoding`
    ContentEncoding(ContentEncoding),
    /// `MIME-Version`
    MimeVersion(MimeVersion),
    /// `Accept`
    Accept(Accept),
    /// `Accept-Encoding`
    AcceptEncoding(AcceptEncoding),
    /// `Accept-Language`
    AcceptLanguage(AcceptLanguage),
    /// `Allow`
    Allow(Allow),
    /// `Supported`
    Supported(Supported),
    /// `Require`
    Require(Require),
    /// `Proxy-Require`
    ProxyRequire(ProxyRequire),
    /// `Unsupported`
    Unsupported(Unsupported),
    /// `Allow-Events` (RFC 6665)
    AllowEvents(AllowEvents),
    /// `Request-Disposition` (RFC 3841)
    RequestDisposition(RequestDisposition),
    /// `Expires`
    Expires(Expires),
    /// `Min-Expires`
    MinExpires(MinExpires),
    /// `Timestamp`
    Timestamp(TimestampHeader),
    /// `RSeq` (RFC 3262)
    RSeq(RSeq),
    /// `RAck` (RFC 3262)
    RAck(RAck),
    /// `Authorization`
    Authorization(Authorization),
    /// `Proxy-Authorization`
    ProxyAuthorization(ProxyAuthorization),
    /// `WWW-Authenticate`
    WwwAuthenticate(WwwAuthenticate),
    /// `Proxy-Authenticate`
    ProxyAuthenticate(ProxyAuthenticate),
    /// `Authentication-Info`
    AuthenticationInfo(AuthenticationInfo),
    /// `Event` (RFC 6665)
    Event(Event),
    /// `Subscription-State` (RFC 6665)
    SubscriptionState(SubscriptionState),
    /// `Refer-To` (RFC 3515)
    ReferTo(ReferTo),
    /// `Referred-By` (RFC 3892)
    ReferredBy(ReferredBy),
    /// `Refer-Sub` (RFC 4488)
    ReferSub(ReferSub),
    /// `Replaces` (RFC 3891)
    Replaces(Replaces),
    /// `Target-Dialog` (RFC 4538)
    TargetDialog(TargetDialog),
    /// `Session-Expires` (RFC 4028)
    SessionExpires(SessionExpires),
    /// `Min-SE` (RFC 4028)
    MinSE(MinSE),
    /// `Reason` (RFC 3326)
    Reason(Reasons),
    /// `SIP-ETag` (RFC 3903)
    SipETag(SipETag),
    /// `SIP-If-Match` (RFC 3903)
    SipIfMatch(SipIfMatch),
    /// `Alert-Info`
    AlertInfo(AlertInfo),
    /// `Call-Info`
    CallInfo(CallInfo),
    /// `Error-Info`
    ErrorInfo(ErrorInfo),
    /// `History-Info` (RFC 7044)
    HistoryInfo(HistoryInfo),
    /// `Diversion` (RFC 5806)
    Diversion(Diversion),
    /// `P-Asserted-Identity` (RFC 3325)
    PAssertedIdentity(PAssertedIdentity),
    /// `P-Preferred-Identity` (RFC 3325)
    PPreferredIdentity(PPreferredIdentity),
    /// `Privacy` (RFC 3323)
    Privacy(Privacy),
    /// `Identity` (RFC 8224)
    Identity(Identity),
    /// `Identity-Info` (RFC 4474, legacy)
    IdentityInfo(IdentityInfo),
    /// `Answer-Mode` (RFC 5373)
    AnswerMode(AnswerMode),
    /// `Priv-Answer-Mode` (RFC 5373)
    PrivAnswerMode(PrivAnswerMode),
    /// `Accept-Contact` (RFC 3841)
    AcceptContact(AcceptContact),
    /// `Reject-Contact` (RFC 3841)
    RejectContact(RejectContact),
    /// `Content-Language`
    ContentLanguage(ContentLanguage),
    /// `Flow-Timer` (RFC 5626)
    FlowTimer(FlowTimer),
    /// `Join` (RFC 3911)
    Join(Join),
    /// `Warning`
    Warning(Warnings),
    /// `Retry-After`
    RetryAfter(RetryAfter),
    /// `Date`
    Date(Date),
    /// `Subject`
    Subject(Subject),
    /// `Server`
    Server(Server),
    /// `User-Agent`
    UserAgent(UserAgent),
    /// `Organization`
    Organization(Organization),
    /// `Priority`
    Priority(Priority),
    /// `Reply-To`
    ReplyTo(ReplyTo),
    /// `In-Reply-To`
    InReplyTo(InReplyTo),
    /// A header this library has no type for: name and raw value.
    Other(HeaderName, ByteStr),
    /// A known header whose value failed its typed grammar: kept raw with
    /// the parse error, and still round-trips.
    Invalid(InvalidHeader),
}

/// The payload of [`Header::Invalid`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidHeader {
    /// The (known) header name.
    pub name: HeaderName,
    /// The raw value as received.
    pub raw: ByteStr,
    /// Why typed parsing failed.
    pub error: HeaderParseError,
}

impl Header {
    /// The name of this header.
    pub fn name(&self) -> HeaderName {
        match self {
            Header::Other(name, _) => name.clone(),
            Header::Invalid(inv) => inv.name.clone(),
            _ => HeaderName::std(self.std_name().expect("typed variants have std names")),
        }
    }

    /// The [`StdHeaderName`] for typed variants (`None` for
    /// [`Header::Other`] with an extension name).
    pub fn std_name(&self) -> Option<StdHeaderName> {
        Some(match self {
            Header::Via(_) => StdHeaderName::Via,
            Header::From(_) => StdHeaderName::From,
            Header::To(_) => StdHeaderName::To,
            Header::CallId(_) => StdHeaderName::CallId,
            Header::CSeq(_) => StdHeaderName::CSeq,
            Header::MaxForwards(_) => StdHeaderName::MaxForwards,
            Header::Contact(_) => StdHeaderName::Contact,
            Header::Route(_) => StdHeaderName::Route,
            Header::RecordRoute(_) => StdHeaderName::RecordRoute,
            Header::Path(_) => StdHeaderName::Path,
            Header::ServiceRoute(_) => StdHeaderName::ServiceRoute,
            Header::ContentType(_) => StdHeaderName::ContentType,
            Header::ContentLength(_) => StdHeaderName::ContentLength,
            Header::ContentDisposition(_) => StdHeaderName::ContentDisposition,
            Header::ContentEncoding(_) => StdHeaderName::ContentEncoding,
            Header::MimeVersion(_) => StdHeaderName::MimeVersion,
            Header::Accept(_) => StdHeaderName::Accept,
            Header::AcceptEncoding(_) => StdHeaderName::AcceptEncoding,
            Header::AcceptLanguage(_) => StdHeaderName::AcceptLanguage,
            Header::Allow(_) => StdHeaderName::Allow,
            Header::Supported(_) => StdHeaderName::Supported,
            Header::Require(_) => StdHeaderName::Require,
            Header::ProxyRequire(_) => StdHeaderName::ProxyRequire,
            Header::Unsupported(_) => StdHeaderName::Unsupported,
            Header::AllowEvents(_) => StdHeaderName::AllowEvents,
            Header::RequestDisposition(_) => StdHeaderName::RequestDisposition,
            Header::Expires(_) => StdHeaderName::Expires,
            Header::MinExpires(_) => StdHeaderName::MinExpires,
            Header::Timestamp(_) => StdHeaderName::Timestamp,
            Header::RSeq(_) => StdHeaderName::RSeq,
            Header::RAck(_) => StdHeaderName::RAck,
            Header::Authorization(_) => StdHeaderName::Authorization,
            Header::ProxyAuthorization(_) => StdHeaderName::ProxyAuthorization,
            Header::WwwAuthenticate(_) => StdHeaderName::WwwAuthenticate,
            Header::ProxyAuthenticate(_) => StdHeaderName::ProxyAuthenticate,
            Header::AuthenticationInfo(_) => StdHeaderName::AuthenticationInfo,
            Header::Event(_) => StdHeaderName::Event,
            Header::SubscriptionState(_) => StdHeaderName::SubscriptionState,
            Header::ReferTo(_) => StdHeaderName::ReferTo,
            Header::ReferredBy(_) => StdHeaderName::ReferredBy,
            Header::ReferSub(_) => StdHeaderName::ReferSub,
            Header::Replaces(_) => StdHeaderName::Replaces,
            Header::TargetDialog(_) => StdHeaderName::TargetDialog,
            Header::SessionExpires(_) => StdHeaderName::SessionExpires,
            Header::MinSE(_) => StdHeaderName::MinSE,
            Header::Reason(_) => StdHeaderName::Reason,
            Header::SipETag(_) => StdHeaderName::SipETag,
            Header::SipIfMatch(_) => StdHeaderName::SipIfMatch,
            Header::AlertInfo(_) => StdHeaderName::AlertInfo,
            Header::CallInfo(_) => StdHeaderName::CallInfo,
            Header::ErrorInfo(_) => StdHeaderName::ErrorInfo,
            Header::HistoryInfo(_) => StdHeaderName::HistoryInfo,
            Header::Diversion(_) => StdHeaderName::Diversion,
            Header::PAssertedIdentity(_) => StdHeaderName::PAssertedIdentity,
            Header::PPreferredIdentity(_) => StdHeaderName::PPreferredIdentity,
            Header::Privacy(_) => StdHeaderName::Privacy,
            Header::Identity(_) => StdHeaderName::Identity,
            Header::IdentityInfo(_) => StdHeaderName::IdentityInfo,
            Header::AnswerMode(_) => StdHeaderName::AnswerMode,
            Header::PrivAnswerMode(_) => StdHeaderName::PrivAnswerMode,
            Header::AcceptContact(_) => StdHeaderName::AcceptContact,
            Header::RejectContact(_) => StdHeaderName::RejectContact,
            Header::ContentLanguage(_) => StdHeaderName::ContentLanguage,
            Header::FlowTimer(_) => StdHeaderName::FlowTimer,
            Header::Join(_) => StdHeaderName::Join,
            Header::Warning(_) => StdHeaderName::Warning,
            Header::RetryAfter(_) => StdHeaderName::RetryAfter,
            Header::Date(_) => StdHeaderName::Date,
            Header::Subject(_) => StdHeaderName::Subject,
            Header::Server(_) => StdHeaderName::Server,
            Header::UserAgent(_) => StdHeaderName::UserAgent,
            Header::Organization(_) => StdHeaderName::Organization,
            Header::Priority(_) => StdHeaderName::Priority,
            Header::ReplyTo(_) => StdHeaderName::ReplyTo,
            Header::InReplyTo(_) => StdHeaderName::InReplyTo,
            Header::Other(name, _) => return name.as_std(),
            Header::Invalid(inv) => return inv.name.as_std(),
        })
    }

    /// Encodes just the header *value* (no name or colon).
    pub fn encode_value(&self, out: &mut BytesMut) {
        match self {
            Header::Via(vias) => accept::encode_comma_list(vias, out),
            Header::From(v) | Header::To(v) => v.encode(out),
            Header::CallId(v) => v.encode(out),
            Header::CSeq(v) => v.encode(out),
            Header::MaxForwards(v) => v.encode(out),
            Header::Contact(v) => v.encode(out),
            Header::Route(v) => v.encode(out),
            Header::RecordRoute(v) => v.encode(out),
            Header::Path(v) => v.encode(out),
            Header::ServiceRoute(v) => v.encode(out),
            Header::ContentType(v) => v.encode(out),
            Header::ContentLength(v) => v.encode(out),
            Header::ContentDisposition(v) => v.encode(out),
            Header::ContentEncoding(v) => v.encode(out),
            Header::MimeVersion(v) => v.encode(out),
            Header::Accept(v) => v.encode(out),
            Header::AcceptEncoding(v) => v.encode(out),
            Header::AcceptLanguage(v) => v.encode(out),
            Header::Allow(v) => v.encode(out),
            Header::Supported(v) => v.encode(out),
            Header::Require(v) => v.encode(out),
            Header::ProxyRequire(v) => v.encode(out),
            Header::Unsupported(v) => v.encode(out),
            Header::AllowEvents(v) => v.encode(out),
            Header::RequestDisposition(v) => v.encode(out),
            Header::Expires(v) => v.encode(out),
            Header::MinExpires(v) => v.encode(out),
            Header::Timestamp(v) => v.encode(out),
            Header::RSeq(v) => v.encode(out),
            Header::RAck(v) => v.encode(out),
            Header::Authorization(v) => v.encode(out),
            Header::ProxyAuthorization(v) => v.encode(out),
            Header::WwwAuthenticate(v) => v.encode(out),
            Header::ProxyAuthenticate(v) => v.encode(out),
            Header::AuthenticationInfo(v) => v.encode(out),
            Header::Event(v) => v.encode(out),
            Header::SubscriptionState(v) => v.encode(out),
            Header::ReferTo(v) => v.encode(out),
            Header::ReferredBy(v) => v.encode(out),
            Header::ReferSub(v) => v.encode(out),
            Header::Replaces(v) => v.encode(out),
            Header::TargetDialog(v) => v.encode(out),
            Header::SessionExpires(v) => v.encode(out),
            Header::MinSE(v) => v.encode(out),
            Header::Reason(v) => v.encode(out),
            Header::SipETag(v) => v.encode(out),
            Header::SipIfMatch(v) => v.encode(out),
            Header::AlertInfo(v) => v.encode(out),
            Header::CallInfo(v) => v.encode(out),
            Header::ErrorInfo(v) => v.encode(out),
            Header::HistoryInfo(v) => v.encode(out),
            Header::Diversion(v) => v.encode(out),
            Header::PAssertedIdentity(v) => v.encode(out),
            Header::PPreferredIdentity(v) => v.encode(out),
            Header::Privacy(v) => v.encode(out),
            Header::Identity(v) => v.encode(out),
            Header::IdentityInfo(v) => v.encode(out),
            Header::AnswerMode(v) => v.encode(out),
            Header::PrivAnswerMode(v) => v.encode(out),
            Header::AcceptContact(v) => v.encode(out),
            Header::RejectContact(v) => v.encode(out),
            Header::ContentLanguage(v) => v.encode(out),
            Header::FlowTimer(v) => v.encode(out),
            Header::Join(v) => v.encode(out),
            Header::Warning(v) => v.encode(out),
            Header::RetryAfter(v) => v.encode(out),
            Header::Date(v) => v.encode(out),
            Header::Subject(v) => v.encode(out),
            Header::Server(v) => v.encode(out),
            Header::UserAgent(v) => v.encode(out),
            Header::Organization(v) => v.encode(out),
            Header::Priority(v) => v.encode(out),
            Header::ReplyTo(v) => v.encode(out),
            Header::InReplyTo(v) => v.encode(out),
            Header::Other(_, raw) => out.put_slice(raw.as_bytes()),
            Header::Invalid(inv) => out.put_slice(inv.raw.as_bytes()),
        }
    }

    /// Parses a header value for a known header name. Any error means the
    /// caller should downgrade to [`Header::Invalid`].
    pub(crate) fn parse_value(name: StdHeaderName, value: &ByteStr) -> Result<Header, ParseError> {
        let mut s = Scanner::new(value.inner());
        let header = match name {
            StdHeaderName::Via => Header::Via(accept::parse_comma_list(&mut s, Via::parse)?),
            StdHeaderName::From => Header::From(FromTo::parse(&mut s)?),
            StdHeaderName::To => Header::To(FromTo::parse(&mut s)?),
            StdHeaderName::CallId => Header::CallId(CallId::parse(&mut s)?),
            StdHeaderName::CSeq => Header::CSeq(CSeq::parse(&mut s)?),
            StdHeaderName::MaxForwards => Header::MaxForwards(MaxForwards::parse(&mut s)?),
            StdHeaderName::Contact => Header::Contact(ContactHeader::parse(&mut s)?),
            StdHeaderName::Route => Header::Route(Route::parse(&mut s)?),
            StdHeaderName::RecordRoute => Header::RecordRoute(RecordRoute::parse(&mut s)?),
            StdHeaderName::Path => Header::Path(Path::parse(&mut s)?),
            StdHeaderName::ServiceRoute => Header::ServiceRoute(ServiceRoute::parse(&mut s)?),
            StdHeaderName::ContentType => Header::ContentType(MediaType::parse(&mut s)?),
            StdHeaderName::ContentLength => Header::ContentLength(ContentLength::parse(&mut s)?),
            StdHeaderName::ContentDisposition => {
                Header::ContentDisposition(ContentDisposition::parse(&mut s)?)
            }
            StdHeaderName::ContentEncoding => {
                Header::ContentEncoding(ContentEncoding::parse(&mut s)?)
            }
            StdHeaderName::MimeVersion => Header::MimeVersion(MimeVersion::parse(&mut s)?),
            StdHeaderName::Accept => Header::Accept(Accept::parse(&mut s)?),
            StdHeaderName::AcceptEncoding => Header::AcceptEncoding(AcceptEncoding::parse(&mut s)?),
            StdHeaderName::AcceptLanguage => Header::AcceptLanguage(AcceptLanguage::parse(&mut s)?),
            StdHeaderName::Allow => Header::Allow(Allow::parse(&mut s)?),
            StdHeaderName::Supported => Header::Supported(Supported::parse(&mut s)?),
            StdHeaderName::Require => Header::Require(Require::parse(&mut s)?),
            StdHeaderName::ProxyRequire => Header::ProxyRequire(ProxyRequire::parse(&mut s)?),
            StdHeaderName::Unsupported => Header::Unsupported(Unsupported::parse(&mut s)?),
            StdHeaderName::AllowEvents => Header::AllowEvents(AllowEvents::parse(&mut s)?),
            StdHeaderName::RequestDisposition => {
                Header::RequestDisposition(RequestDisposition::parse(&mut s)?)
            }
            StdHeaderName::Expires => Header::Expires(Expires::parse(&mut s)?),
            StdHeaderName::MinExpires => Header::MinExpires(MinExpires::parse(&mut s)?),
            StdHeaderName::Timestamp => Header::Timestamp(TimestampHeader::parse(&mut s)?),
            StdHeaderName::RSeq => Header::RSeq(RSeq::parse(&mut s)?),
            StdHeaderName::RAck => Header::RAck(RAck::parse(&mut s)?),
            StdHeaderName::Authorization => Header::Authorization(Authorization::parse(&mut s)?),
            StdHeaderName::ProxyAuthorization => {
                Header::ProxyAuthorization(ProxyAuthorization::parse(&mut s)?)
            }
            StdHeaderName::WwwAuthenticate => {
                Header::WwwAuthenticate(WwwAuthenticate::parse(&mut s)?)
            }
            StdHeaderName::ProxyAuthenticate => {
                Header::ProxyAuthenticate(ProxyAuthenticate::parse(&mut s)?)
            }
            StdHeaderName::AuthenticationInfo => {
                Header::AuthenticationInfo(AuthenticationInfo::parse(&mut s)?)
            }
            StdHeaderName::Event => Header::Event(Event::parse(&mut s)?),
            StdHeaderName::SubscriptionState => {
                Header::SubscriptionState(SubscriptionState::parse(&mut s)?)
            }
            StdHeaderName::ReferTo => Header::ReferTo(ReferTo::parse(&mut s)?),
            StdHeaderName::ReferredBy => Header::ReferredBy(ReferredBy::parse(&mut s)?),
            StdHeaderName::ReferSub => Header::ReferSub(ReferSub::parse(&mut s)?),
            StdHeaderName::Replaces => Header::Replaces(Replaces::parse(&mut s)?),
            StdHeaderName::TargetDialog => Header::TargetDialog(TargetDialog::parse(&mut s)?),
            StdHeaderName::SessionExpires => Header::SessionExpires(SessionExpires::parse(&mut s)?),
            StdHeaderName::MinSE => Header::MinSE(MinSE::parse(&mut s)?),
            StdHeaderName::Reason => Header::Reason(Reasons::parse(&mut s)?),
            StdHeaderName::SipETag => Header::SipETag(SipETag::parse(&mut s)?),
            StdHeaderName::SipIfMatch => Header::SipIfMatch(SipIfMatch::parse(&mut s)?),
            StdHeaderName::ReplyTo => Header::ReplyTo(ReplyTo::parse(&mut s)?),
            StdHeaderName::InReplyTo => Header::InReplyTo(InReplyTo::parse(&mut s)?),
            StdHeaderName::AlertInfo => Header::AlertInfo(AlertInfo::parse(&mut s)?),
            StdHeaderName::CallInfo => Header::CallInfo(CallInfo::parse(&mut s)?),
            StdHeaderName::ErrorInfo => Header::ErrorInfo(ErrorInfo::parse(&mut s)?),
            StdHeaderName::HistoryInfo => Header::HistoryInfo(HistoryInfo::parse(&mut s)?),
            StdHeaderName::Diversion => Header::Diversion(Diversion::parse(&mut s)?),
            StdHeaderName::PAssertedIdentity => {
                Header::PAssertedIdentity(PAssertedIdentity::parse(&mut s)?)
            }
            StdHeaderName::PPreferredIdentity => {
                Header::PPreferredIdentity(PPreferredIdentity::parse(&mut s)?)
            }
            StdHeaderName::Privacy => Header::Privacy(Privacy::parse(&mut s)?),
            StdHeaderName::Identity => Header::Identity(Identity::parse(&mut s)?),
            StdHeaderName::IdentityInfo => Header::IdentityInfo(IdentityInfo::parse(&mut s)?),
            StdHeaderName::AnswerMode => Header::AnswerMode(AnswerMode::parse(&mut s)?),
            StdHeaderName::PrivAnswerMode => Header::PrivAnswerMode(PrivAnswerMode::parse(&mut s)?),
            StdHeaderName::AcceptContact => Header::AcceptContact(AcceptContact::parse(&mut s)?),
            StdHeaderName::RejectContact => Header::RejectContact(RejectContact::parse(&mut s)?),
            StdHeaderName::ContentLanguage => {
                Header::ContentLanguage(ContentLanguage::parse(&mut s)?)
            }
            StdHeaderName::FlowTimer => Header::FlowTimer(FlowTimer::parse(&mut s)?),
            StdHeaderName::Join => Header::Join(Join::parse(&mut s)?),
            StdHeaderName::Warning => Header::Warning(Warnings::parse(&mut s)?),
            StdHeaderName::RetryAfter => Header::RetryAfter(RetryAfter::parse(&mut s)?),
            StdHeaderName::Date => Header::Date(Date::parse(&mut s)?),
            StdHeaderName::Subject => Header::Subject(Subject::parse(&mut s)?),
            StdHeaderName::Server => Header::Server(Server::parse(&mut s)?),
            StdHeaderName::UserAgent => Header::UserAgent(UserAgent::parse(&mut s)?),
            StdHeaderName::Organization => Header::Organization(Organization::parse(&mut s)?),
            StdHeaderName::Priority => Header::Priority(Priority::parse(&mut s)?),
        };
        s.expect_eof()?;
        Ok(header)
    }
}

impl_display_via_encode!(Headers, Header);

impl Encode for Header {
    fn encode(&self, out: &mut BytesMut) {
        self.name().encode(out);
        out.put_slice(b": ");
        self.encode_value(out);
    }
}

/// One slot in [`Headers`]: the name (wire spelling preserved), the exact
/// raw value if it came from the parser and is untouched, and the typed
/// value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeaderEntry {
    name: HeaderName,
    /// Whitespace that appeared between the name and the colon (tolerated
    /// per RFC 4475), reproduced while the entry is untouched.
    pre_colon_ws: Option<ByteStr>,
    /// Exact wire value (everything after the colon up to the final CRLF,
    /// including leading whitespace and folded line breaks). `Some` means
    /// "parsed and untouched" — encoding emits it verbatim for byte-exact
    /// round-trips. Any mutation clears it, switching to canonical encoding.
    raw: Option<ByteStr>,
    header: Header,
}

/// The ordered header section of a SIP message.
///
/// Wire order is preserved exactly (this matters for `Via`, `Route`,
/// `Record-Route`). Untouched headers re-encode byte-for-byte; headers you
/// build or mutate encode canonically.
///
/// Access is generic ([`get`](Headers::get)`::<CSeq>()`) or through the
/// named accessors ([`cseq`](Headers::cseq), [`via`](Headers::via), …).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Headers {
    entries: Vec<HeaderEntry>,
}

impl Headers {
    /// An empty header section.
    pub const fn new() -> Headers {
        Headers {
            entries: Vec::new(),
        }
    }

    /// Number of header lines.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates all header lines in wire order.
    pub fn iter(&self) -> impl Iterator<Item = (&HeaderName, &Header)> {
        self.entries.iter().map(|e| (&e.name, &e.header))
    }

    // ---- generic typed access ----

    /// The first header of type `T`.
    pub fn get<T: HeaderType>(&self) -> Option<&T> {
        self.entries.iter().find_map(|e| T::from_header(&e.header))
    }

    /// All headers of type `T`, in wire order (one item per header line).
    pub fn get_all<'a, T: HeaderType + 'a>(&'a self) -> impl Iterator<Item = &'a T> {
        self.entries
            .iter()
            .filter_map(|e| T::from_header(&e.header))
    }

    /// Mutable access to the first header of type `T`. Clears the stored
    /// raw value, so the entry re-encodes canonically.
    pub fn get_mut<T: HeaderType>(&mut self) -> Option<&mut T> {
        self.entries.iter_mut().find_map(|e| {
            if T::from_header(&e.header).is_some() {
                e.raw = None;
                T::from_header_mut(&mut e.header)
            } else {
                None
            }
        })
    }

    /// Appends a typed header at the end of the section.
    pub fn push<T: HeaderType>(&mut self, header: T) {
        self.push_header(header.into_header());
    }

    /// Inserts a typed header at the top of the section.
    pub fn push_front<T: HeaderType>(&mut self, header: T) {
        self.entries.insert(0, entry_for(header.into_header()));
    }

    /// Replaces the first header of type `T`, or appends if none exists.
    pub fn set<T: HeaderType>(&mut self, header: T) {
        for e in &mut self.entries {
            if T::from_header(&e.header).is_some() {
                e.raw = None;
                e.header = header.into_header();
                return;
            }
        }
        self.push(header);
    }

    /// Removes every header of type `T`; returns how many lines were removed.
    pub fn remove<T: HeaderType>(&mut self) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| T::from_header(&e.header).is_none());
        before - self.entries.len()
    }

    // ---- raw-level access ----

    /// Appends an already-built [`Header`].
    pub fn push_header(&mut self, header: Header) {
        self.entries.push(entry_for(header));
    }

    /// Appends a header by name and raw value text. The value is parsed
    /// eagerly like it came off the wire (typed for known names, `Other`
    /// for unknown, `Invalid` on grammar errors).
    pub fn push_raw(&mut self, name: impl Into<HeaderName>, value: impl Into<ByteStr>) {
        let name = name.into();
        let value = value.into();
        let header = parse_or_degrade(&name, &value);
        self.entries.push(HeaderEntry {
            name,
            pre_colon_ws: None,
            raw: None,
            header,
        });
    }

    /// Removes every header line with this name; returns how many were
    /// removed.
    pub fn remove_named(&mut self, name: &HeaderName) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| &e.name != name);
        before - self.entries.len()
    }

    /// Whether any header line has this name.
    pub fn contains(&self, name: StdHeaderName) -> bool {
        self.entries.iter().any(|e| e.name.is(name))
    }

    /// The first header line with this name.
    pub fn get_named(&self, name: &HeaderName) -> Option<&Header> {
        self.entries
            .iter()
            .find(|e| &e.name == name)
            .map(|e| &e.header)
    }

    /// Every header that failed typed parsing, for inspecting tolerated
    /// damage.
    pub fn invalid(&self) -> impl Iterator<Item = &InvalidHeader> {
        self.entries.iter().filter_map(|e| match &e.header {
            Header::Invalid(inv) => Some(inv),
            _ => None,
        })
    }

    pub(crate) fn push_parsed(
        &mut self,
        name: HeaderName,
        pre_colon_ws: Option<ByteStr>,
        raw: ByteStr,
        header: Header,
    ) {
        self.entries.push(HeaderEntry {
            name,
            pre_colon_ws,
            raw: Some(raw),
            header,
        });
    }

    // ---- named accessors ----

    /// The topmost `Via` value.
    pub fn via(&self) -> Option<&Via> {
        self.vias().next()
    }

    /// Every `Via` value, across lines, in wire order.
    pub fn vias(&self) -> impl Iterator<Item = &Via> {
        self.entries
            .iter()
            .filter_map(|e| match &e.header {
                Header::Via(v) => Some(v),
                _ => None,
            })
            .flatten()
    }

    /// Inserts a `Via` as the new topmost Via line (what a proxy does when
    /// forwarding).
    pub fn push_via_front(&mut self, via: Via) {
        let idx = self
            .entries
            .iter()
            .position(|e| matches!(e.header, Header::Via(_)))
            .unwrap_or(0);
        self.entries.insert(idx, entry_for(Header::Via(vec![via])));
    }

    /// Appends a `Via` as a new bottom Via line.
    pub fn push_via(&mut self, via: Via) {
        self.push_header(Header::Via(vec![via]));
    }

    /// Removes and returns the topmost `Via` value (what a proxy does with
    /// a response). Removes the line when it becomes empty.
    pub fn pop_via(&mut self) -> Option<Via> {
        let idx = self
            .entries
            .iter()
            .position(|e| matches!(&e.header, Header::Via(v) if !v.is_empty()))?;
        let entry = &mut self.entries[idx];
        entry.raw = None;
        let Header::Via(vias) = &mut entry.header else {
            unreachable!()
        };
        let via = vias.remove(0);
        if vias.is_empty() {
            self.entries.remove(idx);
        }
        Some(via)
    }

    /// The `From` header.
    pub fn from(&self) -> Option<&FromTo> {
        self.entries.iter().find_map(|e| match &e.header {
            Header::From(v) => Some(v),
            _ => None,
        })
    }

    /// The `To` header.
    pub fn to(&self) -> Option<&FromTo> {
        self.entries.iter().find_map(|e| match &e.header {
            Header::To(v) => Some(v),
            _ => None,
        })
    }

    /// Mutable `From` (clears its raw value).
    pub fn from_mut(&mut self) -> Option<&mut FromTo> {
        self.entries.iter_mut().find_map(|e| match &mut e.header {
            Header::From(v) => {
                e.raw = None;
                Some(v)
            }
            _ => None,
        })
    }

    /// Mutable `To` (clears its raw value).
    pub fn to_mut(&mut self) -> Option<&mut FromTo> {
        self.entries.iter_mut().find_map(|e| match &mut e.header {
            Header::To(v) => {
                e.raw = None;
                Some(v)
            }
            _ => None,
        })
    }

    /// Sets the `From` header (replace or append).
    pub fn set_from(&mut self, from: FromTo) {
        self.set_from_to(Header::From(from), StdHeaderName::From);
    }

    /// Sets the `To` header (replace or append).
    pub fn set_to(&mut self, to: FromTo) {
        self.set_from_to(Header::To(to), StdHeaderName::To);
    }

    fn set_from_to(&mut self, header: Header, name: StdHeaderName) {
        for e in &mut self.entries {
            if e.name.is(name) {
                e.raw = None;
                e.header = header;
                return;
            }
        }
        self.push_header(header);
    }

    /// The `Call-ID` header.
    pub fn call_id(&self) -> Option<&CallId> {
        self.get::<CallId>()
    }

    /// The `CSeq` header.
    pub fn cseq(&self) -> Option<&CSeq> {
        self.get::<CSeq>()
    }

    /// The `Contact` header (first line).
    pub fn contact(&self) -> Option<&ContactHeader> {
        self.get::<ContactHeader>()
    }

    /// Every contact address, across `Contact` lines (empty for `*`).
    pub fn contacts(&self) -> impl Iterator<Item = &ContactAddr> {
        self.get_all::<ContactHeader>()
            .flat_map(|c| c.addrs().iter())
    }

    /// Every `Route` entry, flattened across lines, in wire order.
    pub fn routes(&self) -> impl Iterator<Item = &RouteEntry> {
        self.get_all::<Route>().flat_map(|r| r.iter())
    }

    /// Every `Record-Route` entry, flattened across lines, in wire order.
    pub fn record_routes(&self) -> impl Iterator<Item = &RouteEntry> {
        self.get_all::<RecordRoute>().flat_map(|r| r.iter())
    }

    /// The `Max-Forwards` value.
    pub fn max_forwards(&self) -> Option<u8> {
        self.get::<MaxForwards>().map(|m| m.0)
    }

    /// The `Expires` value in seconds.
    pub fn expires(&self) -> Option<u32> {
        self.get::<Expires>().map(|e| e.0)
    }

    /// The `Content-Type` value.
    pub fn content_type(&self) -> Option<&MediaType> {
        self.get::<MediaType>()
    }

    /// The `Content-Length` value.
    pub fn content_length(&self) -> Option<u64> {
        self.get::<ContentLength>().map(|c| c.0)
    }

    /// Clones every header line named `name` from `other` into `self`,
    /// preserving exact wire bytes — what a UAS does when echoing `Via`,
    /// `From`, `To`, `Call-ID` and `CSeq` into a response.
    pub fn copy_from(&mut self, other: &Headers, name: StdHeaderName) {
        for e in other.entries.iter().filter(|e| e.name.is(name)) {
            self.entries.push(e.clone());
        }
    }

    /// Rewrites every entry to canonical form: long header names, canonical
    /// value encoding (drops all stored wire spellings and raw values).
    pub fn canonicalize(&mut self) {
        for e in &mut self.entries {
            e.raw = None;
            e.name.set_canonical();
        }
    }
}

fn entry_for(header: Header) -> HeaderEntry {
    HeaderEntry {
        name: header.name(),
        pre_colon_ws: None,
        raw: None,
        header,
    }
}

/// Parses a value for `name`, degrading to `Other`/`Invalid` instead of
/// erroring.
pub(crate) fn parse_or_degrade(name: &HeaderName, value: &ByteStr) -> Header {
    match name.as_std() {
        Some(std) => match Header::parse_value(std, value) {
            Ok(h) => h,
            Err(e) => Header::Invalid(InvalidHeader {
                name: name.clone(),
                raw: value.clone(),
                error: e.into(),
            }),
        },
        None => Header::Other(name.clone(), value.clone()),
    }
}

impl Encode for Headers {
    fn encode(&self, out: &mut BytesMut) {
        for e in &self.entries {
            encode_entry(e, out);
        }
    }
}

fn encode_entry(e: &HeaderEntry, out: &mut BytesMut) {
    e.name.encode(out);
    match &e.raw {
        Some(raw) => {
            if let Some(ws) = &e.pre_colon_ws {
                out.put_slice(ws.as_bytes());
            }
            out.put_u8(b':');
            out.put_slice(raw.as_bytes());
        }
        None => {
            out.put_slice(b": ");
            e.header.encode_value(out);
        }
    }
    out.put_slice(b"\r\n");
}

impl Headers {
    /// Encodes the header section, correcting a well-formed `Content-Length`
    /// whose value no longer matches `body_len` (the one way to get there is
    /// mutating `body` directly after building/parsing). Nothing is ever
    /// added or removed: messages without a valid Content-Length re-encode
    /// byte-exactly (datagram semantics; stream framing safety is the
    /// framer's job), and builders always supply one for built messages.
    pub(crate) fn encode_with_content_length(&self, out: &mut BytesMut, body_len: u64) {
        for e in &self.entries {
            if let Header::ContentLength(cl) = &e.header
                && cl.0 != body_len
            {
                e.name.encode(out);
                out.put_slice(b": ");
                out.put_slice(body_len.to_string().as_bytes());
                out.put_slice(b"\r\n");
                continue;
            }
            encode_entry(e, out);
        }
    }
}

impl FromIterator<Header> for Headers {
    fn from_iter<I: IntoIterator<Item = Header>>(iter: I) -> Headers {
        Headers {
            entries: iter.into_iter().map(entry_for).collect(),
        }
    }
}
