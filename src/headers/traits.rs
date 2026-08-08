//! The [`HeaderType`] trait: generic typed access to headers
//! (`headers.get::<Supported>()`).

use crate::headers::Header;
use crate::headers::name::StdHeaderName;

mod sealed {
    /// Prevents downstream `HeaderType` impls, so the `Header` enum and the
    /// trait can evolve together.
    pub trait Sealed {}
}

/// A type that is the value of exactly one SIP header, enabling generic
/// access like `headers.get::<CSeq>()` or `headers.push(Supported::from_tokens(["timer"]))`.
///
/// Implemented by every header value type that maps 1:1 to a header name.
/// `From`/`To` (which share [`FromTo`](crate::FromTo)) and `Via` use
/// dedicated accessors on [`Headers`](crate::Headers) instead.
///
/// This trait is sealed and cannot be implemented outside `sip-rs`.
pub trait HeaderType: sealed::Sealed + Sized {
    /// The header this type belongs to.
    const NAME: StdHeaderName;

    /// Extracts a reference from the matching [`Header`] variant.
    fn from_header(header: &Header) -> Option<&Self>;

    /// Extracts a mutable reference from the matching [`Header`] variant.
    fn from_header_mut(header: &mut Header) -> Option<&mut Self>;

    /// Wraps the value in its [`Header`] variant.
    fn into_header(self) -> Header;
}

macro_rules! impl_header_type {
    ($($ty:ty => $variant:ident;)*) => {
        $(
            impl sealed::Sealed for $ty {}

            impl HeaderType for $ty {
                const NAME: StdHeaderName = StdHeaderName::$variant;

                fn from_header(header: &Header) -> Option<&Self> {
                    match header {
                        Header::$variant(v) => Some(v),
                        _ => None,
                    }
                }

                fn from_header_mut(header: &mut Header) -> Option<&mut Self> {
                    match header {
                        Header::$variant(v) => Some(v),
                        _ => None,
                    }
                }

                fn into_header(self) -> Header {
                    Header::$variant(self)
                }
            }
        )*
    };
}

impl_header_type! {
    crate::headers::cseq::CSeq => CSeq;
    crate::headers::cseq::RSeq => RSeq;
    crate::headers::cseq::RAck => RAck;
    crate::headers::callid::CallId => CallId;
    crate::headers::callid::InReplyTo => InReplyTo;
    crate::headers::contact::ContactHeader => Contact;
    crate::headers::numeric::MaxForwards => MaxForwards;
    crate::headers::numeric::Expires => Expires;
    crate::headers::numeric::MinExpires => MinExpires;
    crate::headers::numeric::ContentLength => ContentLength;
    crate::headers::numeric::MimeVersion => MimeVersion;
    crate::headers::numeric::TimestampHeader => Timestamp;
    crate::headers::content::MediaType => ContentType;
    crate::headers::content::ContentDisposition => ContentDisposition;
    crate::headers::accept::Accept => Accept;
    crate::headers::accept::AcceptEncoding => AcceptEncoding;
    crate::headers::accept::AcceptLanguage => AcceptLanguage;
    crate::headers::token_list::Allow => Allow;
    crate::headers::token_list::Supported => Supported;
    crate::headers::token_list::Require => Require;
    crate::headers::token_list::ProxyRequire => ProxyRequire;
    crate::headers::token_list::Unsupported => Unsupported;
    crate::headers::token_list::AllowEvents => AllowEvents;
    crate::headers::token_list::ContentEncoding => ContentEncoding;
    crate::headers::token_list::RequestDisposition => RequestDisposition;
    crate::headers::route::Route => Route;
    crate::headers::route::RecordRoute => RecordRoute;
    crate::headers::route::Path => Path;
    crate::headers::route::ServiceRoute => ServiceRoute;
    crate::headers::fromto::ReplyTo => ReplyTo;
    crate::headers::auth::Authorization => Authorization;
    crate::headers::auth::ProxyAuthorization => ProxyAuthorization;
    crate::headers::auth::WwwAuthenticate => WwwAuthenticate;
    crate::headers::auth::ProxyAuthenticate => ProxyAuthenticate;
    crate::headers::auth::AuthenticationInfo => AuthenticationInfo;
    crate::headers::events::Event => Event;
    crate::headers::events::SubscriptionState => SubscriptionState;
    crate::headers::refer::ReferTo => ReferTo;
    crate::headers::refer::ReferredBy => ReferredBy;
    crate::headers::refer::ReferSub => ReferSub;
    crate::headers::refer::Replaces => Replaces;
    crate::headers::refer::TargetDialog => TargetDialog;
    crate::headers::session_timer::SessionExpires => SessionExpires;
    crate::headers::session_timer::MinSE => MinSE;
    crate::headers::reason::Reasons => Reason;
    crate::headers::publish::SipETag => SipETag;
    crate::headers::publish::SipIfMatch => SipIfMatch;
    crate::headers::info_headers::AlertInfo => AlertInfo;
    crate::headers::info_headers::CallInfo => CallInfo;
    crate::headers::info_headers::ErrorInfo => ErrorInfo;
    crate::headers::history::HistoryInfo => HistoryInfo;
    crate::headers::history::Diversion => Diversion;
    crate::headers::p_headers::PAssertedIdentity => PAssertedIdentity;
    crate::headers::p_headers::PPreferredIdentity => PPreferredIdentity;
    crate::headers::p_headers::Privacy => Privacy;
    crate::headers::identity::Identity => Identity;
    crate::headers::identity::IdentityInfo => IdentityInfo;
    crate::headers::answer_mode::AnswerMode => AnswerMode;
    crate::headers::answer_mode::PrivAnswerMode => PrivAnswerMode;
    crate::headers::caller_prefs::AcceptContact => AcceptContact;
    crate::headers::caller_prefs::RejectContact => RejectContact;
    crate::headers::token_list::ContentLanguage => ContentLanguage;
    crate::headers::numeric::FlowTimer => FlowTimer;
    crate::headers::misc::Join => Join;
    crate::headers::misc::Warnings => Warning;
    crate::headers::misc::RetryAfter => RetryAfter;
    crate::headers::misc::Date => Date;
    crate::headers::misc::Subject => Subject;
    crate::headers::misc::Server => Server;
    crate::headers::misc::UserAgent => UserAgent;
    crate::headers::misc::Organization => Organization;
    crate::headers::misc::Priority => Priority;
}
