//! Header names: [`StdHeaderName`] (every header this library knows) and
//! [`HeaderName`] (any header name, wire form preserved).

use crate::ByteStr;
use crate::encode::Encode;
use bytes::{BufMut, BytesMut};
use core::fmt;

macro_rules! std_header_names {
    ($($variant:ident => $canonical:literal $(, $compact:literal)?;)*) => {
        /// Every header name this library has a typed representation for
        /// (or reserves), across RFC 3261 and the supported extension RFCs.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum StdHeaderName {
            $(
                #[doc = concat!("`", $canonical, "`")]
                $variant,
            )*
        }

        impl StdHeaderName {
            /// The canonical wire spelling (`Call-ID`, `CSeq`, …).
            pub fn canonical(self) -> &'static str {
                match self {
                    $(StdHeaderName::$variant => $canonical,)*
                }
            }

            /// The single-letter compact form, if the header has one
            /// (`v` for Via, `f` for From, …).
            pub fn compact(self) -> Option<char> {
                match self {
                    $($(StdHeaderName::$variant => Some($compact),)?)*
                    _ => None,
                }
            }

            /// Resolves a wire header name — long or compact, any case.
            pub fn from_wire(name: &str) -> Option<StdHeaderName> {
                if name.len() == 1 {
                    let c = name.as_bytes()[0].to_ascii_lowercase() as char;
                    return match c {
                        $($($compact => Some(StdHeaderName::$variant),)?)*
                        _ => None,
                    };
                }
                $(
                    if name.eq_ignore_ascii_case($canonical) {
                        return Some(StdHeaderName::$variant);
                    }
                )*
                None
            }
        }
    };
}

std_header_names! {
    Accept => "Accept";
    AcceptContact => "Accept-Contact", 'a';
    AcceptEncoding => "Accept-Encoding";
    AcceptLanguage => "Accept-Language";
    AlertInfo => "Alert-Info";
    Allow => "Allow";
    AllowEvents => "Allow-Events", 'u';
    AnswerMode => "Answer-Mode";
    AuthenticationInfo => "Authentication-Info";
    Authorization => "Authorization";
    CallId => "Call-ID", 'i';
    CallInfo => "Call-Info";
    Contact => "Contact", 'm';
    ContentDisposition => "Content-Disposition";
    ContentEncoding => "Content-Encoding", 'e';
    ContentLanguage => "Content-Language";
    ContentLength => "Content-Length", 'l';
    ContentType => "Content-Type", 'c';
    CSeq => "CSeq";
    Date => "Date";
    Diversion => "Diversion";
    ErrorInfo => "Error-Info";
    Event => "Event", 'o';
    Expires => "Expires";
    FlowTimer => "Flow-Timer";
    From => "From", 'f';
    HistoryInfo => "History-Info";
    Identity => "Identity", 'y';
    IdentityInfo => "Identity-Info", 'n';
    InReplyTo => "In-Reply-To";
    Join => "Join";
    MaxForwards => "Max-Forwards";
    MimeVersion => "MIME-Version";
    MinExpires => "Min-Expires";
    MinSE => "Min-SE";
    Organization => "Organization";
    PAssertedIdentity => "P-Asserted-Identity";
    PPreferredIdentity => "P-Preferred-Identity";
    Path => "Path";
    Priority => "Priority";
    PrivAnswerMode => "Priv-Answer-Mode";
    Privacy => "Privacy";
    ProxyAuthenticate => "Proxy-Authenticate";
    ProxyAuthorization => "Proxy-Authorization";
    ProxyRequire => "Proxy-Require";
    RAck => "RAck";
    Reason => "Reason";
    RecordRoute => "Record-Route";
    ReferSub => "Refer-Sub";
    ReferTo => "Refer-To", 'r';
    ReferredBy => "Referred-By", 'b';
    RejectContact => "Reject-Contact", 'j';
    Replaces => "Replaces";
    ReplyTo => "Reply-To";
    RequestDisposition => "Request-Disposition", 'd';
    Require => "Require";
    RetryAfter => "Retry-After";
    Route => "Route";
    RSeq => "RSeq";
    Server => "Server";
    ServiceRoute => "Service-Route";
    SessionExpires => "Session-Expires", 'x';
    SipETag => "SIP-ETag";
    SipIfMatch => "SIP-If-Match";
    Subject => "Subject", 's';
    SubscriptionState => "Subscription-State";
    Supported => "Supported", 'k';
    TargetDialog => "Target-Dialog";
    Timestamp => "Timestamp";
    To => "To", 't';
    Unsupported => "Unsupported";
    UserAgent => "User-Agent";
    Via => "Via", 'v';
    Warning => "Warning";
    WwwAuthenticate => "WWW-Authenticate";
}

impl fmt::Display for StdHeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical())
    }
}

/// Any header name: a known [`StdHeaderName`] (with the exact wire spelling
/// remembered for byte-perfect round-trips) or an unknown extension name.
///
/// Equality and hashing are case-insensitive and treat compact and long
/// forms of the same header as equal.
#[derive(Debug, Clone)]
pub struct HeaderName {
    repr: NameRepr,
}

#[derive(Debug, Clone)]
enum NameRepr {
    Std {
        name: StdHeaderName,
        /// The exact bytes received (`v`, `VIA`, `Via`); `None` = canonical.
        wire: Option<ByteStr>,
    },
    /// Unknown extension header; case preserved, compared case-insensitively.
    Other(ByteStr),
}

impl HeaderName {
    /// A known header name in canonical spelling.
    pub const fn std(name: StdHeaderName) -> HeaderName {
        HeaderName {
            repr: NameRepr::Std { name, wire: None },
        }
    }

    /// Resolves a wire name: known names (long or compact, any case) become
    /// [`StdHeaderName`]-backed and remember their spelling; anything else
    /// is kept as an extension name.
    pub fn from_wire(raw: ByteStr) -> HeaderName {
        match StdHeaderName::from_wire(&raw) {
            Some(name) => {
                let wire = if raw == name.canonical() {
                    None
                } else {
                    Some(raw)
                };
                HeaderName {
                    repr: NameRepr::Std { name, wire },
                }
            }
            None => HeaderName {
                repr: NameRepr::Other(raw),
            },
        }
    }

    /// The known header this name resolves to, if any.
    pub fn as_std(&self) -> Option<StdHeaderName> {
        match &self.repr {
            NameRepr::Std { name, .. } => Some(*name),
            NameRepr::Other(_) => None,
        }
    }

    /// The name as it will be written: the received wire spelling if this
    /// came from parsing, otherwise the canonical form.
    pub fn as_str(&self) -> &str {
        match &self.repr {
            NameRepr::Std { wire: Some(w), .. } => w.as_str(),
            NameRepr::Std { name, wire: None } => name.canonical(),
            NameRepr::Other(raw) => raw.as_str(),
        }
    }

    /// The canonical spelling (long form for known headers).
    pub fn canonical_str(&self) -> &str {
        match &self.repr {
            NameRepr::Std { name, .. } => name.canonical(),
            NameRepr::Other(raw) => raw.as_str(),
        }
    }

    /// Forgets the received spelling, so encoding uses the canonical form.
    pub fn set_canonical(&mut self) {
        if let NameRepr::Std { wire, .. } = &mut self.repr {
            *wire = None;
        }
    }

    /// Forces the compact form (`v` for Via) if the header has one.
    pub fn set_compact(&mut self) {
        if let NameRepr::Std { name, wire } = &mut self.repr
            && let Some(c) = name.compact()
        {
            *wire = Some(ByteStr::from(c.to_string()));
        }
    }

    /// Whether this name matches a known header.
    pub fn is(&self, name: StdHeaderName) -> bool {
        self.as_std() == Some(name)
    }
}

impl PartialEq for HeaderName {
    fn eq(&self, other: &HeaderName) -> bool {
        match (&self.repr, &other.repr) {
            (NameRepr::Std { name: a, .. }, NameRepr::Std { name: b, .. }) => a == b,
            (NameRepr::Other(a), NameRepr::Other(b)) => a.eq_ignore_ascii_case(b),
            // from_wire always resolves known names, so Std vs Other differ
            _ => false,
        }
    }
}

impl Eq for HeaderName {}

impl core::hash::Hash for HeaderName {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        match &self.repr {
            NameRepr::Std { name, .. } => name.hash(state),
            NameRepr::Other(raw) => {
                for b in raw.bytes() {
                    state.write_u8(b.to_ascii_lowercase());
                }
            }
        }
    }
}

impl From<StdHeaderName> for HeaderName {
    fn from(name: StdHeaderName) -> HeaderName {
        HeaderName::std(name)
    }
}

impl From<&str> for HeaderName {
    fn from(name: &str) -> HeaderName {
        HeaderName::from_wire(ByteStr::from(name))
    }
}

impl PartialEq<StdHeaderName> for HeaderName {
    fn eq(&self, other: &StdHeaderName) -> bool {
        self.as_std() == Some(*other)
    }
}

impl Encode for HeaderName {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.as_str().as_bytes());
    }
}

impl fmt::Display for HeaderName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_forms() {
        assert_eq!(StdHeaderName::from_wire("via"), Some(StdHeaderName::Via));
        assert_eq!(StdHeaderName::from_wire("v"), Some(StdHeaderName::Via));
        assert_eq!(StdHeaderName::from_wire("V"), Some(StdHeaderName::Via));
        assert_eq!(
            StdHeaderName::from_wire("CALL-ID"),
            Some(StdHeaderName::CallId)
        );
        assert_eq!(
            StdHeaderName::from_wire("l"),
            Some(StdHeaderName::ContentLength)
        );
        assert_eq!(StdHeaderName::from_wire("X-Custom"), None);
    }

    #[test]
    fn wire_form_preserved() {
        let n = HeaderName::from_wire(ByteStr::from("v"));
        assert_eq!(n.as_std(), Some(StdHeaderName::Via));
        assert_eq!(n.as_str(), "v");
        assert_eq!(n.canonical_str(), "Via");
        assert_eq!(n, HeaderName::std(StdHeaderName::Via)); // equal despite spelling

        let mut n2 = n.clone();
        n2.set_canonical();
        assert_eq!(n2.as_str(), "Via");
    }

    #[test]
    fn extension_names_case_insensitive_eq() {
        let a = HeaderName::from("X-Broadworks-DNC");
        let b = HeaderName::from("x-broadworks-dnc");
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "X-Broadworks-DNC"); // case preserved
    }

    #[test]
    fn compact_forcing() {
        let mut n = HeaderName::std(StdHeaderName::ContentLength);
        n.set_compact();
        assert_eq!(n.as_str(), "l");
        let mut n = HeaderName::std(StdHeaderName::CSeq);
        n.set_compact(); // no compact form: unchanged
        assert_eq!(n.as_str(), "CSeq");
    }
}
