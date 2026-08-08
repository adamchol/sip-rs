//! Token-list headers: `Allow`, `Supported`, `Require`, `Proxy-Require`,
//! `Unsupported`, `Allow-Events`, `Content-Encoding` (simple form),
//! `Request-Disposition`.

use crate::encode::{impl_display_via_encode, Encode};
use crate::error::ParseError;
use crate::headers::accept::parse_comma_list;
use crate::parser::Scanner;
use crate::ByteStr;
use bytes::{BufMut, BytesMut};

/// A comma-separated list of tokens (`Supported: replaces, timer`).
///
/// Lookup is case-insensitive. May be empty — `Supported:` with no value is
/// legal and states "no extensions supported".
///
/// ```
/// use sip_rs::TokenList;
///
/// let t: TokenList = "replaces, timer, 100rel".parse().unwrap();
/// assert!(t.contains("Timer"));
/// assert!(!t.contains("gruu"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TokenList(pub Vec<ByteStr>);

impl TokenList {
    /// An empty list.
    pub const fn new() -> TokenList {
        TokenList(Vec::new())
    }

    /// Builds a list from tokens.
    pub fn from_tokens<I, T>(tokens: I) -> TokenList
    where
        I: IntoIterator<Item = T>,
        T: Into<ByteStr>,
    {
        TokenList(tokens.into_iter().map(Into::into).collect())
    }

    /// Case-insensitive membership test.
    pub fn contains(&self, token: &str) -> bool {
        self.0.iter().any(|t| t.eq_ignore_ascii_case(token))
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Number of elements.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(ByteStr::as_str)
    }

    /// Appends a token.
    pub fn push(&mut self, token: impl Into<ByteStr>) {
        self.0.push(token.into());
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<TokenList, ParseError> {
        Ok(TokenList(parse_comma_list(s, |s| {
            s.skip_lws();
            s.take_token()
        })?))
    }
}

impl Encode for TokenList {
    fn encode(&self, out: &mut BytesMut) {
        for (i, t) in self.0.iter().enumerate() {
            if i > 0 {
                out.put_slice(b", ");
            }
            out.put_slice(t.as_bytes());
        }
    }
}

impl core::str::FromStr for TokenList {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, TokenList::parse)
    }
}

/// Defines a distinct header type wrapping [`TokenList`], so each token-list
/// header is its own type and can be addressed generically via
/// [`HeaderType`](crate::HeaderType).
macro_rules! token_list_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub TokenList);

        impl $name {
            /// An empty list.
            pub const fn new() -> Self {
                $name(TokenList::new())
            }

            /// Builds the header from tokens.
            pub fn from_tokens<I, T>(tokens: I) -> Self
            where
                I: IntoIterator<Item = T>,
                T: Into<ByteStr>,
            {
                $name(TokenList::from_tokens(tokens))
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(TokenList::parse(s)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = TokenList;

            fn deref(&self) -> &TokenList {
                &self.0
            }
        }

        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut TokenList {
                &mut self.0
            }
        }

        impl From<TokenList> for $name {
            fn from(list: TokenList) -> Self {
                $name(list)
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                self.0.encode(out);
            }
        }

        impl core::str::FromStr for $name {
            type Err = ParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                crate::parser::parse_complete(s, Self::parse)
            }
        }

        impl_display_via_encode!($name);
    };
}

token_list_header! {
    /// The `Supported` header (RFC 3261 §20.37): option tags the sender
    /// supports. See [`option_tags`] for well-known values.
    Supported
}
token_list_header! {
    /// The `Require` header (RFC 3261 §20.32): option tags the receiver
    /// must support to process the request.
    Require
}
token_list_header! {
    /// The `Proxy-Require` header (RFC 3261 §20.29): option tags proxies
    /// must support.
    ProxyRequire
}
token_list_header! {
    /// The `Unsupported` header (RFC 3261 §20.40): required option tags the
    /// server does not support (in a 420 response).
    Unsupported
}
token_list_header! {
    /// The `Allow-Events` header (RFC 6665): event packages the sender
    /// accepts subscriptions for.
    AllowEvents
}
token_list_header! {
    /// The `Content-Encoding` header (RFC 3261 §20.12): codings applied to
    /// the body.
    ContentEncoding
}
token_list_header! {
    /// The `Request-Disposition` header (RFC 3841): directives like
    /// `proxy`, `parallel`, `queue`.
    RequestDisposition
}
token_list_header! {
    /// The `Content-Language` header (RFC 3261 §20.13): language tags of
    /// the body.
    ContentLanguage
}

/// The `Allow` header (RFC 3261 §20.5): methods the sender supports.
///
/// ```
/// use sip_rs::{Allow, Method};
///
/// let allow: Allow = "INVITE, ACK, BYE".parse().unwrap();
/// assert!(allow.allows(&Method::Invite));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Allow(pub Vec<crate::Method>);

impl Allow {
    /// Builds an `Allow` from methods.
    pub fn from_methods(methods: impl IntoIterator<Item = crate::Method>) -> Allow {
        Allow(methods.into_iter().collect())
    }

    /// Whether the method is listed.
    pub fn allows(&self, method: &crate::Method) -> bool {
        self.0.contains(method)
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Allow, ParseError> {
        Ok(Allow(parse_method_list(s)?))
    }
}

impl core::ops::Deref for Allow {
    type Target = Vec<crate::Method>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for Allow {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Encode for Allow {
    fn encode(&self, out: &mut BytesMut) {
        encode_method_list(&self.0, out);
    }
}

impl core::str::FromStr for Allow {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, Allow::parse)
    }
}

impl_display_via_encode!(Allow);

/// Well-known option tags for `Supported`/`Require` (RFC 3261 §20.32).
pub mod option_tags {
    /// Reliable provisional responses (RFC 3262).
    pub const REL_100: &str = "100rel";
    /// The `Replaces` header (RFC 3891).
    pub const REPLACES: &str = "replaces";
    /// Session timers (RFC 4028).
    pub const TIMER: &str = "timer";
    /// GRUU (RFC 5627).
    pub const GRUU: &str = "gruu";
    /// Outbound (RFC 5626).
    pub const OUTBOUND: &str = "outbound";
    /// Path (RFC 3327).
    pub const PATH: &str = "path";
    /// SIP-specific event notification (RFC 6665).
    pub const EVENTLIST: &str = "eventlist";
    /// The `Join` header (RFC 3911).
    pub const JOIN: &str = "join";
    /// Refer with explicit subscription control (RFC 4488).
    pub const NOREFERSUB: &str = "norefersub";
    /// Target-dialog (RFC 4538).
    pub const TDIALOG: &str = "tdialog";
    /// History-Info (RFC 7044).
    pub const HISTINFO: &str = "histinfo";
    /// Answer-mode (RFC 5373).
    pub const ANSWERMODE: &str = "answermode";
}

/// Parses an `Allow` line into methods.
pub(crate) fn parse_method_list(s: &mut Scanner) -> Result<Vec<crate::Method>, ParseError> {
    Ok(TokenList::parse(s)?
        .0
        .into_iter()
        .map(crate::Method::from_token)
        .collect())
}

pub(crate) fn encode_method_list(methods: &[crate::Method], out: &mut BytesMut) {
    for (i, m) in methods.iter().enumerate() {
        if i > 0 {
            out.put_slice(b", ");
        }
        out.put_slice(m.as_str().as_bytes());
    }
}

impl_display_via_encode!(TokenList);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Method;
    use bytes::Bytes;

    #[test]
    fn parse_and_contains() {
        let t: TokenList = "replaces, timer,100rel".parse().unwrap();
        assert_eq!(t.len(), 3);
        assert!(t.contains("REPLACES"));
        assert_eq!(t.to_string(), "replaces, timer, 100rel");
    }

    #[test]
    fn empty() {
        let t: TokenList = "".parse().unwrap();
        assert!(t.is_empty());
        assert_eq!(t.to_string(), "");
    }

    #[test]
    fn allow_methods() {
        let buf = Bytes::from_static(b"INVITE, ACK, OPTIONS, CANCEL, BYE");
        let mut s = Scanner::new(&buf);
        let methods = parse_method_list(&mut s).unwrap();
        assert_eq!(methods.len(), 5);
        assert_eq!(methods[0], Method::Invite);
        let mut out = BytesMut::new();
        encode_method_list(&methods, &mut out);
        assert_eq!(&out[..], b"INVITE, ACK, OPTIONS, CANCEL, BYE");
    }
}
