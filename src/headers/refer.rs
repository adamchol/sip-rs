//! Call-transfer and dialog-reuse headers: [`ReferTo`] (RFC 3515),
//! [`ReferredBy`] (RFC 3892), [`ReferSub`] (RFC 4488), [`Replaces`]
//! (RFC 3891), [`TargetDialog`] (RFC 4538).

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::headers::common::NameAddr;
use crate::params::Params;
use crate::parser::{self, Scanner};
use crate::uri::{SipUri, Uri};
use bytes::{BufMut, BytesMut};

/// The `Refer-To` header (RFC 3515): who the recipient of a REFER should
/// contact — the heart of SIP call transfer.
///
/// For attended transfer, the target URI embeds a `Replaces` header;
/// [`replaces`](ReferTo::replaces) decodes it and
/// [`with_replaces`](ReferTo::with_replaces) builds it.
///
/// ```
/// use sip_rs::{Replaces, ReferTo, SipUri};
///
/// let uri: SipUri = "sip:carol@cleveland.example.org".parse().unwrap();
/// let replaces = Replaces::new("12345601@atlanta.example.com", "314159", "1234567");
/// let refer_to = ReferTo::with_replaces(uri, &replaces);
/// let decoded = refer_to.replaces().unwrap().unwrap();
/// assert_eq!(decoded.to_tag.as_str(), "314159");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferTo {
    /// The refer target.
    pub addr: NameAddr,
    /// Header parameters (not URI parameters).
    pub params: Params,
}

impl ReferTo {
    /// Creates a `Refer-To` for a target (blind transfer).
    pub fn new(addr: impl Into<NameAddr>) -> ReferTo {
        ReferTo {
            addr: addr.into(),
            params: Params::new(),
        }
    }

    /// Creates a `Refer-To` whose target URI embeds `Replaces` (attended
    /// transfer): the recipient will INVITE `uri` with that `Replaces`
    /// header, replacing the identified dialog.
    pub fn with_replaces(mut uri: SipUri, replaces: &Replaces) -> ReferTo {
        uri.headers.push_encoding("Replaces", &replaces.to_string());
        ReferTo::new(NameAddr::new(Uri::Sip(uri)))
    }

    /// The `Replaces` header embedded in the target URI, if any:
    /// `None` if absent, `Some(Err)` if present but malformed.
    pub fn replaces(&self) -> Option<Result<Replaces, ParseError>> {
        let uri = self.addr.uri.sip()?;
        let decoded = uri.headers.get_decoded("Replaces")?;
        Some(parser::parse_complete(&decoded, Replaces::parse))
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ReferTo, ParseError> {
        let addr = NameAddr::parse(s)?;
        let params = Params::parse(s)?;
        Ok(ReferTo { addr, params })
    }
}

impl Encode for ReferTo {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        self.params.encode(out);
    }
}

impl core::str::FromStr for ReferTo {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, ReferTo::parse)
    }
}

/// The `Referred-By` header (RFC 3892): who caused this request to be sent,
/// with an optional `;cid=` pointing at a signed Referred-By token body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferredBy {
    /// The referrer.
    pub addr: NameAddr,
    /// The `;cid=` Content-ID of the Authenticated Identity Body, if any.
    pub cid: Option<ByteStr>,
    /// Any other parameters.
    pub params: Params,
}

impl ReferredBy {
    /// Creates a `Referred-By`.
    pub fn new(addr: impl Into<NameAddr>) -> ReferredBy {
        ReferredBy {
            addr: addr.into(),
            cid: None,
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ReferredBy, ParseError> {
        let addr = NameAddr::parse(s)?;
        let mut params = Params::parse(s)?;
        let cid = params
            .remove("cid")
            .and_then(|p| p.value().map(|v| ByteStr::from(v.unescaped().into_owned())));
        Ok(ReferredBy { addr, cid, params })
    }
}

impl Encode for ReferredBy {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        if let Some(cid) = &self.cid {
            out.put_slice(b";cid=\"");
            out.put_slice(parser::escape_quoted(cid).as_bytes());
            out.put_u8(b'"');
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for ReferredBy {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, ReferredBy::parse)
    }
}

/// The `Refer-Sub` header (RFC 4488): whether the REFER should create an
/// implicit subscription (`false` suppresses the NOTIFYs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferSub {
    /// The value: `true` (default behavior) or `false` (no implicit
    /// subscription).
    pub value: bool,
    /// Any parameters.
    pub params: Params,
}

impl ReferSub {
    /// `Refer-Sub: false` — request no implicit subscription.
    pub fn suppressed() -> ReferSub {
        ReferSub {
            value: false,
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ReferSub, ParseError> {
        s.skip_lws();
        let token = s.take_token()?;
        let value = if token.eq_ignore_ascii_case("true") {
            true
        } else if token.eq_ignore_ascii_case("false") {
            false
        } else {
            return Err(s.err(ParseErrorKind::MissingElement("true or false")));
        };
        let params = Params::parse(s)?;
        Ok(ReferSub { value, params })
    }
}

impl Encode for ReferSub {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(if self.value { b"true" } else { b"false" });
        self.params.encode(out);
    }
}

impl core::str::FromStr for ReferSub {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, ReferSub::parse)
    }
}

/// The `Replaces` header (RFC 3891): identifies an existing dialog that the
/// INVITE carrying this header should replace — attended transfer, call
/// pickup, and similar features.
///
/// ```
/// use sip_rs::Replaces;
///
/// let r: Replaces = "98732@sip.example.com;to-tag=r33th4x0r;from-tag=ff87ff".parse().unwrap();
/// assert_eq!(r.call_id.as_str(), "98732@sip.example.com");
/// assert!(!r.early_only);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaces {
    /// The Call-ID of the dialog to replace.
    pub call_id: ByteStr,
    /// The remote tag, from the recipient's perspective.
    pub to_tag: ByteStr,
    /// The local tag, from the recipient's perspective.
    pub from_tag: ByteStr,
    /// `;early-only` — only match an early dialog (RFC 3891 §6.1).
    pub early_only: bool,
    /// Any other parameters.
    pub params: Params,
}

impl Replaces {
    /// Creates a `Replaces` for a dialog.
    pub fn new(
        call_id: impl Into<ByteStr>,
        to_tag: impl Into<ByteStr>,
        from_tag: impl Into<ByteStr>,
    ) -> Replaces {
        Replaces {
            call_id: call_id.into(),
            to_tag: to_tag.into(),
            from_tag: from_tag.into(),
            early_only: false,
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<Replaces, ParseError> {
        s.skip_lws();
        let call_id = super::callid::CallId::parse(s)?.0;
        let mut params = Params::parse(s)?;
        let to_tag = take_required_tag(&mut params, s, "to-tag")?;
        let from_tag = take_required_tag(&mut params, s, "from-tag")?;
        let early_only = params.remove("early-only").is_some();
        Ok(Replaces {
            call_id,
            to_tag,
            from_tag,
            early_only,
            params,
        })
    }
}

fn take_required_tag(
    params: &mut Params,
    s: &Scanner,
    name: &'static str,
) -> Result<ByteStr, ParseError> {
    params
        .remove(name)
        .and_then(|p| p.value().map(|v| ByteStr::from(v.as_str())))
        .ok_or_else(|| s.err(ParseErrorKind::MissingElement(name)))
}

impl Encode for Replaces {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.call_id.as_bytes());
        out.put_slice(b";to-tag=");
        out.put_slice(self.to_tag.as_bytes());
        out.put_slice(b";from-tag=");
        out.put_slice(self.from_tag.as_bytes());
        if self.early_only {
            out.put_slice(b";early-only");
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for Replaces {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, Replaces::parse)
    }
}

/// The `Target-Dialog` header (RFC 4538): authorizes an out-of-dialog
/// request by proving knowledge of an existing dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetDialog {
    /// The Call-ID of the referenced dialog.
    pub call_id: ByteStr,
    /// `;local-tag=` — the sender's tag in that dialog.
    pub local_tag: Option<ByteStr>,
    /// `;remote-tag=` — the recipient's tag in that dialog.
    pub remote_tag: Option<ByteStr>,
    /// Any other parameters.
    pub params: Params,
}

impl TargetDialog {
    /// Creates a `Target-Dialog` referencing a dialog.
    pub fn new(call_id: impl Into<ByteStr>) -> TargetDialog {
        TargetDialog {
            call_id: call_id.into(),
            local_tag: None,
            remote_tag: None,
            params: Params::new(),
        }
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<TargetDialog, ParseError> {
        s.skip_lws();
        let call_id = super::callid::CallId::parse(s)?.0;
        let mut params = Params::parse(s)?;
        let take = |params: &mut Params, name: &str| {
            params
                .remove(name)
                .and_then(|p| p.value().map(|v| ByteStr::from(v.as_str())))
        };
        let local_tag = take(&mut params, "local-tag");
        let remote_tag = take(&mut params, "remote-tag");
        Ok(TargetDialog {
            call_id,
            local_tag,
            remote_tag,
            params,
        })
    }
}

impl Encode for TargetDialog {
    fn encode(&self, out: &mut BytesMut) {
        out.put_slice(self.call_id.as_bytes());
        if let Some(t) = &self.local_tag {
            out.put_slice(b";local-tag=");
            out.put_slice(t.as_bytes());
        }
        if let Some(t) = &self.remote_tag {
            out.put_slice(b";remote-tag=");
            out.put_slice(t.as_bytes());
        }
        self.params.encode(out);
    }
}

impl core::str::FromStr for TargetDialog {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parser::parse_complete(s, TargetDialog::parse)
    }
}

impl_display_via_encode!(ReferTo, ReferredBy, ReferSub, Replaces, TargetDialog);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refer_to_simple() {
        let r: ReferTo = "<sip:carol@cleveland.example.org;method=INVITE>"
            .parse()
            .unwrap();
        assert_eq!(
            r.addr.uri.sip().unwrap().params.method(),
            Some(&crate::Method::Invite)
        );
        assert!(r.replaces().is_none());
    }

    #[test]
    fn refer_to_with_embedded_replaces_round_trip() {
        let text = "<sip:bob@biloxi.example.com?Replaces=12345601%40atlanta.example.com%3Bfrom-tag%3D314159%3Bto-tag%3D1234567>";
        let r: ReferTo = text.parse().unwrap();
        let replaces = r.replaces().unwrap().unwrap();
        assert_eq!(replaces.call_id.as_str(), "12345601@atlanta.example.com");
        assert_eq!(replaces.from_tag.as_str(), "314159");
        assert_eq!(replaces.to_tag.as_str(), "1234567");
        assert_eq!(r.to_string(), text);
    }

    #[test]
    fn build_attended_transfer_refer_to() {
        let uri: SipUri = "sip:carol@cleveland.example.org".parse().unwrap();
        let mut replaces = Replaces::new("call-1@host", "tagA", "tagB");
        replaces.early_only = true;
        let r = ReferTo::with_replaces(uri, &replaces);
        // decodes back
        let back = r.replaces().unwrap().unwrap();
        assert_eq!(back, replaces);
        // and the wire form is percent-encoded
        assert!(r.to_string().contains("Replaces=call-1%40host"));
    }

    #[test]
    fn replaces_requires_tags() {
        assert!(
            "98732@sip.example.com;to-tag=x"
                .parse::<Replaces>()
                .is_err()
        );
        let r: Replaces = "98732@sip.example.com;to-tag=x;from-tag=y;early-only"
            .parse()
            .unwrap();
        assert!(r.early_only);
        assert_eq!(
            r.to_string(),
            "98732@sip.example.com;to-tag=x;from-tag=y;early-only"
        );
    }

    #[test]
    fn referred_by_with_cid() {
        let r: ReferredBy =
            "<sip:referrer@referrer.example>;cid=\"20398823.2UWQFN309shb3@referrer.example\""
                .parse()
                .unwrap();
        assert_eq!(
            r.cid.as_deref(),
            Some("20398823.2UWQFN309shb3@referrer.example")
        );
        assert_eq!(
            r.to_string(),
            "<sip:referrer@referrer.example>;cid=\"20398823.2UWQFN309shb3@referrer.example\""
        );
    }

    #[test]
    fn refer_sub() {
        assert!(!"false".parse::<ReferSub>().unwrap().value);
        assert!("TRUE".parse::<ReferSub>().unwrap().value);
        assert!("maybe".parse::<ReferSub>().is_err());
    }

    #[test]
    fn target_dialog() {
        let t: TargetDialog = "abcdef;local-tag=xyz;remote-tag=pqr".parse().unwrap();
        assert_eq!(t.call_id.as_str(), "abcdef");
        assert_eq!(t.local_tag.as_deref(), Some("xyz"));
        assert_eq!(t.to_string(), "abcdef;local-tag=xyz;remote-tag=pqr");
    }
}
