//! The `Contact` header (RFC 3261 §20.10): [`ContactHeader`],
//! [`ContactAddr`], [`ContactParam`], including RFC 3840 feature tags and
//! RFC 5626/5627 outbound/GRUU parameters.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode, put_u64};
use crate::error::ParseError;
use crate::headers::common::{NameAddr, Q};
use crate::params::{self, ParamValue};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// A `Contact` header line: either the wildcard `*` (only legal in
/// REGISTER with `Expires: 0` — unregister everything) or a list of
/// addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContactHeader {
    /// `Contact: *`
    Star,
    /// One or more contact addresses.
    Addrs(Vec<ContactAddr>),
}

impl ContactHeader {
    /// The addresses, or an empty slice for `*`.
    pub fn addrs(&self) -> &[ContactAddr] {
        match self {
            ContactHeader::Star => &[],
            ContactHeader::Addrs(v) => v.as_slice(),
        }
    }

    /// Whether this is the wildcard `*` form.
    pub fn is_star(&self) -> bool {
        matches!(self, ContactHeader::Star)
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ContactHeader, ParseError> {
        s.skip_lws();
        if s.eat(b'*') {
            return Ok(ContactHeader::Star);
        }
        let mut addrs = vec![ContactAddr::parse(s)?];
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b',') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            addrs.push(ContactAddr::parse(s)?);
        }
        Ok(ContactHeader::Addrs(addrs))
    }
}

impl Encode for ContactHeader {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            ContactHeader::Star => out.put_u8(b'*'),
            ContactHeader::Addrs(addrs) => {
                for (i, a) in addrs.iter().enumerate() {
                    if i > 0 {
                        out.put_slice(b", ");
                    }
                    a.encode(out);
                }
            }
        }
    }
}

impl From<ContactAddr> for ContactHeader {
    fn from(addr: ContactAddr) -> ContactHeader {
        ContactHeader::Addrs(vec![addr])
    }
}

impl core::str::FromStr for ContactHeader {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, ContactHeader::parse)
    }
}

/// One contact address with its parameters.
///
/// ```
/// use sip_rs::{ContactAddr, Q};
///
/// let c: ContactAddr = "<sips:bob@192.0.2.4>;expires=60;q=0.9".parse().unwrap();
/// assert_eq!(c.expires(), Some(60));
/// assert_eq!(c.q(), Some(Q::new(900).unwrap()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactAddr {
    /// The address (display name + URI).
    pub addr: NameAddr,
    /// Contact parameters, in wire order.
    pub params: ContactParams,
}

impl ContactAddr {
    /// Creates a contact for an address.
    pub fn new(addr: impl Into<NameAddr>) -> ContactAddr {
        ContactAddr {
            addr: addr.into(),
            params: ContactParams::new(),
        }
    }

    /// Sets `;q=`.
    pub fn with_q(mut self, q: Q) -> ContactAddr {
        self.params.0.push(ContactParam::Q(q));
        self
    }

    /// Sets `;expires=`.
    pub fn with_expires(mut self, secs: u32) -> ContactAddr {
        self.params.0.push(ContactParam::Expires(secs));
        self
    }

    /// Sets `;+sip.instance="<urn>"` (RFC 5626).
    pub fn with_instance(mut self, urn: impl Into<ByteStr>) -> ContactAddr {
        self.params.0.push(ContactParam::Instance(urn.into()));
        self
    }

    /// The `;q=` preference.
    pub fn q(&self) -> Option<Q> {
        self.params.q()
    }

    /// The `;expires=` value in seconds.
    pub fn expires(&self) -> Option<u32> {
        self.params.expires()
    }

    /// The `;+sip.instance=` URN (RFC 5626), without the surrounding quotes.
    pub fn instance(&self) -> Option<&str> {
        self.params.instance()
    }

    /// The `;reg-id=` value (RFC 5626).
    pub fn reg_id(&self) -> Option<u32> {
        self.params.reg_id()
    }

    /// The `;pub-gruu=` URI text (RFC 5627).
    pub fn pub_gruu(&self) -> Option<&str> {
        self.params.gruu(false)
    }

    /// The `;temp-gruu=` URI text (RFC 5627).
    pub fn temp_gruu(&self) -> Option<&str> {
        self.params.gruu(true)
    }

    /// Whether the `isfocus` feature tag is present (conference focus,
    /// RFC 4579).
    pub fn is_focus(&self) -> bool {
        self.params.0.iter().any(
            |p| matches!(p, ContactParam::FeatureTag { name, .. } if name.eq_ignore_ascii_case("isfocus")),
        )
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ContactAddr, ParseError> {
        let addr = NameAddr::parse(s)?;
        let params = ContactParams::parse(s)?;
        Ok(ContactAddr { addr, params })
    }
}

impl Encode for ContactAddr {
    fn encode(&self, out: &mut BytesMut) {
        self.addr.encode(out);
        self.params.encode(out);
    }
}

impl core::str::FromStr for ContactAddr {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, ContactAddr::parse)
    }
}

/// One contact parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContactParam {
    /// `;q=0.7` — relative preference among registered contacts.
    Q(Q),
    /// `;expires=3600` — binding lifetime in seconds.
    Expires(u32),
    /// `;+sip.instance="<urn:uuid:...>"` — instance ID (RFC 5626); the inner
    /// text (with angle brackets, without quotes).
    Instance(ByteStr),
    /// `;reg-id=1` — registration flow ID (RFC 5626).
    RegId(u32),
    /// `;pub-gruu="sip:...;gr=..."` — public GRUU (RFC 5627), inner text.
    PubGruu(ByteStr),
    /// `;temp-gruu="sip:..."` — temporary GRUU (RFC 5627), inner text.
    TempGruu(ByteStr),
    /// An RFC 3840 media feature tag (`audio`, `isfocus`, `+sip.foo`,
    /// `methods="INVITE,BYE"`, …).
    FeatureTag {
        /// The tag name as written (`+`-prefixed for extension trees).
        name: ByteStr,
        /// The value, if the tag has one.
        value: Option<ParamValue>,
    },
    /// Anything else, raw.
    Other(ByteStr, Option<ParamValue>),
}

/// RFC 3840 base feature tags that appear without a `+` prefix.
const BASE_FEATURE_TAGS: &[&str] = &[
    "audio",
    "automata",
    "class",
    "duplex",
    "data",
    "control",
    "mobility",
    "description",
    "events",
    "priority",
    "methods",
    "schemes",
    "application",
    "video",
    "language",
    "type",
    "isfocus",
    "actor",
    "text",
    "extensions",
];

impl Encode for ContactParam {
    fn encode(&self, out: &mut BytesMut) {
        match self {
            ContactParam::Q(q) => {
                out.put_slice(b"q=");
                q.encode(out);
            }
            ContactParam::Expires(secs) => {
                out.put_slice(b"expires=");
                put_u64(out, u64::from(*secs));
            }
            ContactParam::Instance(urn) => {
                out.put_slice(b"+sip.instance=\"");
                out.put_slice(urn.as_bytes());
                out.put_u8(b'"');
            }
            ContactParam::RegId(id) => {
                out.put_slice(b"reg-id=");
                put_u64(out, u64::from(*id));
            }
            ContactParam::PubGruu(v) => {
                out.put_slice(b"pub-gruu=\"");
                out.put_slice(v.as_bytes());
                out.put_u8(b'"');
            }
            ContactParam::TempGruu(v) => {
                out.put_slice(b"temp-gruu=\"");
                out.put_slice(v.as_bytes());
                out.put_u8(b'"');
            }
            ContactParam::FeatureTag { name, value } | ContactParam::Other(name, value) => {
                out.put_slice(name.as_bytes());
                if let Some(v) = value {
                    out.put_u8(b'=');
                    v.encode(out);
                }
            }
        }
    }
}

/// The ordered parameters of a [`ContactAddr`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactParams(Vec<ContactParam>);

impl ContactParams {
    /// An empty parameter list.
    pub const fn new() -> ContactParams {
        ContactParams(Vec::new())
    }

    /// Whether the collection is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates the elements in wire order.
    pub fn iter(&self) -> impl Iterator<Item = &ContactParam> {
        self.0.iter()
    }

    /// Appends a parameter.
    pub fn push(&mut self, param: ContactParam) {
        self.0.push(param);
    }

    fn q(&self) -> Option<Q> {
        self.0.iter().find_map(|p| match p {
            ContactParam::Q(q) => Some(*q),
            _ => None,
        })
    }

    fn expires(&self) -> Option<u32> {
        self.0.iter().find_map(|p| match p {
            ContactParam::Expires(e) => Some(*e),
            _ => None,
        })
    }

    fn instance(&self) -> Option<&str> {
        self.0.iter().find_map(|p| match p {
            ContactParam::Instance(i) => Some(i.as_str()),
            _ => None,
        })
    }

    fn reg_id(&self) -> Option<u32> {
        self.0.iter().find_map(|p| match p {
            ContactParam::RegId(r) => Some(*r),
            _ => None,
        })
    }

    fn gruu(&self, temp: bool) -> Option<&str> {
        self.0.iter().find_map(|p| match p {
            ContactParam::PubGruu(v) if !temp => Some(v.as_str()),
            ContactParam::TempGruu(v) if temp => Some(v.as_str()),
            _ => None,
        })
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<ContactParams, ParseError> {
        let mut out = ContactParams::new();
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b';') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            // contact param names may start with '+' (feature tag trees)
            let plus = s.eat(b'+');
            let (mut name, value) = params::parse_one_param(s)?.into_parts();
            if plus {
                name = ByteStr::from(format!("+{name}"));
            }
            out.0.push(classify_contact_param(name, value));
        }
        Ok(out)
    }
}

fn classify_contact_param(name: ByteStr, value: Option<ParamValue>) -> ContactParam {
    let raw = value.as_ref().map(ParamValue::as_str);
    if name.eq_ignore_ascii_case("q") {
        if let Some(q) = raw.and_then(|v| v.parse::<Q>().ok()) {
            return ContactParam::Q(q);
        }
    } else if name.eq_ignore_ascii_case("expires") {
        if let Some(e) = raw.and_then(|v| v.parse::<u32>().ok()) {
            return ContactParam::Expires(e);
        }
    } else if name.eq_ignore_ascii_case("+sip.instance") {
        if let Some(v) = &value
            && v.is_quoted()
        {
            return ContactParam::Instance(ByteStr::from(v.as_str()));
        }
    } else if name.eq_ignore_ascii_case("reg-id") {
        if let Some(r) = raw.and_then(|v| v.parse::<u32>().ok()) {
            return ContactParam::RegId(r);
        }
    } else if name.eq_ignore_ascii_case("pub-gruu") {
        if let Some(v) = &value
            && v.is_quoted()
        {
            return ContactParam::PubGruu(ByteStr::from(v.as_str()));
        }
    } else if name.eq_ignore_ascii_case("temp-gruu")
        && let Some(v) = &value
        && v.is_quoted()
    {
        return ContactParam::TempGruu(ByteStr::from(v.as_str()));
    }
    if name.starts_with('+')
        || BASE_FEATURE_TAGS
            .iter()
            .any(|t| name.eq_ignore_ascii_case(t))
    {
        return ContactParam::FeatureTag { name, value };
    }
    ContactParam::Other(name, value)
}

impl Encode for ContactParams {
    fn encode(&self, out: &mut BytesMut) {
        for p in &self.0 {
            out.put_u8(b';');
            p.encode(out);
        }
    }
}

impl_display_via_encode!(ContactHeader, ContactAddr, ContactParam, ContactParams);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star() {
        let c: ContactHeader = "*".parse().unwrap();
        assert!(c.is_star());
        assert_eq!(c.to_string(), "*");
    }

    #[test]
    fn register_style_contact() {
        let c: ContactAddr = concat!(
            "<sip:bob@192.0.2.4:5060;ob>;reg-id=1;q=0.8;expires=3600;",
            "+sip.instance=\"<urn:uuid:00000000-0000-1000-8000-AABBCCDDEEFF>\""
        )
        .parse()
        .unwrap();
        assert_eq!(c.reg_id(), Some(1));
        assert_eq!(c.q(), Some(Q::new(800).unwrap()));
        assert_eq!(c.expires(), Some(3600));
        assert_eq!(
            c.instance(),
            Some("<urn:uuid:00000000-0000-1000-8000-AABBCCDDEEFF>")
        );
        assert!(c.addr.uri.sip().unwrap().params.ob());
    }

    #[test]
    fn multiple_contacts_one_line() {
        let c: ContactHeader =
            "\"Mr. Watson\" <sip:watson@worcester.bell-telephone.com>;q=0.7;expires=3600, \
             <mailto:watson@bell-telephone.com>;q=0.1"
                .parse()
                .unwrap();
        let addrs = c.addrs();
        assert_eq!(addrs.len(), 2);
        assert_eq!(addrs[0].q(), Some(Q::new(700).unwrap()));
        assert_eq!(addrs[1].addr.uri.scheme(), "mailto");
    }

    #[test]
    fn feature_tags() {
        let c: ContactAddr = "<sip:a@b.c>;audio;isfocus;+sip.app=\"x\";methods=\"INVITE,BYE\""
            .parse()
            .unwrap();
        assert!(c.is_focus());
        let tags: Vec<_> = c
            .params
            .iter()
            .filter_map(|p| match p {
                ContactParam::FeatureTag { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(tags, vec!["audio", "isfocus", "+sip.app", "methods"]);
    }

    #[test]
    fn round_trip() {
        let text = "\"Cut Me Own Throat\" <sip:dibbler@ankh.morpork.dw>;q=0.5;custom=thing";
        let c: ContactHeader = text.parse().unwrap();
        assert_eq!(c.to_string(), text);
    }

    #[test]
    fn builder() {
        let c = ContactAddr::new("sip:alice@192.0.2.1".parse::<crate::SipUri>().unwrap())
            .with_expires(3600)
            .with_instance("<urn:uuid:abc>");
        assert_eq!(
            c.to_string(),
            "<sip:alice@192.0.2.1>;expires=3600;+sip.instance=\"<urn:uuid:abc>\""
        );
    }
}
