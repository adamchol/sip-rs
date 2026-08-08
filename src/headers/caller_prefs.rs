//! Caller-preferences headers (RFC 3841): `Accept-Contact`,
//! `Reject-Contact` — steering requests toward/away from contacts by their
//! RFC 3840 feature tags.

use crate::ByteStr;
use crate::encode::{Encode, impl_display_via_encode};
use crate::error::{ParseError, ParseErrorKind};
use crate::headers::accept::{encode_comma_list, parse_comma_list};
use crate::params::{self, Param, ParamValue, Params};
use crate::parser::Scanner;
use bytes::{BufMut, BytesMut};

/// One `*;params` element of `Accept-Contact` / `Reject-Contact`:
/// a set of feature constraints.
///
/// ```
/// use sip_rs::FeaturePref;
///
/// let f: FeaturePref = "*;+sip.instance=\"<urn:uuid:abc>\";require;explicit".parse().unwrap();
/// assert!(f.require());
/// assert!(f.explicit());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FeaturePref {
    /// The constraint parameters (feature tags plus `require`/`explicit`),
    /// in wire order.
    pub params: Params,
}

impl FeaturePref {
    /// An empty constraint set (`*`).
    pub fn new() -> FeaturePref {
        FeaturePref::default()
    }

    /// Whether the `;require` flag is present (discard non-matching
    /// contacts instead of just down-ranking them).
    pub fn require(&self) -> bool {
        self.params.contains("require")
    }

    /// Whether the `;explicit` flag is present (only contacts that
    /// explicitly advertised the features match).
    pub fn explicit(&self) -> bool {
        self.params.contains("explicit")
    }

    /// Adds a feature-tag constraint.
    pub fn with_feature(
        mut self,
        name: impl Into<ByteStr>,
        value: Option<ParamValue>,
    ) -> FeaturePref {
        match value {
            Some(v) => self.params.push(Param::new(name, v)),
            None => self.params.push(Param::flag(name)),
        }
        self
    }

    pub(crate) fn parse(s: &mut Scanner) -> Result<FeaturePref, ParseError> {
        s.skip_lws();
        if !s.eat(b'*') {
            return Err(s.err(ParseErrorKind::ExpectedChar('*')));
        }
        // params may start with '+' (feature tag extension trees)
        let mut prefs = FeaturePref::new();
        loop {
            let checkpoint = s.pos();
            s.skip_lws();
            if !s.eat(b';') {
                s.set_pos(checkpoint);
                break;
            }
            s.skip_lws();
            let plus = s.eat(b'+');
            let (mut name, value) = params::parse_one_param(s)?.into_parts();
            if plus {
                name = ByteStr::from(format!("+{name}"));
            }
            match value {
                Some(v) => prefs.params.push(Param::new(name, v)),
                None => prefs.params.push(Param::flag(name)),
            }
        }
        Ok(prefs)
    }
}

impl Encode for FeaturePref {
    fn encode(&self, out: &mut BytesMut) {
        out.put_u8(b'*');
        self.params.encode(out);
    }
}

impl core::str::FromStr for FeaturePref {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        crate::parser::parse_complete(s, FeaturePref::parse)
    }
}

macro_rules! feature_pref_header {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name(pub Vec<FeaturePref>);

        impl $name {
            /// A single-constraint header.
            pub fn single(pref: FeaturePref) -> Self {
                $name(vec![pref])
            }

            pub(crate) fn parse(s: &mut Scanner) -> Result<Self, ParseError> {
                Ok($name(parse_comma_list(s, FeaturePref::parse)?))
            }
        }

        impl core::ops::Deref for $name {
            type Target = Vec<FeaturePref>;

            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl core::ops::DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }

        impl Encode for $name {
            fn encode(&self, out: &mut BytesMut) {
                encode_comma_list(&self.0, out);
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

feature_pref_header! {
    /// The `Accept-Contact` header (RFC 3841): prefer contacts matching
    /// these feature constraints.
    AcceptContact
}
feature_pref_header! {
    /// The `Reject-Contact` header (RFC 3841): avoid contacts matching
    /// these feature constraints.
    RejectContact
}

impl_display_via_encode!(FeaturePref);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_contact() {
        let a: AcceptContact = "*;audio;require, *;+sip.iam=\"here\"".parse().unwrap();
        assert_eq!(a.len(), 2);
        assert!(a[0].require());
        assert!(a[0].params.contains("audio"));
        assert_eq!(
            a[1].params
                .get("+sip.iam")
                .unwrap()
                .value()
                .unwrap()
                .unescaped(),
            "here"
        );
        assert_eq!(a.to_string(), "*;audio;require, *;+sip.iam=\"here\"");
    }

    #[test]
    fn rejects_missing_star() {
        assert!("audio".parse::<FeaturePref>().is_err());
    }
}
