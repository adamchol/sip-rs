//! The SIP protocol [`Version`].

use crate::ByteStr;
use core::fmt;

/// The SIP protocol version (`SIP/2.0`).
///
/// Only version 2.0 exists; the parser rejects anything else with
/// [`ParseErrorKind::UnsupportedVersion`](crate::ParseErrorKind::UnsupportedVersion).
/// The wire text is preserved so a message that arrived as `sip/2.0`
/// (case-insensitive per RFC 3261 §7.1) round-trips unchanged.
#[derive(Debug, Clone)]
pub struct Version {
    raw: ByteStr,
}

impl Version {
    const CANONICAL: &'static str = "SIP/2.0";

    /// The canonical `SIP/2.0`.
    pub fn sip_2_0() -> Version {
        Version {
            raw: ByteStr::from_static(Self::CANONICAL),
        }
    }

    /// The version text as it appeared on the wire (or `SIP/2.0` if built).
    pub fn as_str(&self) -> &str {
        self.raw.as_str()
    }

    pub(crate) fn from_wire(raw: ByteStr) -> Option<Version> {
        raw.eq_ignore_ascii_case(Self::CANONICAL)
            .then_some(Version { raw })
    }
}

impl Default for Version {
    fn default() -> Self {
        Version::sip_2_0()
    }
}

impl PartialEq for Version {
    fn eq(&self, _: &Version) -> bool {
        true // there is only one version; wire case does not affect identity
    }
}

impl Eq for Version {}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_form_preserved() {
        let v = Version::from_wire(ByteStr::from("sip/2.0")).unwrap();
        assert_eq!(v.as_str(), "sip/2.0");
        assert_eq!(v, Version::sip_2_0());
    }

    #[test]
    fn rejects_other_versions() {
        assert!(Version::from_wire(ByteStr::from("SIP/7.0")).is_none());
        assert!(Version::from_wire(ByteStr::from("SIP/2.1")).is_none());
    }
}
