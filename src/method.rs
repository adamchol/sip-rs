//! The SIP request [`Method`].

use crate::ByteStr;
use core::fmt;
use core::str::FromStr;

/// A SIP request method.
///
/// All methods from RFC 3261 and the popular extension RFCs have dedicated
/// variants; anything else is preserved verbatim in [`Method::Other`].
/// Method names are case-sensitive on the wire (RFC 3261 §7.1) and compared
/// exactly.
///
/// ```
/// use sip_rs::Method;
///
/// let m: Method = "REFER".parse().unwrap();
/// assert_eq!(m, Method::Refer);
/// assert_eq!(m.as_str(), "REFER");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// `INVITE` — initiate a session (RFC 3261).
    Invite,
    /// `ACK` — acknowledge a final response to INVITE (RFC 3261).
    Ack,
    /// `BYE` — terminate a session (RFC 3261).
    Bye,
    /// `CANCEL` — cancel a pending request (RFC 3261).
    Cancel,
    /// `REGISTER` — register a contact with a registrar (RFC 3261).
    Register,
    /// `OPTIONS` — query capabilities (RFC 3261).
    Options,
    /// `PRACK` — provisional response acknowledgement (RFC 3262).
    Prack,
    /// `UPDATE` — modify session state before the dialog is confirmed (RFC 3311).
    Update,
    /// `REFER` — ask the peer to contact a third party, e.g. call transfer (RFC 3515).
    Refer,
    /// `SUBSCRIBE` — request event notification (RFC 6665).
    Subscribe,
    /// `NOTIFY` — deliver an event notification (RFC 6665).
    Notify,
    /// `MESSAGE` — instant message (RFC 3428).
    Message,
    /// `INFO` — mid-dialog application information (RFC 6086).
    Info,
    /// `PUBLISH` — publish event state (RFC 3903).
    Publish,
    /// Any extension method not known to this library, preserved verbatim.
    Other(ByteStr),
}

impl Method {
    /// The canonical wire form of this method.
    pub fn as_str(&self) -> &str {
        match self {
            Method::Invite => "INVITE",
            Method::Ack => "ACK",
            Method::Bye => "BYE",
            Method::Cancel => "CANCEL",
            Method::Register => "REGISTER",
            Method::Options => "OPTIONS",
            Method::Prack => "PRACK",
            Method::Update => "UPDATE",
            Method::Refer => "REFER",
            Method::Subscribe => "SUBSCRIBE",
            Method::Notify => "NOTIFY",
            Method::Message => "MESSAGE",
            Method::Info => "INFO",
            Method::Publish => "PUBLISH",
            Method::Other(s) => s.as_str(),
        }
    }

    /// Maps a method token to its variant. Comparison is exact (case-sensitive).
    pub(crate) fn from_token(token: ByteStr) -> Method {
        match token.as_str() {
            "INVITE" => Method::Invite,
            "ACK" => Method::Ack,
            "BYE" => Method::Bye,
            "CANCEL" => Method::Cancel,
            "REGISTER" => Method::Register,
            "OPTIONS" => Method::Options,
            "PRACK" => Method::Prack,
            "UPDATE" => Method::Update,
            "REFER" => Method::Refer,
            "SUBSCRIBE" => Method::Subscribe,
            "NOTIFY" => Method::Notify,
            "MESSAGE" => Method::Message,
            "INFO" => Method::Info,
            "PUBLISH" => Method::Publish,
            _ => Method::Other(token),
        }
    }
}

impl FromStr for Method {
    type Err = crate::ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        use crate::error::ParseErrorKind;
        if s.is_empty() || !s.bytes().all(crate::parser::is_token_char) {
            return Err(crate::ParseError::new(ParseErrorKind::ExpectedToken, 0));
        }
        Ok(Method::from_token(ByteStr::from(s)))
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_known_methods() {
        assert_eq!("INVITE".parse::<Method>().unwrap(), Method::Invite);
        assert_eq!("PRACK".parse::<Method>().unwrap(), Method::Prack);
    }

    #[test]
    fn case_sensitive() {
        // "invite" is a valid extension-method token, not INVITE (RFC 3261 §7.1)
        let m = "invite".parse::<Method>().unwrap();
        assert_eq!(m, Method::Other(ByteStr::from("invite")));
        assert_ne!(m, Method::Invite);
    }

    #[test]
    fn preserves_extension_methods() {
        let m = "FROBNICATE".parse::<Method>().unwrap();
        assert_eq!(m.as_str(), "FROBNICATE");
    }

    #[test]
    fn rejects_non_token() {
        assert!("IN VITE".parse::<Method>().is_err());
        assert!("".parse::<Method>().is_err());
    }
}
