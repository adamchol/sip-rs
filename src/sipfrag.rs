//! `message/sipfrag` bodies (RFC 3420).
//!
//! A sipfrag is a fragment of a SIP message — often just a status line —
//! carried as a body, most commonly in the NOTIFY of a REFER's implicit
//! subscription (RFC 3515) to report the referred call's progress
//! (`SIP/2.0 100 Trying`, `SIP/2.0 200 OK`, …).
//!
//! This module handles the common status-line case; a full sipfrag may
//! contain headers too, which callers can parse from [`Sipfrag::rest`].

use bytes::Bytes;

use crate::bytestr::ByteStr;
use crate::status::StatusCode;

/// A parsed `message/sipfrag` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sipfrag {
    /// The status code from the first line, when it is a status line
    /// (`SIP/2.0 <code> <reason>`).
    pub status: Option<StatusCode>,
    /// The reason phrase, when present.
    pub reason: Option<ByteStr>,
    /// Everything after the first line (headers, verbatim), which most
    /// REFER-progress consumers ignore.
    pub rest: ByteStr,
}

impl Sipfrag {
    /// Builds a status-line sipfrag body: `SIP/2.0 <code> <reason>\r\n`.
    pub fn status_line(status: StatusCode) -> Bytes {
        let reason = status.canonical_reason().unwrap_or("");
        Bytes::from(format!("SIP/2.0 {} {reason}\r\n", status.code()))
    }

    /// Builds a status-line sipfrag with an explicit reason phrase.
    pub fn status_line_with_reason(status: StatusCode, reason: &str) -> Bytes {
        Bytes::from(format!("SIP/2.0 {} {reason}\r\n", status.code()))
    }

    /// Parses a sipfrag body, extracting the leading status line if present.
    pub fn parse(body: impl Into<Bytes>) -> Sipfrag {
        let body: Bytes = body.into();
        let text = String::from_utf8_lossy(&body);
        let (first, rest) = match text.split_once("\r\n").or_else(|| text.split_once('\n')) {
            Some((f, r)) => (f, r),
            None => (text.as_ref(), ""),
        };
        let (status, reason) = parse_status_line(first);
        Sipfrag {
            status,
            reason: reason.map(ByteStr::from),
            rest: ByteStr::from(rest),
        }
    }
}

/// Parses `SIP/2.0 <code> <reason>`; returns `(None, None)` if the line is
/// not a SIP status line.
fn parse_status_line(line: &str) -> (Option<StatusCode>, Option<String>) {
    let line = line.trim_start();
    let rest = match line.strip_prefix("SIP/2.0 ") {
        Some(r) => r,
        None => return (None, None),
    };
    let mut parts = rest.splitn(2, ' ');
    let code = parts.next().and_then(|c| c.parse::<u16>().ok());
    let reason = parts.next().map(|r| r.trim().to_owned());
    match code.and_then(|c| StatusCode::new(c).ok()) {
        Some(status) => (Some(status), reason),
        None => (None, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_status_line() {
        let body = Sipfrag::status_line(StatusCode::OK);
        assert_eq!(&body[..], b"SIP/2.0 200 OK\r\n");
        let frag = Sipfrag::parse(body);
        assert_eq!(frag.status, Some(StatusCode::OK));
        assert_eq!(frag.reason.as_deref(), Some("OK"));
    }

    #[test]
    fn parses_trying_and_ringing() {
        assert_eq!(
            Sipfrag::parse(&b"SIP/2.0 100 Trying\r\n"[..]).status,
            Some(StatusCode::TRYING)
        );
        assert_eq!(
            Sipfrag::parse(&b"SIP/2.0 180 Ringing"[..]).status,
            Some(StatusCode::RINGING)
        );
    }

    #[test]
    fn non_status_line_is_none() {
        let frag = Sipfrag::parse(&b"To: <sip:bob@example.com>\r\n"[..]);
        assert_eq!(frag.status, None);
    }
}
