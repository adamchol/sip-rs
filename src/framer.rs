//! Incremental message framing for stream transports (TCP/TLS).
//!
//! UDP delivers one message per datagram; a stream delivers a byte soup that
//! must be cut into messages before [`SipMessage::parse`] can run. The
//! [`StreamFramer`] does that cutting incrementally: feed it reads with
//! [`push`](StreamFramer::push), drain complete frames with
//! [`next`](StreamFramer::next).
//!
//! Framing on a stream is strict where datagram parsing is lenient
//! (RFC 3261 §18.3): a request without a valid `Content-Length` cannot be
//! delimited, so it is a connection-fatal [`FrameError`] here even though
//! `SipMessage::parse` would tolerate it on UDP. Size limits bound how much
//! a peer can make us buffer.
//!
//! CRLF keep-alives (RFC 5626 §4.4.1) surface as frames: a double CRLF is a
//! ping the transport should answer with [`Frame::KeepAlivePong`]'s wire
//! form (a single CRLF); lone CRLFs are pongs.
//!
//! ```
//! use sip_rs::framer::{Frame, StreamFramer};
//!
//! let mut framer = StreamFramer::default();
//! framer.push(b"OPTIONS sip:bob@example.com SIP/2.0\r\n");
//! assert!(matches!(framer.next(), Ok(None))); // incomplete
//! framer.push(b"Content-Length: 0\r\n\r\n");
//! let Ok(Some(Frame::Message(msg))) = framer.next() else {
//!     unreachable!()
//! };
//! assert!(msg.is_request());
//! ```

use bytes::{Buf, BytesMut};

use crate::error::ParseError;
use crate::msg::SipMessage;

/// Buffering limits; defaults suit a general-purpose endpoint.
#[derive(Debug, Clone)]
pub struct FramerConfig {
    /// Maximum size of the start line + header section (default 64 KiB).
    pub max_header_bytes: usize,
    /// Maximum declared body size (default 1 MiB).
    pub max_body_bytes: usize,
}

impl Default for FramerConfig {
    fn default() -> FramerConfig {
        FramerConfig {
            max_header_bytes: 64 * 1024,
            max_body_bytes: 1024 * 1024,
        }
    }
}

/// One unit cut from the stream.
#[derive(Debug)]
pub enum Frame {
    /// A complete SIP message.
    Message(SipMessage),
    /// Double CRLF: a keep-alive ping; answer with a single CRLF.
    KeepAlivePing,
    /// Single CRLF: a keep-alive pong (no action needed).
    KeepAlivePong,
}

/// Framing failures are connection-fatal: after any error the stream offset
/// is unknown and the connection must be closed (RFC 3261 §18.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// The header section exceeded [`FramerConfig::max_header_bytes`].
    HeaderSectionTooLarge,
    /// The declared body exceeds [`FramerConfig::max_body_bytes`].
    BodyTooLarge {
        /// The value the peer declared.
        declared: usize,
    },
    /// No `Content-Length` header: a stream message cannot be delimited.
    MissingContentLength,
    /// `Content-Length` was present but not a plain digit string.
    InvalidContentLength,
    /// Multiple `Content-Length` headers with conflicting values.
    ConflictingContentLength,
    /// The framed bytes failed message parsing at a level even datagram
    /// parsing treats as fatal (broken start line etc.).
    Parse(ParseError),
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::HeaderSectionTooLarge => f.write_str("header section too large"),
            FrameError::BodyTooLarge { declared } => {
                write!(f, "declared body of {declared} bytes too large")
            }
            FrameError::MissingContentLength => {
                f.write_str("stream message without Content-Length")
            }
            FrameError::InvalidContentLength => f.write_str("unparseable Content-Length"),
            FrameError::ConflictingContentLength => {
                f.write_str("conflicting Content-Length headers")
            }
            FrameError::Parse(e) => write!(f, "unframeable message: {e}"),
        }
    }
}

impl core::error::Error for FrameError {}

/// Incremental frame decoder for one stream connection.
#[derive(Debug, Default)]
pub struct StreamFramer {
    config: FramerConfig,
    buf: BytesMut,
}

impl StreamFramer {
    /// A framer with the given limits.
    pub fn new(config: FramerConfig) -> StreamFramer {
        StreamFramer {
            config,
            buf: BytesMut::new(),
        }
    }

    /// Append bytes read from the stream.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes currently buffered (for observability/backpressure decisions).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The next complete frame, `Ok(None)` if more bytes are needed.
    ///
    /// After an `Err` the connection must be closed; the framer's state is
    /// no longer meaningful.
    pub fn next(&mut self) -> Result<Option<Frame>, FrameError> {
        // Keep-alives before a start line.
        if self.buf.starts_with(b"\r\n\r\n") {
            self.buf.advance(4);
            return Ok(Some(Frame::KeepAlivePing));
        }
        if self.buf.starts_with(b"\r\n") {
            self.buf.advance(2);
            return Ok(Some(Frame::KeepAlivePong));
        }

        // Find the end of the header section.
        let Some(header_end) = memchr::memmem::find(&self.buf, b"\r\n\r\n") else {
            if self.buf.len() > self.config.max_header_bytes {
                return Err(FrameError::HeaderSectionTooLarge);
            }
            return Ok(None);
        };
        let header_len = header_end + 4;
        if header_len > self.config.max_header_bytes {
            return Err(FrameError::HeaderSectionTooLarge);
        }

        let body_len = content_length(&self.buf[..header_end])?;
        if body_len > self.config.max_body_bytes {
            return Err(FrameError::BodyTooLarge { declared: body_len });
        }
        let total = header_len + body_len;
        if self.buf.len() < total {
            return Ok(None);
        }

        let frame = self.buf.split_to(total).freeze();
        match SipMessage::parse(frame) {
            Ok(msg) => Ok(Some(Frame::Message(msg))),
            Err(e) => Err(FrameError::Parse(e)),
        }
    }
}

/// Strict Content-Length extraction from a header section (start line
/// included, terminating CRLFCRLF excluded).
///
/// Handles the compact form `l`, optional whitespace before the colon (the
/// parser tolerates it, so the framer must too) and folded continuation
/// lines (skipped: a folded line never starts a header). Requires the value
/// to be a plain digit string.
fn content_length(header_section: &[u8]) -> Result<usize, FrameError> {
    let mut found: Option<usize> = None;
    let mut at_line_start = 0usize;
    let mut first_line = true;
    loop {
        let rest = &header_section[at_line_start..];
        let line_end = memchr::memmem::find(rest, b"\r\n").unwrap_or(rest.len());
        let line = &rest[..line_end];
        if !first_line
            && !line.is_empty()
            && !matches!(line[0], b' ' | b'\t')
            && let Some(value) =
                header_value(line, "content-length").or_else(|| header_value(line, "l"))
        {
            let value = trim_ws(value);
            if value.is_empty() || !value.iter().all(u8::is_ascii_digit) || value.len() > 9 {
                return Err(FrameError::InvalidContentLength);
            }
            let parsed: usize = core::str::from_utf8(value)
                .expect("digits are UTF-8")
                .parse()
                .expect("bounded digit string");
            match found {
                Some(prev) if prev != parsed => {
                    return Err(FrameError::ConflictingContentLength);
                }
                _ => found = Some(parsed),
            }
        }
        first_line = false;
        if line_end == rest.len() {
            break;
        }
        at_line_start += line_end + 2;
    }
    found.ok_or(FrameError::MissingContentLength)
}

/// If `line` is `name [WS] : value` for the given lowercase name, the value.
fn header_value<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let name = name.as_bytes();
    if line.len() <= name.len() || !line[..name.len()].eq_ignore_ascii_case(name) {
        return None;
    }
    let mut rest = &line[name.len()..];
    while let [b' ' | b'\t', tail @ ..] = rest {
        rest = tail;
    }
    match rest {
        [b':', value @ ..] => Some(value),
        _ => None,
    }
}

fn trim_ws(mut v: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = v {
        v = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPTIONS: &str = "OPTIONS sip:bob@example.com SIP/2.0\r\n\
        Via: SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bK776asdhds\r\n\
        Max-Forwards: 70\r\n\
        To: <sip:bob@example.com>\r\n\
        From: <sip:alice@example.com>;tag=1928301774\r\n\
        Call-ID: a84b4c76e66710\r\n\
        CSeq: 63104 OPTIONS\r\n\
        Content-Length: 0\r\n\r\n";

    fn invite_with_body(body: &str) -> String {
        format!(
            "INVITE sip:bob@example.com SIP/2.0\r\n\
             Via: SIP/2.0/TCP 192.0.2.1:5060;branch=z9hG4bK74bf9\r\n\
             To: <sip:bob@example.com>\r\n\
             From: <sip:alice@example.com>;tag=9fxced76sl\r\n\
             Call-ID: 3848276298220188511\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Type: application/sdp\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
    }

    #[test]
    fn frames_a_message_delivered_byte_by_byte() {
        let mut framer = StreamFramer::default();
        for b in OPTIONS.as_bytes() {
            assert!(matches!(framer.next(), Ok(None)));
            framer.push(&[*b]);
        }
        let frame = framer.next().unwrap().unwrap();
        assert!(matches!(frame, Frame::Message(m) if m.is_request()));
        assert!(matches!(framer.next(), Ok(None)));
        assert_eq!(framer.buffered(), 0);
    }

    #[test]
    fn frames_pipelined_messages_and_bodies() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nt=0 0\r\n";
        let invite = invite_with_body(sdp);
        let mut framer = StreamFramer::default();
        framer.push(invite.as_bytes());
        framer.push(OPTIONS.as_bytes());
        framer.push(invite.as_bytes());

        let one = framer.next().unwrap().unwrap();
        let Frame::Message(one) = one else { panic!() };
        assert_eq!(one.body().len(), sdp.len());
        let two = framer.next().unwrap().unwrap();
        let Frame::Message(two) = two else { panic!() };
        assert!(two.body().is_empty());
        let three = framer.next().unwrap().unwrap();
        assert!(matches!(three, Frame::Message(_)));
        assert!(matches!(framer.next(), Ok(None)));
    }

    #[test]
    fn keepalive_ping_pong_interleaved() {
        let mut framer = StreamFramer::default();
        framer.push(b"\r\n\r\n");
        framer.push(b"\r\n");
        framer.push(OPTIONS.as_bytes());
        assert!(matches!(framer.next(), Ok(Some(Frame::KeepAlivePing))));
        assert!(matches!(framer.next(), Ok(Some(Frame::KeepAlivePong))));
        assert!(matches!(framer.next(), Ok(Some(Frame::Message(_)))));
    }

    #[test]
    fn compact_and_spaced_content_length_forms() {
        let msg = OPTIONS.replace("Content-Length: 0", "l \t: 0");
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(framer.next(), Ok(Some(Frame::Message(_)))));
    }

    #[test]
    fn missing_content_length_is_fatal() {
        let msg = OPTIONS.replace("Content-Length: 0\r\n", "");
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(
            framer.next(),
            Err(FrameError::MissingContentLength)
        ));
    }

    #[test]
    fn invalid_and_conflicting_content_length_are_fatal() {
        let msg = OPTIONS.replace("Content-Length: 0", "Content-Length: -1");
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(
            framer.next(),
            Err(FrameError::InvalidContentLength)
        ));

        let msg = OPTIONS.replace(
            "Content-Length: 0",
            "Content-Length: 0\r\nContent-Length: 5",
        );
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(
            framer.next(),
            Err(FrameError::ConflictingContentLength)
        ));

        // Equal duplicates are tolerated.
        let msg = OPTIONS.replace(
            "Content-Length: 0",
            "Content-Length: 0\r\nContent-Length: 0",
        );
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(framer.next(), Ok(Some(Frame::Message(_)))));
    }

    #[test]
    fn content_length_lies_short_waits_for_more() {
        // Declared 100, only 10 bytes of body present: not an error, just
        // incomplete — the connection stalls until the peer sends the rest
        // (or the transport's idle timeout kills it).
        let msg =
            invite_with_body("0123456789").replace("Content-Length: 10", "Content-Length: 100");
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(framer.next(), Ok(None)));
    }

    #[test]
    fn oversize_header_and_body_rejected() {
        let mut framer = StreamFramer::new(FramerConfig {
            max_header_bytes: 128,
            max_body_bytes: 16,
        });
        // A header section that never ends.
        framer.push(&b"X".repeat(200));
        assert!(matches!(
            framer.next(),
            Err(FrameError::HeaderSectionTooLarge)
        ));

        let mut framer = StreamFramer::new(FramerConfig {
            max_header_bytes: 4096,
            max_body_bytes: 16,
        });
        framer.push(invite_with_body(&"x".repeat(64)).as_bytes());
        assert!(matches!(
            framer.next(),
            Err(FrameError::BodyTooLarge { declared: 64 })
        ));
    }

    #[test]
    fn folded_line_is_not_a_content_length_header() {
        // A folded continuation whose text looks like a Content-Length
        // header must not be mistaken for one.
        let msg = OPTIONS.replace(
            "Max-Forwards: 70\r\n",
            "Subject: multi\r\n Content-Length: 999\r\n",
        );
        let mut framer = StreamFramer::default();
        framer.push(msg.as_bytes());
        assert!(matches!(framer.next(), Ok(Some(Frame::Message(_)))));
    }

    #[test]
    fn broken_start_line_is_fatal() {
        let mut framer = StreamFramer::default();
        framer.push(b"NOT A SIP LINE AT ALL\r\nContent-Length: 0\r\n\r\n");
        assert!(matches!(framer.next(), Err(FrameError::Parse(_))));
    }
}
