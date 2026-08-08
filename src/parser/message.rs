//! Message-level parsing: start line, header section (with folding), body
//! framing.

use crate::error::{HeaderParseError, ParseError, ParseErrorKind};
use crate::headers::{ContentLength, Header, HeaderName, Headers, InvalidHeader, parse_or_degrade};
use crate::msg::{Request, Response, SipMessage};
use crate::parser::{self, Scanner};
use crate::uri::Uri;
use crate::version::Version;
use crate::{ByteStr, Method, StatusCode};
use bytes::Bytes;

pub(crate) fn parse_message(buf: Bytes) -> Result<SipMessage, ParseError> {
    let bytes: &[u8] = &buf;
    let mut pos = 0usize;

    // Ignore CRLF noise before the start line (stream keep-alives).
    while matches!(bytes.get(pos), Some(b'\r') | Some(b'\n')) {
        pos += 1;
    }

    // ---- start line ----
    let (line_start, line_end, mut pos) = take_line(bytes, pos)?;
    let line = buf.slice(line_start..line_end);
    let is_response = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"SIP/");
    let start_line = if is_response {
        StartLine::Response(parse_status_line(&line).map_err(|e| e.offset_by(line_start))?)
    } else {
        StartLine::Request(parse_request_line(&line).map_err(|e| e.offset_by(line_start))?)
    };

    // ---- header section ----
    let mut headers = Headers::new();
    loop {
        match bytes.get(pos) {
            // blank line: end of headers
            Some(b'\r') if bytes.get(pos + 1) == Some(&b'\n') => {
                pos += 2;
                break;
            }
            Some(b'\n') => {
                pos += 1;
                break;
            }
            // lenient: end of buffer also ends the header section
            None => break,
            Some(_) => {}
        }

        // header name
        let name_start = pos;
        while bytes.get(pos).is_some_and(|&b| parser::is_token_char(b)) {
            pos += 1;
        }
        if pos == name_start {
            return Err(ParseError::new(ParseErrorKind::InvalidHeaderName, pos));
        }
        let name_bytes = ByteStr::slice_of(&buf, name_start..pos).expect("token chars are ascii");
        // RFC 4475: whitespace before the colon must be tolerated (and
        // preserved for byte-exact round-trips)
        let ws_start = pos;
        while matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
            pos += 1;
        }
        let pre_colon_ws =
            (pos > ws_start).then(|| ByteStr::slice_of(&buf, ws_start..pos).expect("ws is ascii"));
        if bytes.get(pos) != Some(&b':') {
            return Err(ParseError::new(ParseErrorKind::MissingColon, pos));
        }
        pos += 1;

        // value extent, following folded continuation lines
        let value_start = pos;
        let mut folded = false;
        let mut content_end;
        loop {
            let (_, line_content_end, next) = take_line(bytes, pos)?;
            content_end = line_content_end;
            pos = next;
            if matches!(bytes.get(pos), Some(b' ') | Some(b'\t')) {
                folded = true;
            } else {
                break;
            }
        }

        let (raw, value) = extract_value(&buf, value_start, content_end, folded);
        let name = HeaderName::from_wire(name_bytes);
        match value {
            Ok(value) => {
                let header = parse_or_degrade(&name, &value);
                headers.push_parsed(name, pre_colon_ws, raw, header);
            }
            Err(lossy) => {
                // value was not UTF-8: keep a lossy copy, degrade to
                // Invalid (known name) or Other (unknown)
                let header = match name.as_std() {
                    Some(_) => Header::Invalid(InvalidHeader {
                        name: name.clone(),
                        raw: lossy.clone(),
                        error: HeaderParseError {
                            kind: ParseErrorKind::Utf8,
                            offset: 0,
                        },
                    }),
                    None => Header::Other(name.clone(), lossy.clone()),
                };
                headers.push_parsed(name, pre_colon_ws, lossy, header);
            }
        }
    }

    // ---- body framing ----
    let body = match headers.get::<ContentLength>() {
        Some(cl) => {
            let expected = usize::try_from(cl.0)
                .map_err(|_| ParseError::new(ParseErrorKind::IntegerOverflow, pos))?;
            let available = bytes.len() - pos;
            if expected > available {
                return Err(ParseError::new(
                    ParseErrorKind::BodyTooShort {
                        expected,
                        actual: available,
                    },
                    pos,
                ));
            }
            buf.slice(pos..pos + expected)
        }
        // no (valid) Content-Length: datagram semantics, body is the rest
        None => buf.slice(pos..),
    };

    Ok(match start_line {
        StartLine::Request((method, uri, version)) => SipMessage::Request(Request {
            method,
            uri,
            version,
            headers,
            body,
        }),
        StartLine::Response((version, status, reason)) => SipMessage::Response(Response {
            version,
            status,
            reason,
            headers,
            body,
        }),
    })
}

enum StartLine {
    Request((Method, Uri, Version)),
    Response((Version, StatusCode, ByteStr)),
}

/// Returns `(start, content_end, next_line_start)` for the line at `pos`.
/// `content_end` excludes the line terminator (CRLF or lone LF).
fn take_line(bytes: &[u8], pos: usize) -> Result<(usize, usize, usize), ParseError> {
    match memchr::memchr(b'\n', &bytes[pos..]) {
        Some(rel) => {
            let nl = pos + rel;
            let content_end = if nl > pos && bytes[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            };
            Ok((pos, content_end, nl + 1))
        }
        // lenient: last line may lack a terminator
        None if pos < bytes.len() => Ok((pos, bytes.len(), bytes.len())),
        None => Err(ParseError::new(ParseErrorKind::UnexpectedEof, pos)),
    }
}

/// Builds the stored raw value and the trimmed/unfolded typed value.
/// Returns `Err(lossy)` when the value is not valid UTF-8.
fn extract_value(
    buf: &Bytes,
    start: usize,
    end: usize,
    folded: bool,
) -> (ByteStr, Result<ByteStr, ByteStr>) {
    match ByteStr::slice_of(buf, start..end) {
        Ok(raw) => {
            let value = if folded {
                let joined = raw
                    .lines()
                    .map(|l| l.trim_matches([' ', '\t']))
                    .filter(|l| !l.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                ByteStr::from(joined)
            } else {
                // trim WS off the zero-copy slice
                let s = raw.as_str();
                let t_start = s.len() - s.trim_start_matches([' ', '\t']).len();
                let t_end = s.trim_end_matches([' ', '\t']).len();
                raw.subslice(t_start..t_end.max(t_start))
            };
            (raw.clone(), Ok(value))
        }
        Err(_) => {
            let lossy = ByteStr::from(String::from_utf8_lossy(&buf[start..end]).into_owned());
            (lossy.clone(), Err(lossy))
        }
    }
}

fn parse_request_line(line: &Bytes) -> Result<(Method, Uri, Version), ParseError> {
    let mut s = Scanner::new(line);
    let method = Method::from_token(
        s.take_token()
            .map_err(|e| ParseError::new(ParseErrorKind::InvalidStartLine, e.offset))?,
    );
    s.skip_ws();
    let uri = Uri::parse(&mut s, true)?;
    s.skip_ws();
    let version = take_version(&mut s)?;
    s.skip_ws();
    if !s.is_eof() {
        return Err(s.err(ParseErrorKind::InvalidStartLine));
    }
    Ok((method, uri, version))
}

fn parse_status_line(line: &Bytes) -> Result<(Version, StatusCode, ByteStr), ParseError> {
    let mut s = Scanner::new(line);
    let version = take_version(&mut s)?;
    s.skip_ws();
    let code_start = s.pos();
    let code = s.parse_u16()?;
    let status = StatusCode::new(code)
        .map_err(|_| ParseError::new(ParseErrorKind::InvalidStartLine, code_start))?;
    // single SP, then the reason phrase verbatim (may be empty, may be UTF-8)
    s.eat(b' ');
    let reason_start = s.pos();
    while s.bump().is_some() {}
    let reason = s.slice(reason_start).unwrap_or_else(|_| {
        ByteStr::from(String::from_utf8_lossy(&line[reason_start..]).into_owned())
    });
    Ok((version, status, reason))
}

fn take_version(s: &mut Scanner) -> Result<Version, ParseError> {
    let start = s.pos();
    let token = s.take_while(|b| b != b' ' && b != b'\t');
    if token.len() >= 4 && token.as_bytes()[..4].eq_ignore_ascii_case(b"SIP/") {
        Version::from_wire(token)
            .ok_or_else(|| ParseError::new(ParseErrorKind::UnsupportedVersion, start))
    } else {
        Err(ParseError::new(ParseErrorKind::InvalidStartLine, start))
    }
}

impl ParseError {
    fn offset_by(mut self, base: usize) -> ParseError {
        self.offset += base;
        self
    }
}
