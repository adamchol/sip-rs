//! IPv6 torture tests in the spirit of RFC 5118: correct bracketed
//! literals everywhere, port/reference ambiguities, and the invalid
//! unbracketed forms that must not slip through.

use bytes::Bytes;
use sip_rs::{SipMessage, Transport};

/// RFC 5118 §4.1-style: IPv6 literals in Request-URI, Via, From/To and
/// Contact all parse and round-trip.
#[test]
fn valid_ipv6_everywhere() {
    let raw: &[u8] = b"REGISTER sip:[2001:db8::10] SIP/2.0\r\n\
To: sip:user@[2001:db8::10]\r\n\
From: sip:user@[2001:db8::10];tag=81x2\r\n\
Via: SIP/2.0/UDP [2001:db8::9:1];branch=z9hG4bKas3-111\r\n\
Call-ID: SSG9559905523997077@hlau_4100\r\n\
Max-Forwards: 70\r\n\
Contact: \"Caller\" <sip:caller@[2001:db8::1]>\r\n\
CSeq: 98176 REGISTER\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = SipMessage::parse(Bytes::from_static(raw)).unwrap();
    let req = msg.request().unwrap();
    assert_eq!(req.headers.invalid().count(), 0);
    assert_eq!(req.uri.sip().unwrap().host().as_str(), "[2001:db8::10]");
    assert_eq!(
        req.headers.via().unwrap().sent_by.host.ip(),
        Some("2001:db8::9:1".parse().unwrap())
    );
    assert_eq!(msg.to_bytes().as_ref(), raw);
}

/// RFC 5118 §4.2-style: unbracketed IPv6 in Request-URI must be rejected.
#[test]
fn unbracketed_ipv6_request_uri_rejected() {
    let raw: &[u8] = b"REGISTER sip:2001:db8::10 SIP/2.0\r\n\
To: sip:user@example.com\r\n\
CSeq: 98176 REGISTER\r\n\
\r\n";
    assert!(SipMessage::parse(Bytes::from_static(raw)).is_err());
}

/// RFC 5118 §4.3-style: port vs reference ambiguity — the port belongs
/// outside the brackets.
#[test]
fn port_ambiguity_resolved_by_brackets() {
    // digits inside the brackets are part of the address...
    let uri: sip_rs::SipUri = "sip:user@[2001:db8::10:5070]".parse().unwrap();
    assert_eq!(uri.port(), None);
    assert_eq!(uri.host().ip(), Some("2001:db8::10:5070".parse().unwrap()));

    // ...and outside they are the port
    let uri: sip_rs::SipUri = "sip:user@[2001:db8::10]:5070".parse().unwrap();
    assert_eq!(uri.port(), Some(5070));
    assert_eq!(uri.host().ip(), Some("2001:db8::10".parse().unwrap()));
}

/// RFC 5118 §4.5-style: IPv6 in Via `received=` parameter.
#[test]
fn ipv6_received_param() {
    let via: sip_rs::Via =
        "SIP/2.0/UDP [2001:db8::9:1]:6050;branch=z9hG4bKas3;received=2001:db8::9:255"
            .parse()
            .unwrap();
    assert_eq!(via.sent_by.port, Some(6050));
    assert_eq!(
        via.params.received(),
        Some("2001:db8::9:255".parse().unwrap())
    );
}

/// RFC 5118 §4.7-style: IPv4-mapped IPv6 addresses.
#[test]
fn ipv4_mapped_ipv6() {
    let uri: sip_rs::SipUri = "sip:user@[::ffff:192.0.2.10]:19823".parse().unwrap();
    assert_eq!(uri.host().ip(), Some("::ffff:192.0.2.10".parse().unwrap()));
    assert_eq!(uri.port(), Some(19823));
    assert_eq!(uri.to_string(), "sip:user@[::ffff:192.0.2.10]:19823");
}

/// RFC 5118 §4.8-style: multiple `::` is invalid.
#[test]
fn double_colon_run_rejected() {
    assert!(
        "sip:user@[2001:db8:::192.0.2.1]"
            .parse::<sip_rs::SipUri>()
            .is_err()
    );
    assert!(
        "sip:user@[2001:db8::9::1]"
            .parse::<sip_rs::SipUri>()
            .is_err()
    );
}

/// SDP-carrying INVITE with IPv6 SDP body and IPv6 topmost Via over TCP.
#[test]
fn ipv6_invite_with_body() {
    let body = "v=0\r\no=assistant 971731711378798081 0 IN IP6 2001:db8::20\r\ns=Live video\r\nc=IN IP6 2001:db8::20\r\nt=0 0\r\nm=audio 6000 RTP/AVP 2\r\na=rtpmap:2 G726-32/8000\r\n";
    let msg = format!(
        "INVITE sip:user@[2001:db8::10] SIP/2.0\r\n\
To: sip:user@[2001:db8::10]\r\n\
From: sip:user@example.com;tag=81x2\r\n\
Via: SIP/2.0/TCP [2001:db8::20];branch=z9hG4bKas3-111\r\n\
Call-ID: SSG9559905523997077@hlau_4100\r\n\
Contact: \"Caller\" <sip:caller@[2001:db8::20]>\r\n\
Max-Forwards: 70\r\n\
CSeq: 8612 INVITE\r\n\
Content-Type: application/sdp\r\n\
Content-Length: {}\r\n\
\r\n{}",
        body.len(),
        body
    );

    let msg = SipMessage::parse(Bytes::from(msg.into_bytes())).unwrap();
    let req = msg.request().unwrap();
    assert_eq!(req.headers.invalid().count(), 0);
    assert_eq!(req.headers.via().unwrap().transport, Transport::Tcp);
    assert_eq!(req.body.len(), body.len());
}
