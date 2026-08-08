//! Byte-exact round-trip tests over realistic SIP messages: for every
//! message, `parse(m).to_bytes() == m` as long as nothing was mutated.

use bytes::Bytes;
use sip_rs::{Method, SipMessage, StatusCode, Transport};

fn round_trip(raw: &'static [u8]) -> SipMessage {
    let msg = SipMessage::parse(Bytes::from_static(raw)).expect("message must parse");
    let encoded = msg.to_bytes();
    assert_eq!(
        std::str::from_utf8(&encoded).unwrap(),
        std::str::from_utf8(raw).unwrap(),
        "round-trip must be byte-exact"
    );
    msg
}

#[test]
fn rfc3261_invite_with_sdp() {
    let raw: &[u8] = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
Max-Forwards: 70\r\n\
To: Bob <sip:bob@biloxi.com>\r\n\
From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n\
CSeq: 314159 INVITE\r\n\
Contact: <sip:alice@pc33.atlanta.com>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 141\r\n\
\r\n\
v=0\r\n\
o=alice 2890844526 2890844526 IN IP4 pc33.atlanta.com\r\n\
s=-\r\n\
c=IN IP4 192.0.2.101\r\n\
t=0 0\r\n\
m=audio 49172 RTP/AVP 0\r\n\
a=rtpmap:0 PCMU/8000\r\n";

    let msg = round_trip(raw);
    let req = msg.request().unwrap();
    assert_eq!(req.method, Method::Invite);
    assert_eq!(req.uri.sip().unwrap().host().as_str(), "biloxi.com");
    let h = &req.headers;
    assert_eq!(h.via().unwrap().transport, Transport::Udp);
    assert_eq!(h.via().unwrap().params.branch(), Some("z9hG4bK776asdhds"));
    assert_eq!(h.max_forwards(), Some(70));
    assert_eq!(
        h.from().unwrap().tag.as_ref().unwrap().as_str(),
        "1928301774"
    );
    assert!(h.to().unwrap().tag.is_none());
    assert_eq!(
        h.call_id().unwrap().as_str(),
        "a84b4c76e66710@pc33.atlanta.com"
    );
    assert_eq!(h.cseq().unwrap().seq, 314159);
    assert_eq!(h.cseq().unwrap().method, Method::Invite);
    assert_eq!(h.content_length(), Some(141));
    assert!(h.content_type().unwrap().is("application", "sdp"));
    assert_eq!(req.body.len(), 141);
    assert_eq!(h.invalid().count(), 0);
}

#[test]
fn response_200_ok() {
    let raw: &[u8] = b"SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP server10.biloxi.com;branch=z9hG4bKnashds8;received=192.0.2.3\r\n\
Via: SIP/2.0/UDP bigbox3.site3.atlanta.com;branch=z9hG4bK77ef4c2312983.1;received=192.0.2.2\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds;received=192.0.2.1\r\n\
To: Bob <sip:bob@biloxi.com>;tag=a6c85cf\r\n\
From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n\
CSeq: 314159 INVITE\r\n\
Contact: <sip:bob@192.0.2.4>\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = round_trip(raw);
    let resp = msg.response().unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.reason.as_str(), "OK");
    assert_eq!(resp.headers.vias().count(), 3);
    assert_eq!(
        resp.headers.vias().nth(2).unwrap().sent_by.host.as_str(),
        "pc33.atlanta.com"
    );
    assert_eq!(
        resp.headers.to().unwrap().tag.as_ref().unwrap().as_str(),
        "a6c85cf"
    );
}

#[test]
fn register_with_compact_headers_and_star() {
    let raw: &[u8] = b"REGISTER sip:registrar.biloxi.com SIP/2.0\r\n\
v: SIP/2.0/UDP bobspc.biloxi.com:5060;branch=z9hG4bKnashds7\r\n\
Max-Forwards: 70\r\n\
t: Bob <sip:bob@biloxi.com>\r\n\
f: Bob <sip:bob@biloxi.com>;tag=456248\r\n\
i: 843817637684230@998sdasdh09\r\n\
CSeq: 1826 REGISTER\r\n\
m: *\r\n\
Expires: 0\r\n\
l: 0\r\n\
\r\n";

    let msg = round_trip(raw); // compact names must be preserved on re-encode
    let req = msg.request().unwrap();
    assert!(req.headers.contact().unwrap().is_star());
    assert_eq!(req.headers.expires(), Some(0));
    assert_eq!(req.headers.content_length(), Some(0));
    // compact and long forms resolve to the same typed headers
    assert!(req.headers.via().is_some());
    assert_eq!(
        req.headers.from().unwrap().tag.as_ref().unwrap().as_str(),
        "456248"
    );
}

#[test]
fn multiple_vias_on_one_line_and_folding() {
    let raw: &[u8] = b"BYE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP a.example.com;branch=z9hG4bK1, SIP/2.0/TCP b.example.com;branch=z9hG4bK2\r\n\
Subject: I know you're there,\r\n\
\x20pick up the phone\r\n\
To: <sip:bob@biloxi.com>;tag=x\r\n\
From: <sip:alice@atlanta.com>;tag=y\r\n\
Call-ID: 123@host\r\n\
CSeq: 2 BYE\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = round_trip(raw); // folded Subject must be reproduced verbatim
    let req = msg.request().unwrap();
    assert_eq!(req.headers.vias().count(), 2);
    assert_eq!(req.headers.via().unwrap().params.branch(), Some("z9hG4bK1"));
    assert_eq!(req.headers.vias().nth(1).unwrap().transport, Transport::Tcp);
}

#[test]
fn malformed_header_degrades_not_fails() {
    let raw: &[u8] = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
CSeq: not-a-number INVITE\r\n\
To: <sip:bob@biloxi.com>\r\n\
From: <sip:alice@atlanta.com>;tag=88\r\n\
Call-ID: xyz@host\r\n\
X-Custom-Thing: whatever ;; ][ content\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = round_trip(raw); // Invalid + Other headers still round-trip
    let req = msg.request().unwrap();
    assert!(
        req.headers.cseq().is_none(),
        "malformed CSeq must not be typed"
    );
    let invalid: Vec<_> = req.headers.invalid().collect();
    assert_eq!(invalid.len(), 1);
    assert!(invalid[0].name.is(sip_rs::StdHeaderName::CSeq));
    assert_eq!(invalid[0].raw.as_str(), "not-a-number INVITE");
}

#[test]
fn routes_and_record_routes() {
    let raw: &[u8] = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
Route: <sip:p1.example.com;lr>, <sip:p2.example.com;lr>\r\n\
Record-Route: <sip:p3.example.com;lr>\r\n\
Record-Route: <sip:p4.example.com;lr>\r\n\
To: <sip:bob@biloxi.com>\r\n\
From: <sip:alice@atlanta.com>;tag=88\r\n\
Call-ID: xyz@host\r\n\
CSeq: 1 INVITE\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = round_trip(raw);
    let req = msg.request().unwrap();
    let routes: Vec<_> = req.headers.routes().collect();
    assert_eq!(routes.len(), 2);
    assert!(routes.iter().all(|r| r.is_loose_router()));
    assert_eq!(req.headers.record_routes().count(), 2);
}

#[test]
fn no_content_length_datagram_body() {
    let raw: &[u8] = b"MESSAGE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK77\r\n\
To: <sip:bob@biloxi.com>\r\n\
From: <sip:alice@atlanta.com>;tag=49583\r\n\
Call-ID: asd88asd77a@1.2.3.4\r\n\
CSeq: 1 MESSAGE\r\n\
Content-Type: text/plain\r\n\
\r\n\
Watson, come here.";

    let msg = round_trip(raw);
    assert_eq!(msg.body().as_ref(), b"Watson, come here.");
}

#[test]
fn body_too_short_is_fatal_and_structured() {
    let raw = b"INVITE sip:b@x.com SIP/2.0\r\nContent-Length: 100\r\n\r\nshort";
    let err = SipMessage::parse(Bytes::from_static(raw)).unwrap_err();
    match err.kind {
        sip_rs::ParseErrorKind::BodyTooShort { expected, actual } => {
            assert_eq!(expected, 100);
            assert_eq!(actual, 5);
        }
        other => panic!("wrong error kind: {other:?}"),
    }
}

#[test]
fn mutation_switches_to_canonical_encoding() {
    let raw: &[u8] = b"OPTIONS sip:carol@chicago.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n\
Max-Forwards:   70\r\n\
To: <sip:carol@chicago.com>\r\n\
From: <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710\r\n\
CSeq: 63104 OPTIONS\r\n\
Content-Length: 0\r\n\
\r\n";

    let mut msg = SipMessage::parse(Bytes::from_static(raw)).unwrap();
    // untouched: weird spacing after Max-Forwards: is preserved
    let text = String::from_utf8(msg.to_bytes().to_vec()).unwrap();
    assert!(text.contains("Max-Forwards:   70\r\n"));

    // mutate Max-Forwards -> canonical form for that header only
    let mf = msg.headers_mut().get_mut::<sip_rs::MaxForwards>().unwrap();
    *mf = mf.decrement();
    let out = msg.to_bytes();
    let text = std::str::from_utf8(&out).unwrap();
    assert!(text.contains("Max-Forwards: 69\r\n"));
    // other headers still byte-exact
    assert!(text.contains("Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n"));
}

#[test]
fn leading_crlf_keepalive_ignored() {
    let raw = b"\r\n\r\nOPTIONS sip:c@chicago.com SIP/2.0\r\nCall-ID: x\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    let msg = SipMessage::parse(Bytes::from_static(raw)).unwrap();
    assert_eq!(msg.request().unwrap().method, Method::Options);
}

#[test]
fn register_auth_challenge_flow() {
    let challenge: &[u8] = b"SIP/2.0 401 Unauthorized\r\n\
Via: SIP/2.0/UDP bobspc.biloxi.com:5060;branch=z9hG4bKnashds7;received=192.0.2.4\r\n\
To: Bob <sip:bob@biloxi.com>;tag=2493k59kd\r\n\
From: Bob <sip:bob@biloxi.com>;tag=456248\r\n\
Call-ID: 843817637684230@998sdasdh09\r\n\
CSeq: 1826 REGISTER\r\n\
WWW-Authenticate: Digest realm=\"atlanta.com\", nonce=\"84a4cc6f3082121f32b42a2187831a9e\", opaque=\"\", stale=FALSE, algorithm=MD5\r\n\
Content-Length: 0\r\n\
\r\n";
    let msg = round_trip(challenge);
    let resp = msg.response().unwrap();
    let www = resp.headers.get::<sip_rs::WwwAuthenticate>().unwrap();
    let digest = www.digest().unwrap();
    assert_eq!(digest.realm.as_deref(), Some("atlanta.com"));
    assert_eq!(digest.stale, Some(false));

    let answer: &[u8] = b"REGISTER sip:registrar.biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP bobspc.biloxi.com:5060;branch=z9hG4bKnashd92\r\n\
To: Bob <sip:bob@biloxi.com>\r\n\
From: Bob <sip:bob@biloxi.com>;tag=ja743ks76zlflH\r\n\
Call-ID: 843817637684230@998sdasdh09\r\n\
CSeq: 1827 REGISTER\r\n\
Authorization: Digest username=\"bob\", realm=\"atlanta.com\", nonce=\"84a4cc6f3082121f32b42a2187831a9e\", opaque=\"\", uri=\"sip:registrar.biloxi.com\", response=\"dfe56131d1958046689d83306477ecc\"\r\n\
Content-Length: 0\r\n\
\r\n";
    let msg = round_trip(answer);
    let req = msg.request().unwrap();
    let auth = req.headers.get::<sip_rs::Authorization>().unwrap();
    assert_eq!(auth.digest().unwrap().username.as_deref(), Some("bob"));
    assert!(auth.digest().unwrap().missing_required().is_empty());
}

#[test]
fn refer_with_replaces_end_to_end() {
    let raw: &[u8] = b"REFER sip:bob@biloxi.example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bK2293940223\r\n\
To: <sip:bob@biloxi.example.com>;tag=7743\r\n\
From: <sip:alice@atlanta.example.com>;tag=31414\r\n\
Call-ID: 090459243588173445@atlanta.example.com\r\n\
CSeq: 2 REFER\r\n\
Max-Forwards: 70\r\n\
Refer-To: <sip:carol@cleveland.example.org?Replaces=12345601%40atlanta.example.com%3Bfrom-tag%3D314159%3Bto-tag%3D1234567>\r\n\
Referred-By: <sip:alice@atlanta.example.com>\r\n\
Refer-Sub: false\r\n\
Contact: <sip:alice@client.atlanta.example.com>\r\n\
Content-Length: 0\r\n\
\r\n";
    let msg = round_trip(raw);
    let req = msg.request().unwrap();
    assert_eq!(req.method, Method::Refer);
    let refer_to = req.headers.get::<sip_rs::ReferTo>().unwrap();
    let replaces = refer_to.replaces().unwrap().unwrap();
    assert_eq!(replaces.call_id.as_str(), "12345601@atlanta.example.com");
    assert_eq!(replaces.from_tag.as_str(), "314159");
    assert_eq!(replaces.to_tag.as_str(), "1234567");
    assert!(!req.headers.get::<sip_rs::ReferSub>().unwrap().value);
}

#[test]
fn wrong_sip_version_rejected() {
    let raw = b"INVITE sip:b@x.com SIP/7.0\r\n\r\n";
    let err = SipMessage::parse(Bytes::from_static(raw)).unwrap_err();
    assert_eq!(err.kind, sip_rs::ParseErrorKind::UnsupportedVersion);
}
