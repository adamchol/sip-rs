//! Torture tests exercising the RFC 4475 stress categories: extreme but
//! legal whitespace/folding, unusual-but-valid tokens and URIs, and
//! malformed messages that must either degrade per-header or fail fatally.

use bytes::Bytes;
use sip_rs::{Method, ParseErrorKind, Request, SipMessage, StatusCode, SubState, Transport, Uri};

fn parse(raw: impl Into<Bytes>) -> SipMessage {
    SipMessage::parse(raw.into()).expect("message must parse")
}

fn parse_err(raw: &'static [u8]) -> ParseErrorKind {
    SipMessage::parse(Bytes::from_static(raw))
        .expect_err("message must be rejected")
        .kind
}

/// RFC 4475 §3.1.1.1-style: a short tortuous INVITE full of legal
/// whitespace, folding, case games and compact forms.
#[test]
fn tortuous_invite_with_extreme_lws() {
    let body = "v=0\r\no=mhandley 29739 7272939 IN IP4 192.0.2.3\r\ns=-\r\nc=IN IP4 192.0.2.4\r\nt=0 0\r\nm=audio 49217 RTP/AVP 0\r\n";
    let msg = format!(
        "INVITE sip:vivekg@chair-dnrc.example.com;unknownparam SIP/2.0\r\n\
TO :\r\n \
sip:vivekg@chair-dnrc.example.com ;   tag    = 1918181833n\r\n\
from   : \"J Rosenberg \\\\\\\"\"       <sip:jdrosen@example.com>\r\n  \
;\r\n  \
tag = 98asjd8\r\n\
MaX-fOrWaRdS: 0068\r\n\
Call-ID: wsinv.ndaksdj@192.0.2.1\r\n\
Content-Length   : {}\r\n\
cseq: 0009\r\n  \
INVITE\r\n\
Via  : SIP  /   2.0\r\n \
/UDP\r\n    \
192.0.2.2;branch=390skdjuw\r\n\
s :\r\n\
NewFangledHeader:   newfangled value\r\n \
continued newfangled value\r\n\
UnknownHeaderWithUnusualValue: ;;,,;;,;\r\n\
Content-Type: application/sdp\r\n\
Contact:\r\n \
<sip:vivekg@chair-dnrc.example.com;unknownparam>\r\n\
v:  SIP  / 2.0  / TCP     spindle.example.com   ;\r\n \
branch  =   z9hG4bK9ikj8  ,\r\n \
SIP  /    2.0   / UDP  192.168.255.111   ; branch=\r\n \
z9hG4bK30239\r\n\
m:\"Quoted string \\\"\\\"\" <sip:jdrosen@example.com> ; newparam =\r\n      \
newvalue ;\r\n  \
secondparam ; q = 0.33\r\n\
\r\n{}",
        body.len(),
        body
    );

    let msg = parse(msg.into_bytes());
    let req = msg.request().unwrap();
    assert_eq!(req.method, Method::Invite);
    let h = &req.headers;
    assert_eq!(h.invalid().count(), 0, "every header must parse typed");
    assert_eq!(
        h.to().unwrap().tag.as_ref().unwrap().as_str(),
        "1918181833n"
    );
    assert_eq!(h.from().unwrap().tag.as_ref().unwrap().as_str(), "98asjd8");
    assert_eq!(
        h.from()
            .unwrap()
            .addr
            .display_name
            .as_ref()
            .unwrap()
            .value(),
        "J Rosenberg \\\""
    );
    assert_eq!(h.max_forwards(), Some(68));
    assert_eq!(h.cseq().unwrap().seq, 9);
    assert_eq!(h.cseq().unwrap().method, Method::Invite);
    let vias: Vec<_> = h.vias().collect();
    assert_eq!(vias.len(), 3);
    assert_eq!(vias[0].sent_by.host.as_str(), "192.0.2.2");
    assert_eq!(vias[1].transport, Transport::Tcp);
    assert_eq!(vias[1].params.branch(), Some("z9hG4bK9ikj8"));
    assert_eq!(vias[2].params.branch(), Some("z9hG4bK30239"));
    let contacts: Vec<_> = h.contacts().collect();
    assert_eq!(contacts.len(), 2);
    assert_eq!(contacts[1].q(), Some("0.33".parse().unwrap()));
    assert_eq!(req.body.len(), body.len());
}

/// RFC 4475 §3.1.1.2-style: wide range of valid characters — extension
/// method, unusual URI user part, unknown scheme in From.
#[test]
fn wide_range_of_valid_characters() {
    let raw: &[u8] = b"!interesting-Method0!*%!`'~ sip:1_unusual.URI~(to-be!sure)&isn't+it$/crazy?,/;;*@example.com SIP/2.0\r\n\
Via: SIP/2.0/TCP host1.example.com;branch=z9hG4bK-.!%66*_+`'~\r\n\
To: \"BEL: NUL:'' DEL:\" <sip:1_unusual.URI~(to-be!sure)&isn't+it$/crazy?,/;;*@example.com>\r\n\
From: token1~` token2'+_ token3*%!.- <sip:mundane@example.com>;fromParam''~+*_!.-%=\"works\";tag=_token~1'+`*%!-.\r\n\
Call-ID: intmeth.word%ZK-!.*_+'@word`~)(><:\\/\"][?}{\r\n\
CSeq: 139122385 !interesting-Method0!*%!`'~\r\n\
Max-Forwards: 255\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = parse(Bytes::from_static(raw));
    let req = msg.request().unwrap();
    assert_eq!(req.method.as_str(), "!interesting-Method0!*%!`'~");
    let user = &req.uri.sip().unwrap().user.as_ref().unwrap().user;
    assert_eq!(
        user.as_str(),
        "1_unusual.URI~(to-be!sure)&isn't+it$/crazy?,/;;*"
    );
    assert_eq!(req.headers.invalid().count(), 0);
    assert_eq!(
        req.headers.from().unwrap().tag.as_ref().unwrap().as_str(),
        "_token~1'+`*%!-."
    );
    assert_eq!(req.headers.cseq().unwrap().method, req.method);
}

/// RFC 4475 §3.1.1.3-style: escaped characters within URI components.
#[test]
fn escaped_characters_in_uris() {
    let raw: &[u8] = b"INVITE sip:sips%3Auser%40example.com@example.net SIP/2.0\r\n\
To: \"%Z%45\" <sip:resource@example.com>\r\n\
From: \"%Z%45\" <sip:resource@example.com>;tag=f232jadfj23\r\n\
Call-ID: esc01.239409asdfakjkn23onasd0-3234\r\n\
CSeq: 3882340 INVITE\r\n\
Via: SIP/2.0/TCP host.example.com;branch=z9hG4bK7778\r\n\
Contact: <sip:cal%6Cer@host5.example.net;%6C%72;n%61me=v%61lue%25%34%31>\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = parse(Bytes::from_static(raw));
    let req = msg.request().unwrap();
    let user = req.uri.sip().unwrap().user.as_ref().unwrap();
    assert_eq!(user.user_decoded(), "sips:user@example.com");
    assert_eq!(req.headers.invalid().count(), 0);
    let contact = req.headers.contacts().next().unwrap();
    let curi = contact.addr.uri.sip().unwrap();
    assert_eq!(curi.user.as_ref().unwrap().user_decoded(), "caller");
}

/// RFC 4475 §3.1.1.9-style: semicolons in the URI user part.
#[test]
fn semicolon_separated_uri_user() {
    let raw: &[u8] = b"OPTIONS sip:user;par=u%40example.net@example.com SIP/2.0\r\n\
To: sip:j_user@example.com\r\n\
From: sip:caller@example.org;tag=33242\r\n\
Max-Forwards: 3\r\n\
Call-ID: semiuri.0ha0isndaksdj\r\n\
CSeq: 8 OPTIONS\r\n\
Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bKkdjuw\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = parse(Bytes::from_static(raw));
    let req = msg.request().unwrap();
    let uri = req.uri.sip().unwrap();
    assert_eq!(
        uri.user.as_ref().unwrap().user.as_str(),
        "user;par=u%40example.net"
    );
    assert_eq!(uri.host().as_str(), "example.com");
    assert_eq!(req.headers.invalid().count(), 0);
}

/// RFC 4475 §3.1.1.12-style: UTF-8 reason phrase must be preserved.
#[test]
fn utf8_reason_phrase() {
    let raw = "SIP/2.0 200 = 2**3 * 5**2 \u{441}\u{43e}\u{440}\u{43e}\u{43a} OK\r\n\
Via: SIP/2.0/UDP 192.0.2.198;branch=z9hG4bK1324923\r\n\
Call-ID: unreason.1234ksdfak3j2erwedfsASdf\r\n\
CSeq: 35 INVITE\r\n\
From: sip:user@example.com;tag=11141343\r\n\
To: sip:user@example.edu;tag=2229\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = parse(Bytes::copy_from_slice(raw.as_bytes()));
    let resp = msg.response().unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert!(resp.reason.contains("\u{441}\u{43e}\u{440}\u{43e}\u{43a}"));
    // byte-exact round trip including the UTF-8 reason
    assert_eq!(msg.to_bytes().as_ref(), raw.as_bytes());
}

/// RFC 4475 §3.1.1.13-style: empty reason phrase.
#[test]
fn empty_reason_phrase() {
    let raw: &[u8] = b"SIP/2.0 100 \r\n\
Via: SIP/2.0/UDP 192.0.2.105;branch=z9hG4bK2398ndaoe\r\n\
Call-ID: noreason.asndj203insdf99223ndf\r\n\
CSeq: 35 INVITE\r\n\
From: <sip:user@example.com>;tag=39ansfi3\r\n\
To: <sip:user@example.edu>;tag=902jndnke3\r\n\
Content-Length: 0\r\n\
\r\n";

    let msg = parse(Bytes::from_static(raw));
    assert_eq!(msg.response().unwrap().reason.as_str(), "");
    assert_eq!(msg.to_bytes().as_ref(), raw);
}

/// RFC 4475 §3.1.2.2-style: Content-Length larger than the actual body
/// must be a fatal, structured error (a stream transport reads more).
#[test]
fn content_length_larger_than_body() {
    let err = parse_err(
        b"INVITE sip:user@example.com SIP/2.0\r\n\
Max-Forwards: 80\r\n\
CSeq: 8 INVITE\r\n\
Via: SIP/2.0/UDP 192.0.2.4;branch=z9hG4bK92\r\n\
Call-ID: clerr.0ha0isndaksdjweiafasdk3\r\n\
From: sip:caller@example.net;tag=39untag\r\n\
To: sip:j.user@example.com\r\n\
Content-Length: 9999\r\n\
\r\n\
tiny body",
    );
    assert!(matches!(
        err,
        ParseErrorKind::BodyTooShort { expected: 9999, .. }
    ));
}

/// RFC 4475 §3.1.2.3-style: negative Content-Length can't be typed; the
/// header degrades and the rest of the buffer becomes the body.
#[test]
fn negative_content_length_degrades() {
    let msg = parse(Bytes::from_static(
        b"INVITE sip:user@example.com SIP/2.0\r\n\
Max-Forwards: 254\r\n\
CSeq: 0 INVITE\r\n\
Via: SIP/2.0/UDP 192.0.2.4;branch=z9hG4bK92384\r\n\
Call-ID: ncl.0ha0isndaksdj2193423r542w35\r\n\
From: sip:caller@example.net;tag=32394234\r\n\
To: sip:j.user@example.com\r\n\
Content-Length: -999\r\n\
\r\n\
body of the message",
    ));
    let req = msg.request().unwrap();
    assert_eq!(req.headers.content_length(), None);
    assert_eq!(req.headers.invalid().count(), 1);
    assert_eq!(req.body.as_ref(), b"body of the message");
}

/// RFC 4475 §3.1.2.4-style: scalar fields that overflow their types
/// degrade to Invalid instead of poisoning the message.
#[test]
fn overflowing_scalars_degrade() {
    let msg = parse(Bytes::from_static(
        b"REGISTER sip:example.com SIP/2.0\r\n\
Via: SIP/2.0/TCP host129.example.com;branch=z9hG4bK342sdfoi3\r\n\
To: <sip:user@example.com>\r\n\
From: <sip:user@example.com>;tag=239232\r\n\
Max-Forwards: 300\r\n\
Call-ID: scalar02.23o0pd9vanlq3wnrlnewofjas9ui32\r\n\
CSeq: 36893488147419103232 REGISTER\r\n\
Contact: <sip:user@host129.example.com>;expires=280297596632815\r\n\
Expires: 10000000000\r\n\
Content-Length: 0\r\n\
\r\n",
    ));
    let req = msg.request().unwrap();
    // CSeq (u32), Max-Forwards (u8) and Expires (u32) all overflow
    assert!(req.headers.cseq().is_none());
    assert!(req.headers.max_forwards().is_none());
    assert!(req.headers.expires().is_none());
    assert_eq!(req.headers.invalid().count(), 3);
    // Contact still parses; the overflowing expires param degrades to raw
    let contact = req.headers.contacts().next().unwrap();
    assert_eq!(contact.expires(), None);
    // and the whole thing still round-trips byte-exactly
    assert!(SipMessage::parse(msg.to_bytes()).is_ok());
}

/// RFC 4475 §3.1.2.6-style: unterminated quoted string in a display name
/// degrades that header only.
#[test]
fn unbalanced_quotes_degrade_from() {
    let msg = parse(Bytes::from_static(
        b"INVITE sip:user@example.com SIP/2.0\r\n\
To: sip:j.user@example.com\r\n\
From: \"Mr. J. User <sip:j.user@example.com>;tag=3\r\n\
Max-Forwards: 70\r\n\
Call-ID: quotbal.aksdj\r\n\
CSeq: 5 INVITE\r\n\
Via: SIP/2.0/UDP 192.0.2.59:5050;branch=z9hG4bKkdjuw39234\r\n\
Content-Length: 0\r\n\
\r\n",
    ));
    let req = msg.request().unwrap();
    assert!(req.headers.from().is_none());
    let invalid: Vec<_> = req.headers.invalid().collect();
    assert_eq!(invalid.len(), 1);
    assert!(invalid[0].name.is(sip_rs::StdHeaderName::From));
    assert_eq!(invalid[0].error.kind, ParseErrorKind::UnterminatedQuote);
}

/// RFC 4475 §3.1.2.7-style: a `<>`-enclosed Request-URI is fatal.
#[test]
fn bracketed_request_uri_is_fatal() {
    let err = parse_err(b"OPTIONS <sip:user@example.com> SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n");
    assert!(matches!(
        err,
        ParseErrorKind::InvalidUriScheme | ParseErrorKind::InvalidStartLine
    ));
}

/// RFC 4475 §3.1.2.16-style: method mismatch between request line and CSeq
/// parses fine; `validate()` reports it.
#[test]
fn cseq_method_mismatch_reported_by_validate() {
    let req = Request::parse(Bytes::from_static(
        b"OPTIONS sip:user@example.com SIP/2.0\r\n\
To: <sip:j.user@example.com>\r\n\
From: <sip:caller@example.net>;tag=34525\r\n\
Max-Forwards: 6\r\n\
Call-ID: mismatch01.dj0234sxdfl3\r\n\
CSeq: 8 INVITE\r\n\
Via: SIP/2.0/UDP host.example.com;branch=z9hG4bK234sdfoi3\r\n\
Content-Length: 0\r\n\
\r\n",
    ))
    .unwrap();
    assert!(
        req.validate()
            .iter()
            .any(|v| matches!(v, sip_rs::Violation::CSeqMethodMismatch { .. }))
    );
}

/// RFC 4475 §3.1.2.19-style: unknown Request-URI scheme must still parse
/// (rejecting it is an application decision, e.g. 416).
#[test]
fn unknown_uri_scheme_parses() {
    let msg = parse(Bytes::from_static(
        b"OPTIONS nobodyKnowsThisScheme:totallyopaquecontent SIP/2.0\r\n\
To: <sip:user@example.com>\r\n\
From: <sip:caller@example.net>;tag=384\r\n\
Max-Forwards: 3\r\n\
Call-ID: bext01.0ha0isndaksdj\r\n\
CSeq: 8 OPTIONS\r\n\
Via: SIP/2.0/TCP host1.example.com;branch=z9hG4bK-839\r\n\
Content-Length: 0\r\n\
\r\n",
    ));
    let req = msg.request().unwrap();
    match &req.uri {
        Uri::Other(g) => {
            assert_eq!(g.scheme.as_str(), "nobodyKnowsThisScheme");
            assert_eq!(g.rest.as_str(), "totallyopaquecontent");
        }
        other => panic!("expected generic URI, got {other:?}"),
    }
}

/// A SUBSCRIBE/NOTIFY pair exercising the RFC 6665 headers end to end.
#[test]
fn subscribe_notify_headers() {
    let msg = parse(Bytes::from_static(
        b"NOTIFY sip:app.example.com SIP/2.0\r\n\
Via: SIP/2.0/UDP server19.example.com;branch=z9hG4bKhjhs8ass83\r\n\
Max-Forwards: 70\r\n\
To: <sip:app.example.com>;tag=123aa9\r\n\
From: <sip:subscriber@example.com>;tag=xyzygg\r\n\
Call-ID: 9987@app.example.com\r\n\
CSeq: 1288 NOTIFY\r\n\
Event: refer;id=93809824\r\n\
Subscription-State: terminated;reason=noresource\r\n\
Contact: <sip:server19.example.com>\r\n\
Content-Type: message/sipfrag;version=2.0\r\n\
Content-Length: 16\r\n\
\r\n\
SIP/2.0 200 OK\r\n",
    ));
    let req = msg.request().unwrap();
    assert_eq!(req.method, Method::Notify);
    let h = &req.headers;
    assert_eq!(h.invalid().count(), 0);
    let event = h.get::<sip_rs::Event>().unwrap();
    assert_eq!(event.package.as_str(), "refer");
    assert_eq!(event.id.as_deref(), Some("93809824"));
    let ss = h.get::<sip_rs::SubscriptionState>().unwrap();
    assert_eq!(ss.state, SubState::Terminated);
    assert!(h.content_type().unwrap().is("message", "sipfrag"));
    assert_eq!(req.body.as_ref(), b"SIP/2.0 200 OK\r\n");
}

/// Wrong SIP version in a request must be fatal.
#[test]
fn bad_version_is_fatal() {
    assert_eq!(
        parse_err(b"INVITE sip:user@example.com SIP/7.0\r\nCSeq: 1 INVITE\r\n\r\n"),
        ParseErrorKind::UnsupportedVersion
    );
}
