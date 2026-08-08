//! Property tests: `parse(encode(x)) == x` for generated values, and the
//! message parser never panics on mutated input.

use bytes::Bytes;
use proptest::prelude::*;
use sip_rs::{
    FromTo, Host, HostPort, NameAddr, Param, ParamValue, Params, Q, SipMessage, SipUri, Tag,
    Transport, UriParam, UriParams, UserInfo, Via, ViaParam,
};

fn host() -> impl Strategy<Value = Host> {
    prop_oneof![
        "[a-z][a-z0-9-]{0,6}(\\.[a-z][a-z0-9-]{0,4}){0,2}"
            .prop_map(|s| Host::new(&s).expect("generated hostname is valid")),
        any::<u32>().prop_map(|v| Host::from_ip(std::net::Ipv4Addr::from(v).into())),
        any::<u128>().prop_map(|v| Host::from_ip(std::net::Ipv6Addr::from(v).into())),
    ]
}

fn host_port() -> impl Strategy<Value = HostPort> {
    (host(), proptest::option::of(1u16..)).prop_map(|(host, port)| HostPort { host, port })
}

fn safe_token() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9][a-zA-Z0-9._~-]{0,8}".prop_map(|s| s)
}

fn uri_params() -> impl Strategy<Value = UriParams> {
    proptest::collection::vec(
        prop_oneof![
            prop_oneof![
                Just(Transport::Udp),
                Just(Transport::Tcp),
                Just(Transport::Tls),
                Just(Transport::Ws),
            ]
            .prop_map(UriParam::Transport),
            Just(UriParam::Lr),
            Just(UriParam::Ob),
            (1u8..255).prop_map(UriParam::Ttl),
            safe_token().prop_map(|t| UriParam::Other(
                format!("x-{t}").into(),
                None,
            )),
            (safe_token(), safe_token()).prop_map(|(n, v)| UriParam::Other(
                format!("x-{n}").into(),
                Some(v.into()),
            )),
        ],
        0..4,
    )
    .prop_map(UriParams::from_iter)
}

fn sip_uri() -> impl Strategy<Value = SipUri> {
    (
        any::<bool>(),
        proptest::option::of("[a-z0-9._~-]{1,8}"),
        host_port(),
        uri_params(),
        proptest::collection::vec(("[a-zA-Z0-9]{1,6}", "[a-zA-Z0-9]{0,8}"), 0..3),
    )
        .prop_map(|(secure, user, host_port, params, headers)| {
            let mut uri = SipUri {
                secure,
                user: user.map(|u| UserInfo::new(&u)),
                host_port,
                params,
                headers: Default::default(),
            };
            for (name, value) in headers {
                uri.headers.push_raw(name, value);
            }
            uri
        })
}

fn generic_params() -> impl Strategy<Value = Params> {
    proptest::collection::vec(
        prop_oneof![
            safe_token().prop_map(|n| Param::flag(format!("x-{n}"))),
            (safe_token(), safe_token())
                .prop_map(|(n, v)| Param::new(format!("x-{n}"), ParamValue::token(v))),
            (safe_token(), "[a-zA-Z0-9 .,;=@-]{0,12}")
                .prop_map(|(n, v)| Param::new(format!("x-{n}"), ParamValue::quoted(v))),
        ],
        0..4,
    )
    .prop_map(Params::from_iter)
}

fn via() -> impl Strategy<Value = Via> {
    (
        prop_oneof![
            Just(Transport::Udp),
            Just(Transport::Tcp),
            Just(Transport::Tls),
            Just(Transport::Sctp),
            Just(Transport::Wss),
        ],
        host_port(),
        proptest::collection::vec(
            prop_oneof![
                "z9hG4bK[a-zA-Z0-9.-]{1,10}".prop_map(|b| ViaParam::Branch(b.into())),
                proptest::option::of(1u16..).prop_map(ViaParam::Rport),
                (1u8..255).prop_map(ViaParam::Ttl),
                Just(ViaParam::Alias),
                any::<u32>().prop_map(|v| {
                    ViaParam::Received(
                        std::net::Ipv4Addr::from(v).to_string().into(),
                    )
                }),
                (safe_token(), safe_token()).prop_map(|(n, v)| ViaParam::Other(
                    format!("x-{n}").into(),
                    Some(ParamValue::token(v)),
                )),
            ],
            0..4,
        ),
    )
        .prop_map(|(transport, sent_by, params)| {
            let mut via = Via::new(transport, sent_by);
            for p in params {
                via.params.push(p);
            }
            via
        })
}

fn from_to() -> impl Strategy<Value = FromTo> {
    (
        proptest::option::of("[A-Za-z][A-Za-z0-9 .'-]{0,14}"),
        sip_uri(),
        proptest::option::of(safe_token()),
        generic_params(),
    )
        .prop_map(|(display, uri, tag, params)| {
            let mut addr = NameAddr::new(uri);
            if let Some(d) = display {
                addr = addr.with_display_name(d.trim());
            }
            FromTo { addr, tag: tag.map(Tag::from), params }
        })
}

proptest! {
    #[test]
    fn sip_uri_round_trips(uri in sip_uri()) {
        let text = uri.to_string();
        let parsed: SipUri = text.parse().expect("encoded URI must parse");
        prop_assert_eq!(parsed, uri, "{}", text);
    }

    #[test]
    fn via_round_trips(via in via()) {
        let text = via.to_string();
        let parsed: Via = text.parse().expect("encoded Via must parse");
        prop_assert_eq!(parsed, via, "{}", text);
    }

    #[test]
    fn from_to_round_trips(ft in from_to()) {
        let text = ft.to_string();
        let parsed: FromTo = text.parse().expect("encoded From/To must parse");
        prop_assert_eq!(parsed, ft, "{}", text);
    }

    #[test]
    fn params_round_trip(params in generic_params()) {
        let text = params.to_string();
        // parse back through a FromTo host carrier
        let carrier = format!("<sip:h.example>{text}");
        let parsed: FromTo = carrier.parse().expect("params must parse");
        prop_assert_eq!(parsed.params, params, "{}", text);
    }

    #[test]
    fn q_round_trips(milli in 0u16..=1000) {
        let q = Q::new(milli).unwrap();
        let parsed: Q = q.to_string().parse().unwrap();
        prop_assert_eq!(parsed, q);
    }

    /// Mutating a valid message arbitrarily must never panic the parser —
    /// only ever return Ok or Err.
    #[test]
    fn parser_never_panics_on_mutations(
        mutations in proptest::collection::vec((0usize..400, any::<u8>()), 0..12)
    ) {
        let mut raw = b"INVITE sip:bob@biloxi.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bK776asdhds\r\n\
Max-Forwards: 70\r\n\
To: Bob <sip:bob@biloxi.com>\r\n\
From: Alice <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710@pc33.atlanta.com\r\n\
CSeq: 314159 INVITE\r\n\
Contact: <sip:alice@pc33.atlanta.com>\r\n\
Content-Type: application/sdp\r\n\
Content-Length: 4\r\n\
\r\n\
v=0\n".to_vec();
        for (idx, byte) in mutations {
            let i = idx % raw.len();
            raw[i] = byte;
        }
        let _ = SipMessage::parse(Bytes::from(raw)); // must not panic
    }

    /// Whatever parses must re-encode byte-exactly (raw preservation).
    #[test]
    fn parsed_mutations_still_round_trip(
        mutations in proptest::collection::vec((0usize..300, 0x20u8..0x7f), 0..6)
    ) {
        let mut raw = b"OPTIONS sip:carol@chicago.com SIP/2.0\r\n\
Via: SIP/2.0/UDP pc33.atlanta.com;branch=z9hG4bKhjhs8ass877\r\n\
Max-Forwards: 70\r\n\
To: <sip:carol@chicago.com>\r\n\
From: <sip:alice@atlanta.com>;tag=1928301774\r\n\
Call-ID: a84b4c76e66710\r\n\
CSeq: 63104 OPTIONS\r\n\
X-Custom: some opaque value\r\n\
Content-Length: 0\r\n\
\r\n".to_vec();
        // mutate only header-section bytes after the start line, keeping
        // CR/LF framing intact
        let header_start = raw.iter().position(|&b| b == b'\n').unwrap() + 1;
        let framing_end = raw.len() - 2;
        for (idx, byte) in mutations {
            let i = header_start + idx % (framing_end - header_start);
            if raw[i] != b'\r' && raw[i] != b'\n' && raw[i] != b':' {
                raw[i] = byte;
            }
        }
        if let Ok(msg) = SipMessage::parse(Bytes::from(raw.clone())) {
            let reencoded = msg.to_bytes();
            prop_assert_eq!(
                reencoded.as_ref(),
                raw.as_slice(),
                "parsed message must re-encode byte-exactly"
            );
        }
    }
}
