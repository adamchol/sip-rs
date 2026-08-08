# sip-rs

Strongly-typed SIP message types, parsing and serialization for Rust — the
foundation layer for building SIP/VoIP applications.

This crate covers core **RFC 3261** plus the popular extension RFCs:
REFER (3515), SUBSCRIBE/NOTIFY events (6665), PRACK (3262), UPDATE (3311),
MESSAGE (3428), INFO (6086), PUBLISH (3903), Replaces (3891), Referred-By
(3892), Refer-Sub (4488), Join (3911), Target-Dialog (4538), Session-Timers
(4028), Path (3327), Service-Route (3608), Outbound (5626), GRUU (5627),
P-Asserted/Preferred-Identity (3325), Privacy (3323), Reason (3326),
History-Info (7044), Diversion (5806), caller preferences (3840/3841),
Answer-Mode (5373), STIR/SHAKEN Identity (8224), and more.

## Design

- **Every header is a real type.** `Via`, `CSeq`, `Contact`, `Refer-To`,
  `Session-Expires`, digest auth… each parses into a struct whose fields
  make the grammar self-evident — no RFC reading required to know what
  string goes where. Grammar-significant parameters are typed fields
  (`via.params.branch()`, `contact.expires()`, `refer_to.replaces()`);
  everything else stays available in ordered `Params`.
- **Zero-copy, no lifetimes.** Messages parse from `bytes::Bytes`; string
  fields are refcounted slices of the input buffer (`ByteStr`). Cloning is a
  refcount bump and messages move freely across async tasks.
- **Built for real-world traffic.** One malformed header never kills a
  message: known headers that fail their grammar degrade to
  `Header::Invalid` (raw value + typed error), unknown headers are kept as
  `Header::Other`. Only broken start lines and framing are fatal.
- **URI equivalence built in.** RFC 3261 §19.1.4 URI comparison
  (`uri.equivalent(&other)`, with `tel:` per RFC 3966) plus
  `SipUri::canonical_aor()` — a normalized, hashable-by-text key for
  registrar address-of-record lookups.
- **Byte-exact round-trips.** Headers you don't touch re-encode exactly as
  received — spelling (`v:` vs `Via:`), spacing, folding and all. Mutated or
  built headers encode canonically.
- **Hand-written recursive-descent parser.** No parser-framework
  dependencies; just `bytes` and `memchr`.

## Parsing

```rust
use bytes::Bytes;
use sip_rs::{Method, SipMessage};

let msg = SipMessage::parse(Bytes::from(raw_datagram))?;
let req = msg.request().unwrap();

assert_eq!(req.method, Method::Invite);
let branch = req.headers.via().unwrap().params.branch();
let from_tag = req.headers.from().unwrap().tag.as_ref();
let timer = req.headers.get::<sip_rs::SessionExpires>();
for damaged in req.headers.invalid() {
    eprintln!("tolerated bad header {}: {}", damaged.name, damaged.error);
}
```

## Building

```rust
use sip_rs::{FromTo, HostPort, Method, Request, Response, SipUri, StatusCode, Tag, Transport, Via};

let req = Request::builder(Method::Invite, "sip:bob@biloxi.com".parse::<sip_rs::Uri>()?)
    .via(Via::new(Transport::Udp, HostPort::try_from(("192.0.2.1", 5060))?)
        .with_branch("z9hG4bK-524287-1"))
    .from(FromTo::new("sip:alice@atlanta.com".parse::<SipUri>()?).with_tag(Tag::new("88")))
    .to(FromTo::new("sip:bob@biloxi.com".parse::<SipUri>()?))
    .call_id("a84b4c76e66710@pc33.atlanta.com")
    .cseq(314159, Method::Invite)
    .max_forwards(70)
    .body(sip_rs::MediaType::sdp(), sdp_bytes)
    .build();
assert!(req.validate().is_empty());

let resp = Response::builder(StatusCode::OK)
    .copied_from(&req)   // echoes Via/From/To/Call-ID/CSeq byte-exactly
    .build();
```

Attended transfer with an embedded `Replaces`:

```rust
use sip_rs::{ReferTo, Replaces};

let replaces = Replaces::new("12345601@atlanta.example.com", "314159", "1234567");
let refer_to = ReferTo::with_replaces("sip:carol@cleveland.example.org".parse()?, &replaces);
// …and back out on the receiving side:
let decoded = refer_to.replaces().unwrap()?;
```

## Testing

- Unit tests colocated with every header family.
- Byte-exact round-trip corpus over realistic messages (`tests/roundtrip.rs`).
- RFC 4475-style torture suite (`tests/torture_4475.rs`) and RFC 5118-style
  IPv6 suite (`tests/torture_5118.rs`).
- Property tests (`tests/prop.rs`): `parse(encode(x)) == x` for generated
  URIs/Via/From/params, parser panic-freedom, and re-encode stability under
  input mutation.
- Fuzz targets under `fuzz/` (`cargo +nightly fuzz run parse_message`).

## Scope

This crate is the message layer only: types, parsing, serialization.
Transports, transactions, and dialogs belong to higher layers built on top
of it. A `serde` feature and a streaming (TCP framing) helper are planned.

## License

MIT OR Apache-2.0
