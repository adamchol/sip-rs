# sip-rs Architecture

`sip-rs` is a strongly-typed, tolerant, byte-exact library for SIP messages
(RFC 3261 and its ecosystem): parsing, serialization, and typed access to the
whole message — start line, headers, URIs, parameters, and body. It is the
foundation layer of a VoIP stack whose other members are `sdp-rs` (session
descriptions), `rtp-rs` (the media plane), and `larynx` (transactions,
dialogs, and the runtime). This library is the message layer *only* — it has no
transactions, no dialogs, no transport, no I/O.

This document explains the design and the reasoning behind every significant
decision, grounded in the code.

The library's promise is the same as the rest of the stack: the types are the
documentation. If a header, parameter, or URI component has a fixed vocabulary
it is an enum; if it has structure it is a struct with named fields; and a user
should rarely need to reach for the raw string form or open the RFC. That
promise, together with three cross-cutting invariants — **zero-copy**,
**tolerance**, and **byte-exact round-tripping** — accounts for almost every
choice below.

---

## 1. Scope

The crate owns turning bytes into a typed `SipMessage` and back, and nothing
else. Its own docs state the boundary directly: "the message layer only: types,
parsing, serialization. Transports, transactions, and dialogs belong to higher
layers built on top of it."

Several sub-scopes are deliberately narrow, and in each case the narrowing is
principled rather than incidental:

- **Multipart bodies are not parsed.** `multipart/mixed` is a recognized
  `MediaType`, but the body is opaque `Bytes` — no boundary splitting. A message
  is a header section plus one opaque body.
- **`message/sipfrag` (RFC 3420) parses only its leading status line;** the rest
  is handed back verbatim, because the common use (REFER-implicit-subscription
  NOTIFY bodies) only needs the status.
- **`tel:` URIs are modeled minimally** and their equivalence covers only the
  basic RFC 3966 rules.
- **Non-`sip`/`tel` URIs are opaque** (`scheme` + verbatim remainder), because
  an unknown Request-URI scheme is an application-level decision (respond 416),
  not a parse error.
- **Only `SIP/2.0` is accepted;** any other version is rejected rather than
  modeled.

Everything outside these lines is the job of a higher layer.

---

## 2. The three invariants

Everything in the library serves one of three properties, and the interesting
design decisions are all about making the three co-exist.

### 2.1 Zero-copy, no lifetimes

Parsing is zero-copy: a parsed message's string-shaped fields are refcounted
slices of the original input buffer, never copies. This is realized by two
types working together — `ByteStr` (a UTF-8-validated newtype over
`bytes::Bytes`) for text and `Bytes` for the body — and by a `Scanner` that
yields `ByteStr`s sliced directly out of the input.

Crucially, because `ByteStr` owns its data by refcount rather than borrowing it,
**the public API has no lifetimes**. A parsed `SipMessage` owns everything it
refers to (via refcounts) and can be moved across async tasks, stored in a map,
or held indefinitely without lifetime plumbing. This is the same decision
`sdp-rs` makes with the same `ByteStr` type; the whole stack shares this shape.

### 2.2 Tolerance via graceful degradation

Real SIP traffic is not clean, and the library is built to survive it. The
governing rule: **a single malformed or unknown header must never fail the whole
message.** This is realized through two escape-hatch variants on the `Header`
enum — `Other` (an unknown header name, value kept verbatim) and `Invalid` (a
*known* header whose value failed its typed grammar, kept raw with the parse
error attached) — and mirrored at the URI-parameter and Via-parameter level,
where a known parameter with an off-grammar value degrades to an `Other` variant
that preserves the raw text.

The consequence is that a message with a broken `CSeq` and an unknown
`X-Custom-Thing` header still parses successfully: the typed `cseq()` accessor
returns `None`, the damaged header shows up in `invalid()`, the unknown one is
preserved, and the whole thing round-trips byte-for-byte. What remains *fatal* is
structural — a broken start line, a header line with no colon, a Content-Length
that overflows `usize` or exceeds the buffer — because those prevent framing the
message at all (§8).

### 2.3 Byte-exact round-tripping

A message that is parsed and re-serialized without modification produces the
*exact same bytes*: same header order, same header-name spelling (compact `v:`
stays `v:`), same whitespace before a colon, same folded continuation lines,
same quoted-vs-token parameter forms, same empty or UTF-8 reason phrase, down to
a missing final terminator. This matters because SIP messages are forwarded by
proxies and B2BUAs that must not perturb what they don't understand, and because
authentication and matching sometimes depend on exact bytes.

The mechanism is the central data-structure decision, described next.

---

## 3. The message and header model

### 3.1 `SipMessage`, `Request`, `Response`

`SipMessage` is an enum of `Request` and `Response`. Both are plain structs with
**public fields** — `Request` is method, URI, version, headers, body; `Response`
is version, status, reason, headers, body. Public fields are a deliberate
ergonomic choice: a caller can read or replace any part directly, and the
builders (§3.4) are conveniences layered on top, not gatekeepers.

Two small encoding decisions preserve wire fidelity: the SIP version is emitted
from its *preserved wire text* (a received lowercase `sip/2.0` re-emits
lowercase), and the space before a response's reason phrase is unconditional, so
the RFC 4475 empty-reason case (`SIP/2.0 100 ` then CRLF) round-trips exactly.

### 3.2 The header collection — the central design decision

`Headers` is an ordered `Vec` of entries, one entry per **header line**, in
strict wire order. Each entry holds *both* representations of the line: the
header name (with its wire spelling preserved), the exact raw value bytes
(including leading whitespace and any folded line breaks), and the typed
`Header` value. This mirrors `sdp-rs`'s ordered line list exactly, and it is the
same idea: keep both the raw bytes and the typed form so you can be typed,
tolerant, and byte-exact simultaneously.

The raw value is the sentinel for "parsed and untouched." Serialization then has
a simple rule: **an untouched entry re-emits its raw bytes verbatim (name,
preserved pre-colon whitespace, raw value); a touched or freshly-built entry
encodes canonically** (`Name: value`). Reading a header touches nothing; a
typed mutation (`get_mut`, `set`) drops that one entry's raw bytes, flipping
just that line to canonical encoding while every other line stays byte-identical.

This is why round-tripping and typed mutation coexist: you can rewrite one
header's value and the message re-encodes with exactly that line changed and
nothing else disturbed. A design that parsed into a struct of typed fields would
lose the raw spelling of everything on the first parse; a design that kept only
raw bytes would not be typed. Keeping both, per line, is what buys all three
invariants at once.

Ordering is a guarantee, not an accident, because Via/Route/Record-Route
semantics depend on it. Multi-value headers (several Vias on one comma-separated
line) are kept as a single entry holding a `Vec` of values, so a comma-joined
line stays one line on re-encode rather than being re-split or re-joined.
Proxy-shaped operations are provided directly — pushing a Via to the front,
popping the top Via — because those are what a stack built on this library needs.

### 3.3 Header names, compact forms, and the typed-access trait

Header names are generated from a single declarative table of ~75 entries via a
macro that produces, from one line per header, the enum variant, its canonical
spelling, its optional compact letter, and the wire-name resolver. A `HeaderName`
remembers the *exact received spelling* only when it differs from canonical
(`v`, `VIA`), so canonical names cost no storage, and equality is
case-insensitive while output is faithful. This is how compact-form headers
(`v: t: f: i: m: l:`) round-trip as compact while still being the same typed
header as their long forms.

Typed access goes through a **sealed** `HeaderType` trait, implemented by a macro
for ~73 header types, mapping each Rust type to its `Header` enum variant. This
gives a generic, type-driven API — `get::<CSeq>()`, `set::<T>()`,
`remove::<T>()`, `get_all::<T>()` — with the type inferring the header name. The
trait is sealed (downstream crates cannot add header types) precisely so the
`Header` enum and the trait can evolve together without breaking anyone; `From`,
`To`, and `Via` are deliberately excluded from it (the first two share one
enum variant, the third is list-valued with top/bottom semantics) and get
dedicated accessors instead.

One behavioral consequence is worth stating because it can surprise: type-driven
operations do not see a header that degraded to `Invalid`. Calling
`set::<CSeq>()` on a message whose CSeq is malformed appends a second CSeq line
rather than replacing the broken one — because from the typed view the broken one
isn't a CSeq. Name-driven operations (`contains`, `remove_named`, `get_named`) do
see it. This falls straight out of the tolerance model and is the correct
behavior, but it is the kind of thing an implementer needs to know.

### 3.4 Builders and validation

`RequestBuilder`/`ResponseBuilder` provide fluent construction. Their most
deliberate property is that `build()` is **infallible and nearly non-magical**:
the only thing it synthesizes is a `Content-Length` when one is absent. It does
*not* invent a Via, a Call-ID, a branch, or a Max-Forwards — populating those is
the transaction/dialog layer's job, and a message-layer library that guessed
them would be lying about what it produced. `copied_from(&request)` for a
response clones whole header entries (Via, From, To, Call-ID, CSeq), so their
wire spelling and order survive byte-exactly, which is exactly what RFC 3261's
response-construction rules require.

Correctness checking is separated from construction: `validate()` returns a
`Vec` of `Violation`s (missing mandatory headers, a CSeq method that disagrees
with the request method, a Content-Length that disagrees with the body, and one
entry per `Invalid` header) rather than refusing to build. This is a stack-wide
stance — parse and build are tolerant; validation is a separate, advisory step —
and it matches `sdp-rs`, which also has an advisory `validate()` rather than
parse-time rejection.

### 3.5 Content-Length and body framing

The body is always `Bytes` (a zero-copy slice when parsed, empty when absent),
never an `Option`. Content-Length handling embodies the datagram-vs-stream
distinction that recurs across the crate: when parsing a datagram, a valid
Content-Length frames the body and any trailing bytes are dropped (datagram
semantics); an absent *or degraded* Content-Length means "the rest of the buffer
is the body." On the encode side, the one place canonical output overrides raw
preservation is a Content-Length whose stored value disagrees with the actual
body length — it is re-emitted correct — but otherwise nothing is ever added or
removed, so a message with no valid Content-Length re-encodes byte-exactly and
stream-framing safety is explicitly delegated to the framer (§7).

---

## 4. The parser

Parsing is a hand-written recursive-descent design over a single cursor type,
the `Scanner`. There is no parser-framework dependency (no `nom`/`winnow`), a
choice the README states outright — the whole parser is `bytes` + `memchr`.

The `Scanner` is a cursor over a borrowed `Bytes` that yields **owned,
zero-copy `ByteStr`s** (the refcount keeps data alive, not the borrow). Its
primitives are the SIP grammar's alphabet: token and quoted-string readers,
case-insensitive prefix matching, checked integer parsing that reports overflow
at the right offset, and — the two whitespace primitives that carry most of the
tolerance — a plain whitespace skip and an LWS skip that folds a CRLF into
surrounding whitespace *only* when the next line is a continuation. A recurring
trick keeps parsing both fast and safe: the "take while predicate" primitive
only consults the predicate for ASCII bytes and stops at any byte ≥ 0x80, so
every token/host/param slice is UTF-8 by construction and needs no validation
pass.

Two conventions make the parser compose cleanly and are worth naming:

- **Every value type parses through `fn parse(&mut Scanner) -> Result<T,
  ParseError>`.** The same function is used both when parsing a whole message and
  when parsing a value standalone, so there is exactly one grammar per type.
- **`FromStr` for every type is one line** delegating to a shared
  `parse_complete` helper that runs that same `parse` and then requires the input
  to be fully consumed. This is why `x.to_string().parse() == x` round-trip tests
  are idiomatic throughout, and why standalone and in-message parsing can never
  drift apart.

Message-level parsing is the expected sequence — skip leading keep-alive
CRLFs, parse the start line (request vs response decided by whether it begins
`SIP/`), loop over header lines (tolerating and *capturing* whitespace before the
colon, and unfolding continuation lines), then frame the body. Per-header
grammars run through a single dispatch table that, on any grammar error,
degrades the header rather than failing the message.

A large amount of the parser's exact behavior was pinned by the RFC 4475 and
5118 "torture test" suites, and the decisions they forced are the ones a naive
parser gets wrong: whitespace before a header colon must be tolerated *and
preserved*; values may fold across lines even mid-parameter; empty header values
are legal and meaningful; overflowing scalar values must degrade rather than
poison the message; a negative Content-Length degrades and the rest becomes the
body; UTF-8 and empty reason phrases survive byte-exactly; header names are
case-insensitive but methods are case-sensitive; and unknown Request-URI schemes
must parse. Each of these is a small decision, and together they are the
difference between a library that works against real equipment and one that
doesn't.

---

## 5. URIs

`Uri` is an enum of `Sip` (covering both `sip:` and `sips:`, distinguished by a
`secure` flag), `Tel`, and `Other` (a generic scheme + opaque remainder). The
SIP URI is fully structured — user info, host/port, parameters, and URI headers
— and the design decisions in it are about fidelity and about a subtle
context-sensitivity.

**The context-sensitivity** is the RFC 3261 §20.10 rule that a trailing
`;param` belongs to the URI inside angle brackets but to the *header* for a bare
addr-spec. The parser models this with a single `full` flag threaded through URI
parsing: inside `<...>` and for a Request-URI it parses parameters and headers as
part of the URI; for a bare From/To/Contact addr-spec it stops at the URI body
and leaves the parameters for the header parser. This one flag is what makes
`From: sip:a@b;tag=x` attach the tag to the header while `From: <sip:a@b;tag=x>`
attaches it to the URI — a distinction real messages depend on.

**Fidelity** shows up everywhere in the URI types: host wire text is preserved
including IPv6 brackets (with the parsed `IpAddr` available separately);
percent-encoding is never normalized away on the wire (decoding happens only in
`*_decoded()` accessors); parameters are an *ordered* list preserving wire order,
with typed variants (`transport`, `ttl`, `maddr`, `lr`, …) and a raw `Other`
fallback; and a known parameter whose value fails its stricter grammar degrades
to `Other` with the raw text, so `;ttl=999` (out of range for a `u8`) keeps the
URI parseable and round-tripping while `ttl()` simply returns `None`. The same
degrade-to-raw policy that governs headers governs URI and Via parameters — one
consistent tolerance rule across every level of the grammar.

**URI equivalence** (RFC 3261 §19.1.4) is implemented faithfully and, notably,
is *not* wired to `PartialEq`/`Hash`. The comparison follows the RFC's rules —
scheme and secure-flag must match, user/password compared percent-decoded, host
by parsed address or case-insensitive name, ports compared with no default
applied, parameters compared symmetrically with only the five "significant"
parameters forcing inequality when one-sided, headers compared symmetrically —
and because that relation is deliberately *not transitive* (one-sided
insignificant parameters are ignored), it cannot back a `Hash` implementation.
For map keys the crate provides `canonical_aor()` instead, which normalizes a URI
to a hashable address-of-record. Making equivalence an explicit method and
providing a separate canonical key, rather than pretending the RFC relation is an
equivalence relation suitable for `Eq`/`Hash`, is a correctness decision most SIP
libraries get subtly wrong.

---

## 6. Encoding

Serialization goes through the `Encode` trait — `encode(&self, &mut BytesMut)`
plus a provided `to_wire_bytes()` — identical in shape to `sdp-rs` and `rtp-rs`.
Because SIP is UTF-8 text, an `impl_display_via_encode!` macro derives `Display`
(and `ToString`) from `Encode` for the public types, so every value both
serializes and prints with no extra code, and the `x.to_string().parse() == x`
tests fall out naturally. A hand-rolled integer writer avoids `format!` on the
hot path.

"Canonical" encoding is designed to be **lossless with respect to every
wire-significant choice**: quoted-vs-token parameter values, quoted-vs-bare
display names, bracketed-vs-bare name-addrs, host wire text, version spelling,
header-name spelling, and the ordered parameter lists all survive a canonical
re-encode. So even a header that was mutated (and thus re-encodes canonically)
preserves the choices that actually matter on the wire — only incidental
whitespace is normalized. The only place canonical output overrides raw
preservation for a semantic reason is the Content-Length correction described in
§3.5.

---

## 7. The stream framer

SIP over UDP is one message per datagram; SIP over TCP/TLS is a byte stream that
must be re-framed, and RFC 3261 §18.3 makes framing *strict* where datagram
parsing is *lenient*. The `StreamFramer` embodies this: it accumulates bytes and
yields complete frames, and it treats a message without a usable Content-Length
as **connection-fatal**, because such a message cannot be delimited on a
stream — even though the very same message parses fine as a UDP datagram. This
datagram-lenient / stream-strict split is a deliberate, documented asymmetry, and
it is why Content-Length correction on encode declines to add or remove the
header: getting stream framing right is the framer's job, not the encoder's.

The framer also handles RFC 5626 CRLF keep-alives (a double-CRLF ping, a
single-CRLF pong) as first-class frames, ahead of any message parsing, and it
enforces two-sided oversize protection — a bound on the header section and a
bound on the declared body — *before* buffering more or allocating a frame, so a
hostile or buggy peer can't drive unbounded memory growth. It also uses its own
strict byte-level Content-Length extractor rather than reusing the tolerant
message parser, so that (for instance) a folded line can't be mistaken for a
Content-Length header. The contract is explicit: `Ok(None)` means "need more
bytes," and any `Err` means the connection must be closed because the stream
offset is no longer known.

---

## 8. Errors

The error model is the stack's standard: a struct carrying a kind and a byte
offset, with `Display` and `std::error::Error` by hand and no `thiserror`
dependency. There are two error types that differ only in the coordinate system
of their offset — one relative to the whole buffer (message-level), one relative
to a header value (used when a per-header grammar fails) — with a `From`
conversion between them, so a standalone value parse and an in-message parse
report positions consistently.

The `ParseErrorKind` enum is `#[non_exhaustive]` and documented in two groups —
"fatal / message-level" and "value-level / recoverable" — with an `is_fatal()`
predicate. It is worth being precise about what that partition is and isn't: in
practice, *fatality is decided structurally* — by which code path returns an
error — not by consulting `is_fatal()`. Per-header grammar errors are *always*
recoverable (they degrade the header) regardless of their kind, and a few
message-level rejections carry a kind the predicate labels "recoverable" (a bad
status-code digit, a bracketed Request-URI). So `is_fatal()` is a public
*advisory* classifier for callers, and the crate's own torture tests accept
either error kind for the cases where the two views diverge. This is a small but
honest wrinkle: the enum documents intent, the parser enforces behavior, and they
are not required to agree byte-for-byte.

---

## 9. Testing and fuzzing strategy

The crate is tested at four levels, and the strategy is the stack's:

- **Colocated unit tests** in essentially every module, plus doc examples on
  nearly every public type that double as compile-checked API demos.
- **A byte-exact round-trip corpus** (`tests/roundtrip.rs`) asserting
  `parse(raw).to_bytes() == raw` over realistic messages — full INVITE+SDP,
  multi-Via responses, all-compact-name REGISTERs, folded headers, the
  degraded-CSeq-plus-unknown-header case, and the mutation-locality property (one
  header switches to canonical, the rest stay byte-exact).
- **The RFC torture suites** (`torture_4475.rs`, `torture_5118.rs`) mapped
  section by section — extreme LWS and folding, wide character ranges, escaped
  URI characters, overflowing scalars, unbalanced quotes, IPv6 literals and the
  bracket-vs-port ambiguity. These are where most of the parser's exact behavior
  was decided.
- **The RFC 3261 §19.1.4 equivalence examples** (`uri_equivalence.rs`), checked
  symmetrically both ways.
- **Property tests** (`tests/prop.rs`) with per-type strategies asserting three
  invariants: `parse(encode(x)) == x` for URIs, Vias, From/To, and parameters;
  **panic-freedom** under arbitrary byte-mutation of a valid message; and
  **re-encode stability** under header-section mutation.
- **Two fuzz targets** (cargo-fuzz) asserting encode/parse idempotence for whole
  messages and stability for URIs.

The round-trip-identity and panic-freedom invariants are the two properties the
whole stack leans on, and here they are enforced by both property tests and
fuzzing, so they hold against inputs no hand-written case would produce. The
message fuzz target is careful to express its invariant as encode→parse
idempotence rather than equality-with-raw-input, precisely because trailing bytes
past a datagram's Content-Length are legitimately dropped — a nice illustration
of the datagram semantics being a *designed* behavior the tests are written
around.

---

## 10. Dependencies, build, and lints

Two runtime dependencies, both load-bearing: `bytes` *is* the zero-copy/refcount
model (`ByteStr` wraps it, bodies are it, output builds into `BytesMut`), and
`memchr` is used in exactly the few places that scan for line and
double-CRLF boundaries. There is no `serde`, no parser framework, no
`thiserror`, no async runtime, and no `regex`. The crate is not `no_std` (it uses
`std::error::Error`, `Cow`, `String`), but most modules import from `core::`, so
the std surface is small and mostly `alloc`-shaped — a `no_std + alloc` port
would be a bounded change rather than a rewrite. There is exactly one `unsafe` in
the codebase, the `from_utf8_unchecked` in `ByteStr::as_str`, justified by the
type's construction-time UTF-8 invariant.

Edition 2024 (let-chains are used throughout). The entire lint policy is
`#![warn(missing_docs)]` and `#![warn(missing_debug_implementations)]`, so every
public item is documented and debuggable; the only `#[allow]`s are two
justified `large_enum_variant` suppressions. The repository carries its own
`flake.nix` pinning the same nixpkgs commit as the rest of the stack.

The single sentence that captures the design: **sip-rs keeps every header as a
line entry holding both its exact wire bytes and its typed value, parses with a
hand-written zero-copy recursive-descent scanner, and degrades anything it can't
type rather than rejecting the message** — which is what lets it be strongly
typed, tolerant of real-world traffic, and byte-exact all at once, while leaving
transactions, dialogs, and transport to the layers built on top of it.
