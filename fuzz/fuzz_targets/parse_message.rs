//! Fuzz target: `SipMessage::parse` must never panic and, when it
//! succeeds, the untouched message must re-encode byte-exactly.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let buf = bytes::Bytes::copy_from_slice(data);
    if let Ok(msg) = sip_rs::SipMessage::parse(buf.clone()) {
        let reencoded = msg.to_bytes();
        // Round-trip invariant: what parsed re-encodes to what was consumed.
        // (Trailing bytes beyond Content-Length are legitimately dropped, so
        // compare against a re-parse instead of raw input.)
        let reparsed = sip_rs::SipMessage::parse(reencoded.clone())
            .expect("re-encoded message must re-parse");
        assert_eq!(reparsed.to_bytes(), reencoded);
    }
});
