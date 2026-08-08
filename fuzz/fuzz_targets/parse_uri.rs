//! Fuzz target: URI parsing must never panic; parsed URIs must re-encode
//! to something that parses back equal.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(uri) = text.parse::<sip_rs::Uri>() {
            let encoded = uri.to_string();
            let reparsed: sip_rs::Uri = encoded
                .parse()
                .expect("encoded URI must re-parse");
            assert_eq!(reparsed, uri, "URI must be stable: {encoded}");
        }
    }
});
