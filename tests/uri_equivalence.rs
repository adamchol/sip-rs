//! RFC 3261 §19.1.4 URI comparison: the RFC's own example sets, verbatim,
//! plus `Uri`-level dispatch.

use sip_rs::{SipUri, Uri};

fn uri(s: &str) -> Uri {
    s.parse().unwrap()
}

/// Asserts equivalence both ways (the relation is symmetric).
fn assert_equivalent(a: &str, b: &str) {
    let (ua, ub) = (uri(a), uri(b));
    assert!(ua.equivalent(&ub), "{a} should be equivalent to {b}");
    assert!(ub.equivalent(&ua), "{b} should be equivalent to {a}");
}

fn assert_not_equivalent(a: &str, b: &str) {
    let (ua, ub) = (uri(a), uri(b));
    assert!(!ua.equivalent(&ub), "{a} should NOT be equivalent to {b}");
    assert!(!ub.equivalent(&ua), "{b} should NOT be equivalent to {a}");
}

#[test]
fn rfc3261_equivalent_examples() {
    assert_equivalent(
        "sip:%61lice@atlanta.com;transport=TCP",
        "sip:alice@AtLanTa.CoM;Transport=tcp",
    );
    // all three of these are equivalent to each other
    let carols = [
        "sip:carol@chicago.com",
        "sip:carol@chicago.com;newparam=5",
        "sip:carol@chicago.com;security=on",
    ];
    for a in carols {
        for b in carols {
            assert_equivalent(a, b);
        }
    }
    assert_equivalent(
        "sip:biloxi.com;transport=tcp;method=REGISTER?to=sip:bob%40biloxi.com",
        "sip:biloxi.com;method=REGISTER;transport=tcp?to=sip:bob%40biloxi.com",
    );
    assert_equivalent(
        "sip:alice@atlanta.com?subject=project%20x&priority=urgent",
        "sip:alice@atlanta.com?priority=urgent&subject=project%20x",
    );
}

#[test]
fn rfc3261_not_equivalent_examples() {
    // different usernames
    assert_not_equivalent(
        "SIP:ALICE@AtLanTa.CoM;Transport=udp",
        "sip:alice@AtLanTa.CoM;Transport=UDP",
    );
    // can resolve to different ports
    assert_not_equivalent("sip:bob@biloxi.com", "sip:bob@biloxi.com:5060");
    // can resolve to different transports
    assert_not_equivalent("sip:bob@biloxi.com", "sip:bob@biloxi.com;transport=udp");
    // can resolve to different port and transport
    assert_not_equivalent(
        "sip:bob@biloxi.com",
        "sip:bob@biloxi.com:6000;transport=tcp",
    );
    // different header component
    assert_not_equivalent(
        "sip:carol@chicago.com",
        "sip:carol@chicago.com?Subject=next%20meeting",
    );
    // even though that's what phone21.boxesbybob.com resolves to
    assert_not_equivalent("sip:bob@phone21.boxesbybob.com", "sip:bob@192.0.2.4");
}

#[test]
fn uri_level_dispatch() {
    // schemes never mix
    assert_not_equivalent(
        "sip:+1-201-555-0123@gw.com;user=phone",
        "tel:+1-201-555-0123",
    );
    assert_not_equivalent("sip:bob@biloxi.com", "sips:bob@biloxi.com");
    // tel: per RFC 3966
    assert_equivalent("tel:+1-201-555-0123", "tel:+12015550123");
    assert_not_equivalent("tel:+12015550123", "tel:+12015550199");
    // other schemes: scheme case-insensitive, rest byte-exact
    assert_equivalent("HTTP://x.com/a", "http://x.com/a");
    assert_not_equivalent("http://x.com/a", "http://X.com/a");
}

#[test]
fn canonical_aor_as_registrar_key() {
    let contact: SipUri = "sip:%61lice@AtLanTa.CoM:5060;transport=tcp;ob?Subject=hi"
        .parse()
        .unwrap();
    let aor: SipUri = "sip:alice@atlanta.com:5060;user=ip".parse().unwrap();
    assert_eq!(contact.canonical_aor(), aor.canonical_aor());
    assert_eq!(
        contact.canonical_aor().to_string(),
        "sip:alice@atlanta.com:5060"
    );
}
