//! Shared vectors (tests/vectors/flowlink-v1.json), also checked by tests/Interop in C#.

use flowlink_core::crypto::{apply, normalize, Keys};
use flowlink_core::proto::{read_body, read_header, write_transfer, Header, Hello};
use flowlink_core::{hex, unhex};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../tests/vectors/flowlink-v1.json")).unwrap()
}

fn keys() -> Keys {
    Keys::derive("K7Q2-M9XA-P3TR")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

#[test]
fn key_derivation() {
    for v in vectors()["keys"].as_array().unwrap() {
        assert_eq!(normalize(s(v, "key")), s(v, "normalized"));
        let k = Keys::derive(s(v, "key"));
        assert_eq!(hex(&k.enc), s(v, "enc"));
        assert_eq!(hex(&k.mac), s(v, "mac"));
        assert_eq!(k.group, s(v, "group"));
    }
}

#[test]
fn hello_signature() {
    let k = keys();
    for v in vectors()["hello"].as_array().unwrap() {
        let h = Hello::new(
            &k,
            s(v, "kind"),
            s(v, "id"),
            s(v, "name"),
            s(v, "platform"),
            v["port"].as_u64().unwrap() as u16,
            v["ts"].as_i64().unwrap(),
        );
        assert_eq!(h.signed_text(), s(v, "text"));
        assert_eq!(h.sig, s(v, "sig"));
        assert!(k.verify(s(v, "text"), &h.sig.to_uppercase()));
        assert!(!k.verify(&format!("{}x", s(v, "text")), &h.sig));
        assert!(!k.verify(s(v, "text"), &h.sig[..62]));
    }
}

#[test]
fn encryption() {
    let k = keys();
    for v in vectors()["encryption"].as_array().unwrap() {
        let iv: [u8; 16] = unhex(s(v, "iv")).unwrap().try_into().unwrap();
        let mut data = unhex(s(v, "plain")).unwrap();
        // In two pieces: the keystream has to carry on mid-block.
        let mut c = k.cipher(&iv);
        let (a, b) = data.split_at_mut(3);
        apply(&mut c, a);
        apply(&mut c, b);
        assert_eq!(hex(&data), s(v, "cipher"));
    }
}

fn check_receive(v: &Value) {
    let k = keys();
    let bytes = unhex(s(v, "bytes")).unwrap();
    let ts = v["header"]["ts"].as_i64().unwrap();
    let mut input = &bytes[..];
    let (h, raw) = read_header(&mut input, ts).unwrap();
    assert_eq!(raw, s(v, "headerJson").as_bytes());
    assert_eq!(h.dir.as_deref(), v["header"]["dir"].as_str());
    let mut out = Vec::new();
    assert!(read_body(&k, &h, &raw, &mut input, &mut out, &mut |_| {}).unwrap());
    assert_eq!(hex(&out), s(v, "plain"));
    assert!(input.is_empty());

    // One flipped bit anywhere in the ciphertext or MAC is refused.
    let mut broken = bytes.clone();
    *broken.last_mut().unwrap() ^= 1;
    let mut input = &broken[..];
    let (h, raw) = read_header(&mut input, ts).unwrap();
    assert!(!read_body(&k, &h, &raw, &mut input, &mut Vec::new(), &mut |_| {}).unwrap());

    // Stale clocks and cut-off streams are errors.
    assert!(read_header(&mut &bytes[..], ts + 16 * 60 * 1000).is_err());
    let mut input = &bytes[..bytes.len() - 1];
    let (h, raw) = read_header(&mut input, ts).unwrap();
    assert!(read_body(&k, &h, &raw, &mut input, &mut Vec::new(), &mut |_| {}).is_err());
}

#[test]
fn frames_from_both_serializers_are_accepted() {
    let v = vectors();
    for f in ["csharpFrames", "rustFrames"] {
        v[f].as_array().unwrap().iter().for_each(check_receive);
    }
}

#[test]
fn rust_writes_the_expected_bytes() {
    for v in vectors()["rustFrames"].as_array().unwrap() {
        let h: Header = serde_json::from_str(s(v, "headerJson")).unwrap();
        let plain = unhex(s(v, "plain")).unwrap();
        let mut out = Vec::new();
        write_transfer(&keys(), &h, &mut &plain[..], &mut out, &mut |_| {}).unwrap();
        assert_eq!(hex(&out), s(v, "bytes"));
    }
}
