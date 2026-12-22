//! RFC 10073 Appendix E test vectors for `id-MLDSA87-ECDSA-P521-SHA512` (suite `0x0104`).
//!
//! The vector's signature over the non-empty ctx ("The lethargic, colorless dog ...", a
//! valid purpose label) is verified end to end through `pqc::verify`. Signing from the
//! vector's private key is checked by: the derived public key equals the vector's; our
//! signatures verify under the vector's public key. Neither half of the RFC's signature was
//! produced deterministically (checked below), so they cannot be compared byte for byte.
//! The empty-ctx signature `s` is verified in the unit tests of `src/sig.rs`, because the
//! public API rejects an empty purpose.

#[path = "support/common.rs"]
mod common;

use base64::Engine as _;
use common::read_json;
use serde_json::Value;

const MLDSA87_SIG: usize = 4627;

fn b64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str().unwrap())
        .unwrap()
}

struct Vector {
    m: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    sk: Vec<u8>,
    s_with_ctx: Vec<u8>,
}

fn vector() -> Vector {
    let file = read_json("vectors/third-party/rfc10073/testvectors.json");
    let tc = file["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tcId"] == "id-MLDSA87-ECDSA-P521-SHA512")
        .expect("test case present")
        .clone();
    Vector {
        m: b64(&file["m"]),
        ctx: b64(&file["ctx"]),
        pk: b64(&tc["pk"]),
        sk: b64(&tc["sk"]),
        s_with_ctx: b64(&tc["sWithContext"]),
    }
}

fn wire(sig: &[u8]) -> Vec<u8> {
    [&[0x01, 0x04][..], sig].concat()
}

/// The P-521 group order n (66 bytes; checked against `openssl ecparam -name secp521r1`).
fn order() -> [u8; 66] {
    let hex = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";
    let v = hex::decode(hex).unwrap();
    v.try_into().unwrap()
}

/// DER length at `der[at..]`: (value, bytes used), short or long form with one length byte.
fn der_len(der: &[u8], at: usize) -> (usize, usize) {
    if der[at] < 0x80 {
        (der[at] as usize, 1)
    } else {
        assert_eq!(der[at], 0x81, "one length byte after 0x81");
        (der[at + 1] as usize, 2)
    }
}

/// Splits a DER Ecdsa-Sig-Value into (r, s) value bytes (the INTEGER contents).
fn der_split(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(der[0], 0x30);
    let (total, used) = der_len(der, 1);
    assert_eq!(total, der.len() - 1 - used);
    let mut at = 1 + used;
    let mut out = Vec::new();
    for _ in 0..2 {
        assert_eq!(der[at], 0x02);
        let (l, u) = der_len(der, at + 1);
        out.push(der[at + 1 + u..at + 1 + u + l].to_vec());
        at += 1 + u + l;
    }
    assert_eq!(at, der.len());
    (out.remove(0), out.remove(0))
}

fn der_join(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = vec![0x02, r.len() as u8];
    body.extend_from_slice(r);
    body.extend_from_slice(&[0x02, s.len() as u8]);
    body.extend_from_slice(s);
    let mut out = vec![0x30];
    if body.len() >= 0x80 {
        out.push(0x81);
    }
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

fn padded(s: &[u8]) -> [u8; 66] {
    let s = if s[0] == 0 && s.len() > 1 { &s[1..] } else { s };
    let mut v = [0u8; 66];
    v[66 - s.len()..].copy_from_slice(s);
    v
}

/// Big-endian n - s, minimally DER-encoded as a non-negative INTEGER.
fn negate(s: &[u8]) -> Vec<u8> {
    let n = order();
    let v = padded(s);
    let mut out = [0u8; 66];
    let mut borrow = 0i16;
    for i in (0..66).rev() {
        let d = n[i] as i16 - v[i] as i16 - borrow;
        borrow = i16::from(d < 0);
        out[i] = (d + if d < 0 { 256 } else { 0 }) as u8;
    }
    let first = out.iter().position(|&b| b != 0).unwrap();
    let mut r = out[first..].to_vec();
    if r[0] & 0x80 != 0 {
        r.insert(0, 0);
    }
    r
}

fn is_high(s: &[u8]) -> bool {
    let v = padded(s);
    // s > (n - 1) / 2
    let n = order();
    let mut half = [0u8; 66];
    let mut carry = 0u8;
    for i in 0..66 {
        half[i] = (n[i] >> 1) | carry;
        carry = (n[i] & 1) << 7;
    }
    v > half
}

#[test]
fn sizes_match_rfc() {
    let v = vector();
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(v.pk.len(), 2725);
    assert_eq!(v.sk.len(), 114);
    assert_eq!(v.s_with_ctx.len(), MLDSA87_SIG + 137);
}

#[test]
fn public_key_from_private_key() {
    let v = vector();
    assert_eq!(pqc::sig_public_key(&v.sk).unwrap(), v.pk);
    pqc::check_sig_public_key(&v.pk).unwrap();
}

#[test]
fn verify_signature_with_context() {
    let v = vector();
    pqc::verify(&v.pk, &v.ctx, &v.m, &wire(&v.s_with_ctx)).expect("RFC signature verifies");
    // And it must not verify for another message, another ctx, or with a flipped bit in
    // either half.
    assert_eq!(
        pqc::verify(&v.pk, &v.ctx, b"other", &wire(&v.s_with_ctx)),
        Err(pqc::Error::VerifyFailed)
    );
    assert_eq!(
        pqc::verify(&v.pk, b"other ctx", &v.m, &wire(&v.s_with_ctx)),
        Err(pqc::Error::VerifyFailed)
    );
    for at in [100, MLDSA87_SIG + 20, v.s_with_ctx.len() - 1] {
        let mut flipped = v.s_with_ctx.clone();
        flipped[at] ^= 1;
        assert_eq!(
            pqc::verify(&v.pk, &v.ctx, &v.m, &wire(&flipped)),
            Err(pqc::Error::VerifyFailed),
            "flip at {at}"
        );
    }
}

/// The RFC's P-521 `sWithContext` is low-S (its `s` over an empty ctx is high-S, checked in
/// the `sig.rs` unit test). FIPS 186-5 ECDSA accepts both S forms, so verify does too: the high-S twin
/// (`n - s`) verifies as well: composite ML-DSA is not SUF-CMA (RFC 10073 §9.2.2), which
/// `docs/security.md` documents.
#[test]
fn rfc_ecdsa_half_both_s_forms_verify() {
    let v = vector();
    let (r, s) = der_split(&v.s_with_ctx[MLDSA87_SIG..]);
    assert!(!is_high(&s), "the RFC P-521 sWithContext is low-S");
    let high = negate(&s);
    assert!(is_high(&high));
    let twin = [&v.s_with_ctx[..MLDSA87_SIG], &der_join(&r, &high)].concat();
    assert_ne!(twin, v.s_with_ctx);
    pqc::verify(&v.pk, &v.ctx, &v.m, &wire(&twin)).expect("high-S twin verifies");
}

#[test]
fn sign_from_vector_private_key() {
    let v = vector();
    for sig in [
        pqc::sign(&v.sk, &v.ctx, &v.m).unwrap(),
        pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap(),
    ] {
        assert!((4637..=4768).contains(&sig.len()));
        assert_eq!(&sig[..2], &[0x01, 0x04]);
        let (_, s) = der_split(&sig[2 + MLDSA87_SIG..]);
        assert!(!is_high(&s), "the signer emits low S");
        pqc::verify(&v.pk, &v.ctx, &v.m, &sig).expect("our signature verifies");
    }
    // Deterministic signing is deterministic; hedged signing is not.
    assert_eq!(
        pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap(),
        pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap()
    );
    assert_ne!(
        pqc::sign(&v.sk, &v.ctx, &v.m).unwrap(),
        pqc::sign(&v.sk, &v.ctx, &v.m).unwrap()
    );
}

/// Records that neither half of the RFC's signature is the deterministic one: the
/// deterministic ML-DSA-87 signature and the RFC 6979 ECDSA signature over the same M'
/// differ from the vector, so the RFC vectors cannot be compared byte for byte.
#[test]
fn rfc_signature_is_not_deterministic() {
    let v = vector();
    let ours = pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap();
    assert_ne!(&ours[2..2 + MLDSA87_SIG], &v.s_with_ctx[..MLDSA87_SIG]);
    assert_ne!(&ours[2 + MLDSA87_SIG..], &v.s_with_ctx[MLDSA87_SIG..]);
}
