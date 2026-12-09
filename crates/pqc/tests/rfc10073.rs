//! RFC 10073 Appendix E test vectors for `id-MLDSA65-Ed25519-SHA512`.
//!
//! The vector's signature over the non-empty ctx ("The lethargic, colorless dog ...", a
//! valid purpose label) is verified end to end through `pqc::verify`. Signing from the
//! vector's private key is checked by: the derived public key equals the vector's; the
//! Ed25519 half (deterministic) equals the vector's byte for byte; our signature verifies.
//! The empty-ctx signature `s` is verified in the unit tests of `src/sig.rs`, because the
//! public API rejects an empty purpose.

#[path = "support/common.rs"]
mod common;

use base64::Engine as _;
use common::read_json;
use serde_json::Value;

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
        .find(|t| t["tcId"] == "id-MLDSA65-Ed25519-SHA512")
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
    [&[0x01, 0x01][..], sig].concat()
}

#[test]
fn sizes_match_rfc() {
    let v = vector();
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(v.pk.len(), 1984);
    assert_eq!(v.sk.len(), 64);
    assert_eq!(v.s_with_ctx.len(), 3373);
}

#[test]
fn public_key_from_private_key() {
    let v = vector();
    assert_eq!(pqc::sig_public_key(&v.sk).unwrap(), v.pk);
}

#[test]
fn verify_signature_with_context() {
    let v = vector();
    pqc::verify(&v.pk, &v.ctx, &v.m, &wire(&v.s_with_ctx)).expect("RFC signature verifies");
    // And it must not verify for another message, another ctx, or with a flipped bit.
    assert_eq!(
        pqc::verify(&v.pk, &v.ctx, b"other", &wire(&v.s_with_ctx)),
        Err(pqc::Error::VerifyFailed)
    );
    assert_eq!(
        pqc::verify(&v.pk, b"other ctx", &v.m, &wire(&v.s_with_ctx)),
        Err(pqc::Error::VerifyFailed)
    );
    let mut flipped = v.s_with_ctx.clone();
    flipped[100] ^= 1;
    assert_eq!(
        pqc::verify(&v.pk, &v.ctx, &v.m, &wire(&flipped)),
        Err(pqc::Error::VerifyFailed)
    );
}

#[test]
fn sign_from_vector_private_key() {
    let v = vector();
    for sig in [
        pqc::sign(&v.sk, &v.ctx, &v.m).unwrap(),
        pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap(),
    ] {
        assert_eq!(sig.len(), 3375);
        // Ed25519 is deterministic: the second half must equal the RFC's byte for byte.
        assert_eq!(&sig[2 + 3309..], &v.s_with_ctx[3309..], "Ed25519 half");
        pqc::verify(&v.pk, &v.ctx, &v.m, &sig).expect("our signature verifies");
    }
}

/// Records whether the RFC's ML-DSA half was produced deterministically. It was not, as
/// far as this implementation can tell: the deterministic ML-DSA-65 signature over the
/// same M' differs from the vector, so the RFC vectors cannot be compared byte for byte
/// for the ML-DSA half (hedged signing in the reference implementation).
#[test]
fn rfc_mldsa_half_is_not_deterministic() {
    let v = vector();
    let ours = pqc::hazmat::sign_deterministic(&v.sk, &v.ctx, &v.m).unwrap();
    assert_ne!(&ours[2..2 + 3309], &v.s_with_ctx[..3309]);
}
