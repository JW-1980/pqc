//! Builds `vectors/pqc-v1.json` (schema in `vectors/README.md`). Shared by the
//! `gen-vectors` example, which writes the file, and by `tests/vectors.rs`, which checks
//! that regenerating reproduces the committed file byte for byte.
//!
//! Everything is deterministic except ML-DSA signing, which is hedged. Signatures are
//! therefore produced once and kept: when an existing file is given, a signature whose
//! inputs are unchanged and that still verifies is reused instead of re-signing.

#![allow(dead_code)]

use crate::hpke_oracle::seal_with_shared_secret;
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use ml_kem::EncapsulationKey768;
use pqc::Error;
use pqc::hazmat::{ENCAP_SEED_LEN, seal_with_encap_seed, sign_deterministic};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha512};
use sha3::Sha3_256;

pub const SCHEMA: &str = "pqc-vectors-v1";
const PURPOSE: &[u8] = b"pqc/vectors/v1";

fn h(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn pattern(len: usize, start: u8) -> Vec<u8> {
    (0..len).map(|i| start.wrapping_add(i as u8)).collect()
}

fn flip(bytes: &[u8], index: usize) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[index] ^= 0x01;
    out
}

fn with_suite(bytes: &[u8], suite: u16) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[..2].copy_from_slice(&suite.to_be_bytes());
    out
}

fn expect_err(name: Error) -> Value {
    json!({ "error": name.name() })
}

struct Cases(Vec<Value>);

impl Cases {
    fn push(&mut self, id: &str, op: &str, comment: &str, inputs: Value, expected: Value) {
        self.0.push(json!({
            "id": id, "op": op, "comment": comment, "inputs": inputs, "expected": expected,
        }));
    }
}

/// Signatures of an existing file, keyed by case id, with the inputs they were made for.
fn existing_signatures(existing: Option<&Value>) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(cases) = existing.and_then(|v| v["signatures"].as_array()) {
        for s in cases {
            out.insert(s["id"].as_str().unwrap_or_default().to_string(), s.clone());
        }
    }
    out
}

/// Returns a hedged signature for (private, purpose, message), reusing the one in
/// `old` when it was made for the same inputs and still verifies.
fn signature_for(
    old: &Map<String, Value>,
    id: &str,
    private: &[u8],
    public: &[u8],
    purpose: &[u8],
    message: &[u8],
) -> Vec<u8> {
    if let Some(prev) = old.get(id) {
        let same = prev["private_key"] == h(private)
            && prev["purpose"] == h(purpose)
            && prev["message"] == h(message);
        if same
            && let Ok(sig) = hex::decode(prev["signature"].as_str().unwrap_or_default())
            && pqc::verify(public, purpose, message, &sig).is_ok()
        {
            return sig;
        }
    }
    pqc::sign(private, purpose, message).expect("sign")
}

/// An X-Wing public key whose ML-KEM part fails the FIPS 203 modulus check: the first
/// 12-bit coefficient of t-hat is set to 4095 (>= q = 3329).
pub fn modulus_failing_public_key(valid: &[u8]) -> Vec<u8> {
    let mut pk = valid.to_vec();
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    pk
}

/// A 32-byte string that is not a valid Ed25519 point encoding.
fn undecodable_ed25519_key() -> [u8; 32] {
    for y in 2u8..=255 {
        let mut candidate = [0u8; 32];
        candidate[0] = y;
        if ed25519_dalek::VerifyingKey::from_bytes(&candidate).is_err() {
            return candidate;
        }
    }
    unreachable!("about half of all y values are not on the curve")
}

// ---- X25519 low-order points (non-contributory shares, review F1) ----------------------

/// X25519 public values for which X25519(k, u) is all zeros for every scalar k: low-order
/// points, including a non-canonical encoding (u = p, which reduces to 0). From the
/// low-order list that libsodium checks (`crypto_scalarmult/curve25519/ref10/x25519_ref10.c`).
pub fn x25519_low_order_points() -> Vec<(&'static str, &'static str, [u8; 32])> {
    let mut u_p = [0xffu8; 32];
    u_p[0] = 0xed;
    u_p[31] = 0x7f;
    let order8: [u8; 32] =
        hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .unwrap()
            .try_into()
            .unwrap();
    let mut u1 = [0u8; 32];
    u1[0] = 1;
    let mut u_p_minus_1 = u_p;
    u_p_minus_1[0] = 0xec;
    vec![
        ("u0", "u = 0 (order 2)", [0u8; 32]),
        ("u1", "u = 1 (order 4)", u1),
        ("order8", "a point of order 8", order8),
        (
            "u-p-minus-1",
            "u = p - 1 (a low-order point of the twist)",
            u_p_minus_1,
        ),
        ("u-p", "u = p, a non-canonical encoding of u = 0", u_p),
    ]
}

/// The X25519 part of an X-Wing public key replaced by `pk_x`.
pub fn with_x25519_public_part(pk: &[u8], pk_x: &[u8; 32]) -> Vec<u8> {
    [&pk[..1184], &pk_x[..]].concat()
}

/// A sealed message built by hand (draft-connolly-cfrg-xwing-kem-11 §5.4 with a chosen
/// X25519 part), so that an X-Wing that ACCEPTS an all-zero X25519 shared secret opens it.
///
/// `ct_x` is put into the ciphertext as is and `ss_x` is used as the X25519 shared secret
/// in the combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`; the ML-KEM part
/// is an honest encapsulation with randomness `m`. The HPKE part is the independent oracle
/// (`hpke_oracle.rs`). With `ct_x = X25519(e, 9)` and `ss_x = X25519(e, pk_X)` this is an
/// ordinary seal (checked in `tests/noncontributory.rs`).
pub fn seal_with_x25519_part(
    pk: &[u8],
    purpose: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    m: &[u8; 32],
    ct_x: &[u8; 32],
    ss_x: &[u8; 32],
) -> Vec<u8> {
    let (pk_m, pk_x) = pk.split_at(1184);
    let ek = ml_kem::kem::Key::<EncapsulationKey768>::try_from(pk_m)
        .ok()
        .and_then(|k| EncapsulationKey768::new(&k).ok())
        .expect("valid ML-KEM encapsulation key");
    let (ct_m, ss_m) = ek.encapsulate_deterministic(&(*m).into());
    let ss: [u8; 32] = Sha3_256::new()
        .chain_update(ss_m.as_slice())
        .chain_update(ss_x)
        .chain_update(ct_x)
        .chain_update(pk_x)
        .chain_update(br"\.//^\")
        .finalize()
        .into();
    let hpke_aad = [&[0x00, 0x01, purpose.len() as u8][..], purpose, aad].concat();
    let ciphertext = seal_with_shared_secret(&ss, purpose, &hpke_aad, plaintext);
    [&[0x00, 0x01][..], ct_m.as_slice(), ct_x, &ciphertext].concat()
}

// ---- Ed25519 edge cases (review F3) ----------------------------------------------------

/// One crafted Ed25519 case: public key A, signature R || S, over the message `M'`.
pub struct EdCase {
    pub name: &'static str,
    pub comment: &'static str,
    pub message: Vec<u8>,
    pub ed_public: [u8; 32],
    pub ed_signature: [u8; 64],
}

fn ed_h(r: &[u8; 32], a: &[u8; 32], m: &[u8]) -> Scalar {
    let out: [u8; 64] = Sha512::new()
        .chain_update(r)
        .chain_update(a)
        .chain_update(m)
        .finalize()
        .into();
    Scalar::from_bytes_mod_order_wide(&out)
}

fn rs(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(r);
    out[32..].copy_from_slice(s);
    out
}

/// Adds the group order L to a canonical scalar encoding (S + L, non-canonical, < 2^253).
fn plus_l(s: &[u8; 32]) -> [u8; 32] {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let v = u16::from(s[i]) + u16::from(L[i]) + carry;
        out[i] = v as u8;
        carry = v >> 8;
    }
    out
}

/// Ed25519 edge cases in the style of "Taming the many EdDSAs" (Chalkias et al., 2020),
/// adapted from the reviewer's generator: each is signed over the composite `M'` for
/// `purpose` and a per-case message, so that only the Ed25519 half decides.
pub fn ed25519_edge_cases(purpose: &[u8]) -> Vec<EdCase> {
    let m_prime =
        |message: &[u8]| pqc::hazmat::message_representative(purpose, message).expect("purpose");
    let a = Scalar::from_bytes_mod_order([7u8; 32]);
    let r = Scalar::from_bytes_mod_order([9u8; 32]);
    let t8: EdwardsPoint = EIGHT_TORSION[1]; // a point of order 8
    let a_pt = EdwardsPoint::mul_base(&a);
    let a_bytes = a_pt.compress().to_bytes();
    let r_bytes = EdwardsPoint::mul_base(&r).compress().to_bytes();
    let identity = EdwardsPoint::default().compress().to_bytes();
    let small = t8.compress().to_bytes();
    let mut noncanonical_identity = [0xffu8; 32]; // y = p + 1
    noncanonical_identity[0] = 0xee;
    noncanonical_identity[31] = 0x7f;
    let zero = [0u8; 32];
    let mut out = Vec::new();
    let mut push = |name, comment, message: Vec<u8>, ed_public, ed_signature| {
        out.push(EdCase {
            name,
            comment,
            message,
            ed_public,
            ed_signature,
        });
    };

    // Honest key, R with a torsion component: R = rB + T, S = r + h a.
    let msg = b"ed25519 R plus torsion".to_vec();
    let mp = m_prime(&msg);
    let rt = (EdwardsPoint::mul_base(&r) + t8).compress().to_bytes();
    let s = r + ed_h(&rt, &a_bytes, &mp) * a;
    push(
        "ed-r-plus-torsion",
        "R = rB + T8 (mixed order), S = r + h a: rejected by the cofactorless equation",
        msg,
        a_bytes,
        rs(&rt, s.as_bytes()),
    );

    // Mixed-order key A = aB + T: accepted (cofactorless) iff h = 0 mod 8.
    let at = (a_pt + t8).compress().to_bytes();
    let mut found_zero = false;
    let mut found_generic = false;
    for i in 0u32.. {
        let msg = format!("ed25519 mixed-order key {i}").into_bytes();
        let mp = m_prime(&msg);
        let h = ed_h(&r_bytes, &at, &mp);
        let sig = rs(&r_bytes, (r + h * a).as_bytes());
        if h.as_bytes()[0] & 7 == 0 {
            if !found_zero {
                push(
                    "ed-mixed-order-key-h-0-mod-8",
                    "A = aB + T8 (mixed order, not small order), S = r + h a with h = 0 mod 8: the cofactorless equation holds, so it is ACCEPTED",
                    msg,
                    at,
                    sig,
                );
                found_zero = true;
            }
        } else if !found_generic {
            push(
                "ed-mixed-order-key",
                "A = aB + T8 (mixed order), S = r + h a with h != 0 mod 8: rejected cofactorless (a cofactored verifier would accept)",
                msg,
                at,
                sig,
            );
            found_generic = true;
        }
        if found_zero && found_generic {
            break;
        }
    }

    let msg = b"ed25519 small-order key".to_vec();
    push(
        "ed-small-order-key-r-small-s-0",
        "A = R = a point of order 8, S = 0: rejected (small-order A and R)",
        msg,
        small,
        rs(&small, &zero),
    );

    let msg = b"ed25519 identity key".to_vec();
    push(
        "ed-identity-key-r-identity-s-0",
        "A = R = identity, S = 0: the plain cofactorless equation holds for every message; rejected (small-order A and R)",
        msg,
        identity,
        rs(&identity, &zero),
    );

    let msg = b"ed25519 identity key honest R".to_vec();
    push(
        "ed-identity-key",
        "A = identity, R = rB, S = r: the plain equation holds for every message; rejected (small-order A)",
        msg,
        identity,
        rs(&r_bytes, r.as_bytes()),
    );

    let msg = b"ed25519 non-canonical identity key".to_vec();
    push(
        "ed-noncanonical-identity-key",
        "A = identity encoded non-canonically (y = p + 1), R = rB, S = r: rejected",
        msg,
        noncanonical_identity,
        rs(&r_bytes, r.as_bytes()),
    );

    let msg = b"ed25519 S plus L".to_vec();
    let mp = m_prime(&msg);
    let s = r + ed_h(&r_bytes, &a_bytes, &mp) * a;
    push(
        "ed-s-plus-l",
        "honest signature with S replaced by S + L (non-canonical scalar): rejected",
        msg,
        a_bytes,
        rs(&r_bytes, &plus_l(s.as_bytes())),
    );

    let msg = b"ed25519 non-canonical R".to_vec();
    let mp = m_prime(&msg);
    let s = r + ed_h(&r_bytes, &a_bytes, &mp) * a;
    push(
        "ed-noncanonical-r",
        "honest key and S, R replaced by a non-canonical encoding of the identity (y = p + 1): rejected",
        msg,
        a_bytes,
        rs(&noncanonical_identity, s.as_bytes()),
    );

    let msg = b"ed25519 identity R".to_vec();
    let mp = m_prime(&msg);
    let s = ed_h(&identity, &a_bytes, &mp) * a;
    push(
        "ed-identity-r",
        "honest key, R = identity, S = h a: the plain equation holds; rejected (small-order R)",
        msg,
        a_bytes,
        rs(&identity, s.as_bytes()),
    );

    let msg = b"ed25519 small-order R".to_vec();
    let mp = m_prime(&msg);
    let s = ed_h(&small, &a_bytes, &mp) * a;
    push(
        "ed-small-order-r",
        "honest key, R = a point of order 8, S = h a: rejected (a cofactored verifier would accept)",
        msg,
        a_bytes,
        rs(&small, s.as_bytes()),
    );

    out
}

pub fn build(existing: Option<&Value>) -> Value {
    let old_sigs = existing_signatures(existing);
    let mut cases = Cases(Vec::new());
    let mut signatures = Vec::new();

    // ---- seal keys ------------------------------------------------------------------
    let kem_seeds = [pattern(32, 0x00), pattern(32, 0xa0)];
    let kem_pks: Vec<Vec<u8>> = kem_seeds
        .iter()
        .map(|s| pqc::kem_public_key(s).expect("kem key"))
        .collect();
    let mut kem_keys = Vec::new();
    for (i, (seed, pk)) in kem_seeds.iter().zip(&kem_pks).enumerate() {
        kem_keys.push(json!({
            "id": format!("kem-key-{}", i + 1),
            "seed": h(seed), "public_key": h(pk), "key_id": h(&pqc::key_id(pk).unwrap()),
        }));
        cases.push(
            &format!("kem_public_key/ok-{}", i + 1),
            "kem_public_key",
            "public key derived from a 32-byte seed",
            json!({ "seed": h(seed) }),
            json!({ "output": h(pk) }),
        );
    }
    for len in [0usize, 31, 33] {
        cases.push(
            &format!("kem_public_key/seed-len-{len}"),
            "kem_public_key",
            "seed of the wrong length",
            json!({ "seed": h(&pattern(len, 0)) }),
            expect_err(Error::InvalidKey),
        );
    }

    // ---- seal / open: valid -----------------------------------------------------------
    let (seed1, pk1) = (&kem_seeds[0], &kem_pks[0]);
    let long_purpose = vec![b'p'; 255];
    // (name, comment, purpose, aad, plaintext)
    type SealInput<'a> = (&'a str, &'a str, Vec<u8>, Vec<u8>, Vec<u8>);
    let seal_inputs: Vec<SealInput> = vec![
        (
            "empty",
            "empty plaintext and empty aad",
            PURPOSE.to_vec(),
            vec![],
            vec![],
        ),
        (
            "hello",
            "short plaintext with aad",
            PURPOSE.to_vec(),
            b"header".to_vec(),
            b"hello".to_vec(),
        ),
        (
            "1000",
            "1000-byte plaintext",
            PURPOSE.to_vec(),
            pattern(40, 0x30),
            pattern(1000, 0x07),
        ),
        (
            "purpose-255",
            "purpose of the maximum length 255",
            long_purpose.clone(),
            vec![],
            b"max".to_vec(),
        ),
        (
            "purpose-edges",
            "purpose with the lowest and highest allowed bytes",
            b" ~".to_vec(),
            vec![],
            b"edges".to_vec(),
        ),
    ];
    let mut sealed_ok = Vec::new();
    for (n, (name, comment, purpose, aad, plaintext)) in seal_inputs.iter().enumerate() {
        let mut encap_seed = [0u8; ENCAP_SEED_LEN];
        encap_seed.copy_from_slice(&pattern(ENCAP_SEED_LEN, 0x40 + n as u8));
        let sealed = seal_with_encap_seed(pk1, purpose, aad, plaintext, &encap_seed).expect("seal");
        cases.push(
            &format!("seal/{name}"),
            "seal",
            comment,
            json!({
                "public_key": h(pk1), "purpose": h(purpose), "aad": h(aad),
                "plaintext": h(plaintext), "encap_seed": h(&encap_seed),
            }),
            json!({ "output": h(&sealed) }),
        );
        cases.push(
            &format!("open/{name}"),
            "open",
            comment,
            json!({ "seed": h(seed1), "purpose": h(purpose), "aad": h(aad), "sealed": h(&sealed) }),
            json!({ "output": h(plaintext) }),
        );
        sealed_ok.push((purpose.clone(), aad.clone(), plaintext.clone(), sealed));
    }

    // ---- seal: errors -----------------------------------------------------------------
    let bad_purposes: [(&str, Vec<u8>); 6] = [
        ("empty", vec![]),
        ("256-bytes", vec![b'p'; 256]),
        ("byte-0x7f", b"pqc/\x7f/v1".to_vec()),
        ("byte-0x1f", b"pqc/\x1f/v1".to_vec()),
        ("newline", b"pqc/vectors/v1\n".to_vec()),
        ("non-ascii", "pqc/caf\u{e9}/v1".as_bytes().to_vec()),
    ];
    for (name, purpose) in &bad_purposes {
        cases.push(
            &format!("seal/purpose-{name}"),
            "seal",
            "invalid purpose label",
            json!({ "public_key": h(pk1), "purpose": h(purpose), "aad": "", "plaintext": "00",
                    "encap_seed": h(&[0u8; ENCAP_SEED_LEN]) }),
            expect_err(Error::InvalidPurpose),
        );
    }
    let bad_pks: [(&str, &str, Vec<u8>); 4] = [
        (
            "pk-len-1215",
            "public key one byte short",
            pk1[..1215].to_vec(),
        ),
        (
            "pk-len-1217",
            "public key one byte long",
            [pk1.as_slice(), &[0]].concat(),
        ),
        ("pk-empty", "empty public key", vec![]),
        (
            "pk-modulus",
            "ML-KEM part fails the FIPS 203 encapsulation-key (modulus) check",
            modulus_failing_public_key(pk1),
        ),
    ];
    for (name, comment, pk) in &bad_pks {
        cases.push(
            &format!("seal/{name}"),
            "seal",
            comment,
            json!({ "public_key": h(pk), "purpose": h(PURPOSE), "aad": "", "plaintext": "00",
                    "encap_seed": h(&[0u8; ENCAP_SEED_LEN]) }),
            expect_err(Error::InvalidKey),
        );
    }
    for (name, comment, point) in x25519_low_order_points() {
        cases.push(
            &format!("seal/pk-x25519-{name}"),
            "seal",
            &format!(
                "X25519 part of the public key is {comment}: the X25519 shared secret would be all zeros (non-contributory), refused as libsodium does"
            ),
            json!({ "public_key": h(&with_x25519_public_part(pk1, &point)), "purpose": h(PURPOSE),
                    "aad": "", "plaintext": "00", "encap_seed": h(&[0u8; ENCAP_SEED_LEN]) }),
            expect_err(Error::InvalidKey),
        );
    }
    cases.push(
        "seal/precedence-purpose-before-key",
        "seal",
        "both purpose and key are invalid: the purpose is checked first",
        json!({ "public_key": "", "purpose": "", "aad": "", "plaintext": "00",
                "encap_seed": h(&[0u8; ENCAP_SEED_LEN]) }),
        expect_err(Error::InvalidPurpose),
    );

    // ---- open: errors -----------------------------------------------------------------
    let (purpose, aad, _pt, sealed) = &sealed_ok[1];
    let open_case = |cases: &mut Cases,
                     id: &str,
                     comment: &str,
                     seed: &[u8],
                     purpose: &[u8],
                     aad: &[u8],
                     sealed: &[u8],
                     err: Error| {
        cases.push(
            &format!("open/{id}"),
            "open",
            comment,
            json!({ "seed": h(seed), "purpose": h(purpose), "aad": h(aad), "sealed": h(sealed) }),
            expect_err(err),
        );
    };
    let enc_end = 2 + 1120;
    open_case(
        &mut cases,
        "wrong-purpose",
        "opened under another purpose",
        seed1,
        b"pqc/vectors/v2",
        aad,
        sealed,
        Error::OpenFailed,
    );
    open_case(
        &mut cases,
        "wrong-aad",
        "opened with other associated data",
        seed1,
        purpose,
        b"headex",
        sealed,
        Error::OpenFailed,
    );
    open_case(
        &mut cases,
        "missing-aad",
        "opened without the associated data",
        seed1,
        purpose,
        b"",
        sealed,
        Error::OpenFailed,
    );
    open_case(
        &mut cases,
        "wrong-seed",
        "opened with another recipient's seed",
        &kem_seeds[1],
        purpose,
        aad,
        sealed,
        Error::OpenFailed,
    );
    for (name, index) in [
        ("flip-enc-mlkem-first", 2),
        ("flip-enc-mlkem-last", 2 + 1087),
        ("flip-enc-x25519-first", 2 + 1088),
        ("flip-enc-x25519-last", enc_end - 1),
        ("flip-ciphertext-first", enc_end),
        ("flip-tag-last", sealed.len() - 1),
    ] {
        open_case(
            &mut cases,
            name,
            "one bit flipped in this field",
            seed1,
            purpose,
            aad,
            &flip(sealed, index),
            Error::OpenFailed,
        );
    }
    for (name, suite) in [
        ("suite-0x0000", 0x0000u16),
        ("suite-0x0002-reserved", 0x0002),
        ("suite-0x0101-signature", 0x0101),
        ("suite-0xffff", 0xffff),
    ] {
        open_case(
            &mut cases,
            name,
            "suite id is not the built seal suite",
            seed1,
            purpose,
            aad,
            &with_suite(sealed, suite),
            Error::UnsupportedSuite,
        );
    }
    open_case(
        &mut cases,
        "flip-suite-low-bit",
        "suite id 0x0001 changed to 0x0000",
        seed1,
        purpose,
        aad,
        &flip(sealed, 1),
        Error::UnsupportedSuite,
    );
    open_case(
        &mut cases,
        "len-0",
        "empty input",
        seed1,
        purpose,
        aad,
        b"",
        Error::Malformed,
    );
    open_case(
        &mut cases,
        "len-1",
        "shorter than the suite id",
        seed1,
        purpose,
        aad,
        &sealed[..1],
        Error::Malformed,
    );
    open_case(
        &mut cases,
        "len-1137",
        "one byte shorter than the minimum 1138",
        seed1,
        purpose,
        aad,
        &sealed[..1137],
        Error::Malformed,
    );
    open_case(
        &mut cases,
        "truncated-1",
        "last byte removed (still at least 1138 bytes)",
        seed1,
        purpose,
        aad,
        &sealed[..sealed.len() - 1],
        Error::OpenFailed,
    );
    open_case(
        &mut cases,
        "appended-1",
        "one byte appended",
        seed1,
        purpose,
        aad,
        &[sealed.as_slice(), &[0]].concat(),
        Error::OpenFailed,
    );
    for (name, comment, point) in x25519_low_order_points() {
        if name != "u0" && name != "order8" {
            continue;
        }
        let m = [0x5cu8; 32];
        let noncontrib = seal_with_x25519_part(pk1, purpose, aad, b"hello", &m, &point, &[0u8; 32]);
        open_case(
            &mut cases,
            &format!("non-contributory-ct-x25519-{name}"),
            &format!(
                "X25519 part of enc is {comment}, all-zero X25519 shared secret; the rest is consistent, so an X-Wing that accepted non-contributory shares would open it: refused"
            ),
            seed1,
            purpose,
            aad,
            &noncontrib,
            Error::OpenFailed,
        );
    }
    open_case(
        &mut cases,
        "seed-len-31",
        "seed of the wrong length",
        &seed1[..31],
        purpose,
        aad,
        sealed,
        Error::InvalidKey,
    );
    open_case(
        &mut cases,
        "purpose-empty",
        "empty purpose",
        seed1,
        b"",
        aad,
        sealed,
        Error::InvalidPurpose,
    );
    open_case(
        &mut cases,
        "precedence-key-before-suite",
        "bad key and unknown suite: the key is checked first",
        &seed1[..31],
        purpose,
        aad,
        &with_suite(sealed, 0x0002),
        Error::InvalidKey,
    );
    open_case(
        &mut cases,
        "precedence-suite-before-length",
        "unknown suite in a 2-byte input: the suite is checked before the length",
        seed1,
        purpose,
        aad,
        &[0x00, 0x02],
        Error::UnsupportedSuite,
    );

    // ---- signature keys -----------------------------------------------------------------
    let sig_privs = [pattern(64, 0x00), pattern(64, 0x80)];
    let sig_pks: Vec<Vec<u8>> = sig_privs
        .iter()
        .map(|p| pqc::sig_public_key(p).expect("sig key"))
        .collect();
    let mut sig_keys = Vec::new();
    for (i, (private, pk)) in sig_privs.iter().zip(&sig_pks).enumerate() {
        sig_keys.push(json!({
            "id": format!("sig-key-{}", i + 1),
            "private_key": h(private), "public_key": h(pk), "key_id": h(&pqc::key_id(pk).unwrap()),
        }));
        cases.push(
            &format!("sig_public_key/ok-{}", i + 1),
            "sig_public_key",
            "public key derived from the 64-byte private key",
            json!({ "private_key": h(private) }),
            json!({ "output": h(pk) }),
        );
    }
    for len in [0usize, 63, 65] {
        cases.push(
            &format!("sig_public_key/private-len-{len}"),
            "sig_public_key",
            "private key of the wrong length",
            json!({ "private_key": h(&pattern(len, 0)) }),
            expect_err(Error::InvalidKey),
        );
    }

    // ---- signatures (hedged, produced once) and verify ----------------------------------
    let (priv1, pk1s) = (&sig_privs[0], &sig_pks[0]);
    let sig_inputs: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("empty-message", PURPOSE.to_vec(), vec![]),
        ("hello", PURPOSE.to_vec(), b"hello".to_vec()),
        ("1000", PURPOSE.to_vec(), pattern(1000, 0x11)),
        ("purpose-255", long_purpose.clone(), b"max".to_vec()),
        ("other", PURPOSE.to_vec(), b"another message".to_vec()),
    ];
    let mut sigs = Map::new();
    for (name, purpose, message) in &sig_inputs {
        let id = format!("sig/{name}");
        let sig = signature_for(&old_sigs, &id, priv1, pk1s, purpose, message);
        signatures.push(json!({
            "id": id, "private_key": h(priv1), "public_key": h(pk1s),
            "purpose": h(purpose), "message": h(message), "signature": h(&sig),
        }));
        cases.push(
            &format!("verify/{name}"),
            "verify",
            "hedged signature made once by the Rust core",
            json!({ "public_key": h(pk1s), "purpose": h(purpose), "message": h(message), "signature": h(&sig) }),
            json!({ "valid": true }),
        );
        sigs.insert(name.to_string(), Value::String(h(&sig)));
    }
    let sig_of = |name: &str| hex::decode(sigs[name].as_str().unwrap()).unwrap();
    let hello = sig_of("hello");
    let other = sig_of("other");
    let verify_case = |cases: &mut Cases,
                       id: &str,
                       comment: &str,
                       pk: &[u8],
                       purpose: &[u8],
                       message: &[u8],
                       sig: &[u8],
                       err: Error| {
        cases.push(
            &format!("verify/{id}"),
            "verify",
            comment,
            json!({ "public_key": h(pk), "purpose": h(purpose), "message": h(message), "signature": h(sig) }),
            expect_err(err),
        );
    };
    let ml_end = 2 + 3309;
    verify_case(
        &mut cases,
        "wrong-purpose",
        "verified under another purpose",
        pk1s,
        b"pqc/vectors/v2",
        b"hello",
        &hello,
        Error::VerifyFailed,
    );
    verify_case(
        &mut cases,
        "wrong-message",
        "verified for another message",
        pk1s,
        PURPOSE,
        b"hellp",
        &hello,
        Error::VerifyFailed,
    );
    verify_case(
        &mut cases,
        "wrong-key",
        "verified with another public key",
        &sig_pks[1],
        PURPOSE,
        b"hello",
        &hello,
        Error::VerifyFailed,
    );
    for (name, index) in [
        ("flip-mldsa-first", 2),
        ("flip-mldsa-middle", 2 + 1654),
        ("flip-mldsa-last", ml_end - 1),
        ("flip-ed25519-first", ml_end),
        ("flip-ed25519-last", hello.len() - 1),
    ] {
        verify_case(
            &mut cases,
            name,
            "one bit flipped in this field",
            pk1s,
            PURPOSE,
            b"hello",
            &flip(&hello, index),
            Error::VerifyFailed,
        );
    }
    let ml_valid_ed_invalid = [&hello[..ml_end], &other[ml_end..]].concat();
    verify_case(
        &mut cases,
        "mldsa-valid-ed25519-invalid",
        "valid ML-DSA half, Ed25519 half from a signature over another message",
        pk1s,
        PURPOSE,
        b"hello",
        &ml_valid_ed_invalid,
        Error::VerifyFailed,
    );
    let ml_invalid_ed_valid = [&other[..ml_end], &hello[ml_end..]].concat();
    verify_case(
        &mut cases,
        "mldsa-invalid-ed25519-valid",
        "ML-DSA half from a signature over another message, valid Ed25519 half",
        pk1s,
        PURPOSE,
        b"hello",
        &ml_invalid_ed_valid,
        Error::VerifyFailed,
    );
    let bad_ed_pk = [&pk1s[..1952], &undecodable_ed25519_key()[..]].concat();
    verify_case(
        &mut cases,
        "ed25519-key-not-a-point",
        "Ed25519 half of the public key does not decode",
        &bad_ed_pk,
        PURPOSE,
        b"hello",
        &hello,
        Error::VerifyFailed,
    );
    for (name, suite) in [
        ("suite-0x0001-seal", 0x0001u16),
        ("suite-0x0102-reserved", 0x0102),
        ("suite-0x0103-reserved", 0x0103),
        ("suite-0x0000", 0x0000),
    ] {
        verify_case(
            &mut cases,
            name,
            "suite id is not the built signature suite",
            pk1s,
            PURPOSE,
            b"hello",
            &with_suite(&hello, suite),
            Error::UnsupportedSuite,
        );
    }
    verify_case(
        &mut cases,
        "len-0",
        "empty signature",
        pk1s,
        PURPOSE,
        b"hello",
        b"",
        Error::Malformed,
    );
    verify_case(
        &mut cases,
        "len-1",
        "shorter than the suite id",
        pk1s,
        PURPOSE,
        b"hello",
        &hello[..1],
        Error::Malformed,
    );
    verify_case(
        &mut cases,
        "truncated-1",
        "last byte removed",
        pk1s,
        PURPOSE,
        b"hello",
        &hello[..hello.len() - 1],
        Error::Malformed,
    );
    verify_case(
        &mut cases,
        "appended-1",
        "one byte appended",
        pk1s,
        PURPOSE,
        b"hello",
        &[hello.as_slice(), &[0]].concat(),
        Error::Malformed,
    );
    verify_case(
        &mut cases,
        "pk-len-1983",
        "public key one byte short",
        &pk1s[..1983],
        PURPOSE,
        b"hello",
        &hello,
        Error::InvalidKey,
    );
    verify_case(
        &mut cases,
        "purpose-empty",
        "empty purpose",
        pk1s,
        b"",
        b"hello",
        &hello,
        Error::InvalidPurpose,
    );
    verify_case(
        &mut cases,
        "precedence-key-before-suite",
        "bad key length and unknown suite: the key is checked first",
        &pk1s[..1983],
        PURPOSE,
        b"hello",
        &with_suite(&hello, 0x0102),
        Error::InvalidKey,
    );

    // ---- verify: Ed25519 strictness (review F3) -------------------------------------------
    // Valid ML-DSA-65 half (deterministic ML-DSA over the same M' with sig-key-1's ML-DSA
    // seed), crafted Ed25519 key and signature. The expected result is exactly what
    // ed25519-dalek's verify_strict decides (canonical S, no small-order A or R, canonical
    // R, cofactorless equation); libsodium 1.0.18 to 1.0.22 decides the same.
    for case in ed25519_edge_cases(PURPOSE) {
        let det = sign_deterministic(priv1, PURPOSE, &case.message).expect("sign");
        let sig = [&det[..ml_end], &case.ed_signature[..]].concat();
        let pk = [&pk1s[..1952], &case.ed_public[..]].concat();
        let strict_ok = ed25519_dalek::VerifyingKey::from_bytes(&case.ed_public)
            .ok()
            .is_some_and(|vk| {
                let m_prime = pqc::hazmat::message_representative(PURPOSE, &case.message).unwrap();
                vk.verify_strict(
                    &m_prime,
                    &ed25519_dalek::Signature::from_bytes(&case.ed_signature),
                )
                .is_ok()
            });
        let expected = if strict_ok {
            json!({ "valid": true })
        } else {
            expect_err(Error::VerifyFailed)
        };
        cases.push(
            &format!("verify/{}", case.name),
            "verify",
            &format!("Ed25519 strictness: {}", case.comment),
            json!({ "public_key": h(&pk), "purpose": h(PURPOSE), "message": h(&case.message), "signature": h(&sig) }),
            expected,
        );
    }

    // ---- sign: errors (deterministic because they happen before signing) ---------------
    for (name, purpose) in &bad_purposes[..2] {
        cases.push(
            &format!("sign/purpose-{name}"),
            "sign",
            "invalid purpose label",
            json!({ "private_key": h(priv1), "purpose": h(purpose), "message": "00" }),
            expect_err(Error::InvalidPurpose),
        );
    }
    cases.push(
        "sign/private-len-63",
        "sign",
        "private key of the wrong length",
        json!({ "private_key": h(&priv1[..63]), "purpose": h(PURPOSE), "message": "00" }),
        expect_err(Error::InvalidKey),
    );

    // ---- key_id ---------------------------------------------------------------------------
    for (name, pk) in [("kem-key-1", pk1), ("sig-key-1", pk1s)] {
        cases.push(
            &format!("key_id/{name}"),
            "key_id",
            "SHA-256 of the raw public key bytes",
            json!({ "public_key": h(pk) }),
            json!({ "output": h(&pqc::key_id(pk).unwrap()) }),
        );
    }
    cases.push(
        "key_id/len-32",
        "key_id",
        "input is neither a seal (1216) nor a signature (1984) public key",
        json!({ "public_key": h(&pattern(32, 0)) }),
        expect_err(Error::InvalidKey),
    );

    json!({
        "schema": SCHEMA,
        "description": "Contract vectors for the pqc bindings: suite 0x0001 (HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305) and suite 0x0101 (RFC 10073 MLDSA65-Ed25519-SHA512). All byte strings are lower-case hex. See vectors/README.md.",
        "generator": "cargo run -p pqc --example gen-vectors",
        "suites": { "seal": "0x0001", "sign": "0x0101" },
        "kem_keys": kem_keys,
        "sig_keys": sig_keys,
        "signatures": signatures,
        "cases": cases.0,
    })
}

/// Serialises exactly as the committed file is written (pretty JSON plus a newline).
pub fn render(value: &Value) -> String {
    let mut out = serde_json::to_string_pretty(value).expect("json");
    out.push('\n');
    out
}

pub fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/pqc-v1.json")
}
