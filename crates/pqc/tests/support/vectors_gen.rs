//! Builds `vectors/pqc-v2.json` (schema in `vectors/README.md`). Shared by the
//! `gen-vectors` example, which writes the file, and by `tests/vectors.rs`, which checks
//! that regenerating reproduces the committed file byte for byte.
//!
//! Everything is deterministic except signing, which is hedged (ML-DSA `rnd` and the
//! RFC 6979 §3.6 extra input of ECDSA). Signatures are therefore produced once and kept: when
//! an existing file is given, a signature whose inputs are unchanged and that still verifies
//! is reused instead of re-signing.
//!
//! Every expected result is also asserted against the Rust core while building, so a case
//! whose comment and result disagree with the implementation makes the generator panic.

#![allow(dead_code)]

use pqc::Error;
use pqc::hazmat::{ENCAP_SEED_LEN, kem_encapsulate_export_with_encap_seed, seal_with_encap_seed};
use serde_json::{Map, Value, json};

pub const SCHEMA: &str = "pqc-vectors-v2";
const PURPOSE: &[u8] = b"pqc/vectors/v2";
const OTHER_PURPOSE: &[u8] = b"pqc/vectors/v3";

const MLKEM_EK: usize = 1568;
const MLKEM_CT: usize = 1568;
const MLDSA_PK: usize = 2592;
const MLDSA_SIG: usize = 4627;
const POINT: usize = 97;
const ENC: usize = MLKEM_CT + POINT;
/// Length of an uncompressed P-521 point and of a P-521 scalar (signature suite 0x0104).
const POINT521: usize = 133;
const SCALAR521: usize = 66;

/// The P-384 field prime p.
const P384_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";
/// The P-521 field prime p = 2^521 - 1 (66 bytes).
const P521_P: &str = "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
/// The P-521 group order n (66 bytes).
const P521_N: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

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

/// An MLKEM1024-P384 public key whose ML-KEM part fails the FIPS 203 modulus check: the
/// first 12-bit coefficient of t-hat is set to 4095 (>= q = 3329).
pub fn modulus_failing_public_key(valid: &[u8]) -> Vec<u8> {
    let mut pk = valid.to_vec();
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    pk
}

// ---- P-384 point encodings --------------------------------------------------------------

/// 97-byte strings that are not an uncompressed SEC1 encoding of a P-384 curve point, built
/// from the valid point `valid`. Every one is refused by the public-key checks and by `seal` as
/// part of a key, and by `open` as the P-384 part of `enc`.
pub fn p384_bad_points(valid: &[u8]) -> Vec<(&'static str, String, Vec<u8>)> {
    bad_points(valid, P384_P, "ecdh_secp384r1_ecpoint_test.json", POINT)
}

/// The same for a 133-byte P-521 point of a signature public key (suite 0x0104).
pub fn p521_bad_points(valid: &[u8]) -> Vec<(&'static str, String, Vec<u8>)> {
    bad_points(valid, P521_P, "ecdh_secp521r1_ecpoint_test.json", POINT521)
}

fn bad_points(
    valid: &[u8],
    p_hex: &str,
    wycheproof: &str,
    point_len: usize,
) -> Vec<(&'static str, String, Vec<u8>)> {
    assert_eq!((valid.len(), valid[0]), (point_len, 0x04));
    let coord = (point_len - 1) / 2;
    let p = hex::decode(p_hex).unwrap();
    assert_eq!(p.len(), coord);
    let (x, y) = (&valid[1..1 + coord], &valid[1 + coord..]);
    let mut off_curve = valid.to_vec();
    off_curve[point_len - 1] ^= 0x01;
    let hybrid_tag = 0x06 | (y[coord - 1] & 1);
    let invalid_curve = wycheproof_invalid_curve_point(wycheproof);
    assert_eq!(invalid_curve.len(), point_len);
    vec![
        (
            "off-curve",
            "y changed in its last bit: (x, y) does not satisfy the curve equation".to_string(),
            off_curve,
        ),
        (
            "x-equals-p",
            "x = p (not a reduced field element)".to_string(),
            [&[0x04u8][..], &p, y].concat(),
        ),
        (
            "y-equals-p",
            "y = p (not a reduced field element)".to_string(),
            [&[0x04u8][..], x, &p].concat(),
        ),
        (
            "zero-coordinates",
            "tag 0x04 with x = y = 0, which some libraries use to stand for the point at infinity; not a curve point".to_string(),
            [&[0x04u8][..], &vec![0u8; 2 * coord]].concat(),
        ),
        (
            "tag-0x00",
            format!("{point_len} zero bytes: the point at infinity is the single byte 0x00 in SEC1 and is never a valid key"),
            vec![0u8; point_len],
        ),
        (
            "tag-0x02",
            format!("compressed-point tag 0x02 with {} bytes after it: only uncompressed points are accepted", 2 * coord),
            [&[0x02u8][..], x, y].concat(),
        ),
        (
            "hybrid-tag",
            format!(
                "the same valid point in the X9.62 hybrid encoding (tag 0x{hybrid_tag:02x}), which some libraries (OpenSSL) accept: only tag 0x04 is accepted"
            ),
            [&[hybrid_tag][..], x, y].concat(),
        ),
        (
            "invalid-curve",
            format!("a point of another curve (Wycheproof {wycheproof}, first InvalidCurveAttack case)"),
            invalid_curve,
        ),
    ]
}

fn wycheproof_invalid_curve_point(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/third-party/wycheproof")
        .join(name);
    let file: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("wycheproof file"))
            .expect("json");
    for g in file["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            if t["flags"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f == "InvalidCurveAttack")
            {
                return hex::decode(t["public"].as_str().unwrap()).unwrap();
            }
        }
    }
    unreachable!("the file has InvalidCurveAttack cases")
}

/// The P-384 part of a seal public key replaced by `point`.
pub fn with_kem_point(pk: &[u8], point: &[u8]) -> Vec<u8> {
    [&pk[..MLKEM_EK], point].concat()
}

/// The P-521 part of a signature public key replaced by `point`.
pub fn with_sig_point(pk: &[u8], point: &[u8]) -> Vec<u8> {
    [&pk[..MLDSA_PK], point].concat()
}

/// The P-384 part of `enc` (`ct_T`) of a sealed message or export encapsulation replaced.
pub fn with_enc_point(frame: &[u8], point: &[u8]) -> Vec<u8> {
    [&frame[..2 + MLKEM_CT], point, &frame[2 + ENC..]].concat()
}

// ---- signature private keys -----------------------------------------------------------

const EC_PREFIX: [u8; 7] = [0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42];
const EC_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];

/// A 114-byte composite private key: ML-DSA-87 seed || RFC 5915 ECPrivateKey (RFC 10073 §4).
pub fn sig_private(ml_seed: &[u8], scalar: &[u8]) -> Vec<u8> {
    assert_eq!((ml_seed.len(), scalar.len()), (32, SCALAR521));
    [ml_seed, &EC_PREFIX, scalar, &EC_SUFFIX].concat()
}

/// A P-521 scalar of 66 bytes from a pattern; the top byte keeps only its lowest bit, so the
/// value (below 2^521) is below the group order n = 0x01ff...
fn scalar521(start: u8) -> Vec<u8> {
    let mut v = pattern(SCALAR521, start);
    v[0] &= 0x01;
    v
}

// ---- ECDSA DER helpers ----------------------------------------------------------------

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = if content.len() < 0x80 {
        vec![content.len() as u8]
    } else {
        assert!(content.len() < 0x100);
        vec![0x81, content.len() as u8]
    };
    [&[tag][..], &len, content].concat()
}

/// Length field at `der[at..]` (short form or `0x81 L`): (length, field size).
fn der_len(der: &[u8], at: usize) -> (usize, usize) {
    if der[at] < 0x80 {
        (der[at] as usize, 1)
    } else {
        assert_eq!(der[at], 0x81);
        (der[at + 1] as usize, 2)
    }
}

/// (r content, s content) of a DER Ecdsa-Sig-Value (lengths in short or `0x81` form).
fn der_split(der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    assert_eq!(der[0], 0x30);
    let (total, used) = der_len(der, 1);
    assert_eq!(total, der.len() - 1 - used);
    let mut at = 1 + used;
    let mut parts = Vec::new();
    for _ in 0..2 {
        assert_eq!(der[at], 0x02);
        let (l, u) = der_len(der, at + 1);
        parts.push(der[at + 1 + u..at + 1 + u + l].to_vec());
        at += 1 + u + l;
    }
    assert_eq!(at, der.len());
    (parts.remove(0), parts.remove(0))
}

fn der_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    der_tlv(0x30, &[der_tlv(0x02, r), der_tlv(0x02, s)].concat())
}

/// Big-endian value of a non-negative INTEGER content, left-padded to `len` bytes.
fn be(content: &[u8], len: usize) -> Vec<u8> {
    let v: Vec<u8> = content.iter().copied().skip_while(|&b| b == 0).collect();
    assert!(v.len() <= len);
    [vec![0u8; len - v.len()], v].concat()
}

/// Minimal non-negative INTEGER content of a big-endian value.
fn minimal(value: &[u8]) -> Vec<u8> {
    let first = value
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(value.len() - 1);
    let v = &value[first..];
    if v[0] & 0x80 != 0 {
        [&[0u8][..], v].concat()
    } else {
        v.to_vec()
    }
}

/// a - b for 66-byte big-endian values with a >= b.
fn sub66(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; SCALAR521];
    let mut borrow = 0i16;
    for i in (0..SCALAR521).rev() {
        let mut d = a[i] as i16 - b[i] as i16 - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    assert_eq!(borrow, 0);
    out
}

/// a + b for 66-byte big-endian values, as 67 bytes.
fn add66(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; SCALAR521 + 1];
    let mut carry = 0u16;
    for i in (0..SCALAR521).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        out[i + 1] = s as u8;
        carry = s >> 8;
    }
    out[0] = carry as u8;
    out
}

/// The same composite signature with the ECDSA `s` replaced by `n - s` (the other S form).
pub fn other_s_form(sig_body: &[u8]) -> Vec<u8> {
    let (ml, der) = sig_body.split_at(MLDSA_SIG);
    let (r, s) = der_split(der);
    let n = hex::decode(P521_N).unwrap();
    let s2 = minimal(&sub66(&n, &be(&s, SCALAR521)));
    [ml, &der_sig(&r, &s2)].concat()
}

/// Crafted ECDSA encodings of the ECDSA half `der` (r, s valid for the message):
/// (name, comment, replacement DER, expected error or `None` for valid).
fn ecdsa_variants(der: &[u8]) -> Vec<(&'static str, &'static str, Vec<u8>, Option<Error>)> {
    let (r, s) = der_split(der);
    // The signature under test has a SEQUENCE longer than 127 bytes: `30 81 LL ...`.
    assert_eq!((der[0], der[1]), (0x30, 0x81));
    let n = hex::decode(P521_N).unwrap();
    let n_int = minimal(&n);
    let (r66, s66) = (be(&r, SCALAR521), be(&s, SCALAR521));
    let content = &der[3..];
    // Length in the two-byte long form `0x82 0x00 LL`: not the minimal DER length.
    let mut long_form = vec![0x30, 0x82, 0x00, der[2]];
    long_form.extend_from_slice(content);
    let mut indefinite = vec![0x30, 0x80];
    indefinite.extend_from_slice(content);
    indefinite.extend_from_slice(&[0, 0]);
    let mut seq_short = der.to_vec();
    seq_short[2] -= 1;
    let mut seq_long = der.to_vec();
    seq_long[2] += 1;
    // Short form `LL` where `0x81 LL` is required (LL >= 0x80).
    let mut short_form = vec![0x30, der[2]];
    short_form.extend_from_slice(content);
    let r_too_long = [&[0x01u8][..], &r66].concat();
    let r_non_minimal = [&[0u8][..], &r].concat();
    let r_negative = if r[0] == 0 {
        r[1..].to_vec()
    } else {
        [&[0xffu8][..], &r].concat()
    };
    let mut bad_tag = der.to_vec();
    bad_tag[3] = 0x03;
    let s_high = minimal(&sub66(&n, &s66));
    vec![
        (
            "ecdsa-high-s",
            "ECDSA s replaced by n - s (high S): FIPS 186-5 ECDSA accepts both forms, so verify does (the signer emits low S); composite signatures are not strongly unforgeable",
            der_sig(&r, &s_high),
            None,
        ),
        (
            "ecdsa-raw-r-s",
            "ECDSA half as raw r || s (132 bytes, IEEE P1363) instead of DER: refused",
            [r66.clone(), s66.clone()].concat(),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-long-form-length",
            "SEQUENCE length in the two-byte long form (0x82 0x00 L) where DER needs the minimal 0x81 L: BER, not DER",
            long_form,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-short-form-length",
            "SEQUENCE length byte L (>= 0x80) without the 0x81 long-form marker: the bytes no longer parse",
            short_form,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-indefinite-length",
            "SEQUENCE with indefinite length (0x80 ... 00 00): BER, not DER",
            indefinite,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-trailing-byte",
            "one byte after the SEQUENCE",
            [der, &[0u8][..]].concat(),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-sequence-length-short",
            "SEQUENCE length one less than its content",
            seq_short,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-sequence-length-long",
            "SEQUENCE length one more than its content",
            seq_long,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-der-integer-tag",
            "first INTEGER tag 0x02 changed to 0x03",
            bad_tag,
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-non-minimal",
            "r with an extra leading zero byte (not minimal DER)",
            der_sig(&r_non_minimal, &s),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-negative",
            "r encoded as a negative INTEGER",
            der_sig(&r_negative, &s),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-67-bytes",
            "r as an INTEGER of 67 bytes (more than the 66 bytes of the field)",
            der_sig(&r_too_long, &s),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-zero",
            "r = 0",
            der_sig(&[0], &s),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-s-zero",
            "s = 0",
            der_sig(&r, &[0]),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-equals-n",
            "r = n (out of range)",
            der_sig(&n_int, &s),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-s-equals-n",
            "s = n (out of range)",
            der_sig(&r, &n_int),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-s-plus-n",
            "s + n (congruent to s mod n, but not below n): refused",
            der_sig(&r, &minimal(&add66(&s66, &n))),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-r-s-swapped",
            "r and s swapped",
            der_sig(&s, &r),
            Some(Error::VerifyFailed),
        ),
        (
            "ecdsa-empty-sequence",
            "ECDSA half is an empty SEQUENCE (30 00): the signature is shorter than 4637 bytes",
            vec![0x30, 0x00],
            Some(Error::Malformed),
        ),
    ]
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
    let point1 = pk1[MLKEM_EK..].to_vec();
    let bad_points = p384_bad_points(&point1);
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
    let zero_encap = h(&[0u8; ENCAP_SEED_LEN]);
    let bad_purposes: [(&str, Vec<u8>); 6] = [
        ("empty", vec![]),
        ("256-bytes", vec![b'p'; 256]),
        ("byte-0x7f", b"pqc/\x7f/v2".to_vec()),
        ("byte-0x1f", b"pqc/\x1f/v2".to_vec()),
        ("newline", b"pqc/vectors/v2\n".to_vec()),
        ("non-ascii", "pqc/caf\u{e9}/v2".as_bytes().to_vec()),
    ];
    for (name, purpose) in &bad_purposes {
        cases.push(
            &format!("seal/purpose-{name}"),
            "seal",
            "invalid purpose label",
            json!({ "public_key": h(pk1), "purpose": h(purpose), "aad": "", "plaintext": "00",
                    "encap_seed": zero_encap }),
            expect_err(Error::InvalidPurpose),
        );
    }
    let mut bad_pks: Vec<(String, String, Vec<u8>)> = vec![
        (
            "pk-len-1664".into(),
            "public key one byte short".into(),
            pk1[..1664].to_vec(),
        ),
        (
            "pk-len-1666".into(),
            "public key one byte long".into(),
            [pk1.as_slice(), &[0]].concat(),
        ),
        ("pk-empty".into(), "empty public key".into(), vec![]),
        (
            "pk-modulus".into(),
            "ML-KEM part fails the FIPS 203 encapsulation-key (modulus) check".into(),
            modulus_failing_public_key(pk1),
        ),
    ];
    for (name, comment, point) in &bad_points {
        bad_pks.push((
            format!("pk-p384-{name}"),
            format!("P-384 part of the public key: {comment}"),
            with_kem_point(pk1, point),
        ));
    }
    for (name, comment, pk) in &bad_pks {
        assert_eq!(
            pqc::seal(pk, PURPOSE, b"", b"00"),
            Err(Error::InvalidKey),
            "seal/{name}"
        );
        cases.push(
            &format!("seal/{name}"),
            "seal",
            comment,
            json!({ "public_key": h(pk), "purpose": h(PURPOSE), "aad": "", "plaintext": "00",
                    "encap_seed": zero_encap }),
            expect_err(Error::InvalidKey),
        );
    }
    cases.push(
        "seal/precedence-purpose-before-key",
        "seal",
        "both purpose and key are invalid: the purpose is checked first",
        json!({ "public_key": "", "purpose": "", "aad": "", "plaintext": "00",
                "encap_seed": zero_encap }),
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
        assert_eq!(
            pqc::open(seed, purpose, aad, sealed).map(|_| ()),
            Err(err),
            "open/{id}"
        );
        cases.push(
            &format!("open/{id}"),
            "open",
            comment,
            json!({ "seed": h(seed), "purpose": h(purpose), "aad": h(aad), "sealed": h(sealed) }),
            expect_err(err),
        );
    };
    let enc_end = 2 + ENC;
    open_case(
        &mut cases,
        "wrong-purpose",
        "opened under another purpose",
        seed1,
        OTHER_PURPOSE,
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
        ("flip-enc-mlkem-last", 2 + MLKEM_CT - 1),
        ("flip-enc-p384-x-first", 2 + MLKEM_CT + 1),
        ("flip-enc-p384-y-last", enc_end - 1),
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
    for (name, comment, point) in &bad_points {
        open_case(
            &mut cases,
            &format!("ct-p384-{name}"),
            &format!("P-384 part of enc: {comment}"),
            seed1,
            purpose,
            aad,
            &with_enc_point(sealed, point),
            Error::OpenFailed,
        );
    }
    open_case(
        &mut cases,
        "ct-p384-other-valid-point",
        "P-384 part of enc replaced by another valid point (the recipient's own public point): the shared secret changes",
        seed1,
        purpose,
        aad,
        &with_enc_point(sealed, &point1),
        Error::OpenFailed,
    );
    for (name, comment, suite) in [
        ("suite-0x0000", "unknown suite id", 0x0000u16),
        (
            "suite-0x0001-retired",
            "retired level-3 seal suite (X-Wing)",
            0x0001,
        ),
        (
            "suite-0x0003-retired",
            "retired level-3 export suite",
            0x0003,
        ),
        ("suite-0x0004-export", "the export suite", 0x0004),
        (
            "suite-0x0101-retired",
            "retired level-3 signature suite",
            0x0101,
        ),
        (
            "suite-0x0103-retired",
            "retired signature suite (ML-DSA-87 + ECDSA P-384, replaced by 0x0104)",
            0x0103,
        ),
        ("suite-0x0104-signature", "the signature suite", 0x0104),
        ("suite-0xffff", "unknown suite id", 0xffff),
    ] {
        open_case(
            &mut cases,
            name,
            &format!("suite id is not the built seal suite: {comment}"),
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
        "suite id 0x0002 changed to 0x0003",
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
        "len-2",
        "only the suite id 0x0002",
        seed1,
        purpose,
        aad,
        &sealed[..2],
        Error::Malformed,
    );
    open_case(
        &mut cases,
        "len-1682",
        "one byte shorter than the minimum 1683",
        seed1,
        purpose,
        aad,
        &sealed[..1682],
        Error::Malformed,
    );
    open_case(
        &mut cases,
        "truncated-1",
        "last byte removed (still at least 1683 bytes)",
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
        "bad key and retired suite: the key is checked first",
        &seed1[..31],
        purpose,
        aad,
        &with_suite(sealed, 0x0001),
        Error::InvalidKey,
    );
    open_case(
        &mut cases,
        "precedence-suite-before-length",
        "retired suite 0x0001 in a 2-byte input: the suite is checked before the length",
        seed1,
        purpose,
        aad,
        &[0x00, 0x01],
        Error::UnsupportedSuite,
    );

    // ---- signature keys -----------------------------------------------------------------
    let sig_privs = [
        sig_private(&pattern(32, 0x00), &scalar521(0x20)),
        sig_private(&pattern(32, 0x80), &scalar521(0x61)),
    ];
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
            "public key derived from the 114-byte private key (ML-DSA-87 seed || RFC 5915 ECPrivateKey)",
            json!({ "private_key": h(private) }),
            json!({ "output": h(pk) }),
        );
    }
    let priv1 = &sig_privs[0];
    let n = hex::decode(P521_N).unwrap();
    let mut bad_privs: Vec<(String, &str, Vec<u8>)> = Vec::new();
    for len in [0usize, 113, 115] {
        bad_privs.push((
            format!("private-len-{len}"),
            "private key of the wrong length",
            pattern(len, 0),
        ));
    }
    for (name, comment, index, value) in [
        (
            "private-ec-sequence-tag",
            "ECPrivateKey: SEQUENCE tag 0x30 changed to 0x31",
            32usize,
            0x31u8,
        ),
        (
            "private-ec-version-0",
            "ECPrivateKey: version 0 instead of 1",
            36,
            0x00,
        ),
        (
            "private-ec-octet-length",
            "ECPrivateKey: privateKey length 65 instead of 66",
            38,
            0x41,
        ),
        (
            "private-ec-curve-secp384r1",
            "ECPrivateKey: namedCurve secp384r1 (1.3.132.0.34) instead of secp521r1",
            113,
            0x22,
        ),
    ] {
        let mut bad = priv1.clone();
        bad[index] = value;
        bad_privs.push((name.to_string(), comment, bad));
    }
    bad_privs.push((
        "private-ec-scalar-zero".into(),
        "ECPrivateKey: the scalar is 0",
        sig_private(&priv1[..32], &[0u8; SCALAR521]),
    ));
    bad_privs.push((
        "private-ec-scalar-n".into(),
        "ECPrivateKey: the scalar is the group order n",
        sig_private(&priv1[..32], &n),
    ));
    for (name, comment, private) in &bad_privs {
        assert_eq!(
            pqc::sig_public_key(private),
            Err(Error::InvalidKey),
            "{name}"
        );
        cases.push(
            &format!("sig_public_key/{name}"),
            "sig_public_key",
            comment,
            json!({ "private_key": h(private) }),
            expect_err(Error::InvalidKey),
        );
    }

    // ---- signatures (hedged, produced once) and verify ----------------------------------
    let pk1s = &sig_pks[0];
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
            "hedged signature made once by the Rust core (low S)",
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
                       err: Option<Error>| {
        assert_eq!(
            pqc::verify(pk, purpose, message, sig),
            err.map_or(Ok(()), Err),
            "verify/{id}"
        );
        cases.push(
            &format!("verify/{id}"),
            "verify",
            comment,
            json!({ "public_key": h(pk), "purpose": h(purpose), "message": h(message), "signature": h(sig) }),
            err.map_or(json!({ "valid": true }), expect_err),
        );
    };
    let ml_end = 2 + MLDSA_SIG;
    let sig_bad_points = p521_bad_points(&pk1s[MLDSA_PK..]);
    verify_case(
        &mut cases,
        "wrong-purpose",
        "verified under another purpose",
        pk1s,
        OTHER_PURPOSE,
        b"hello",
        &hello,
        Some(Error::VerifyFailed),
    );
    verify_case(
        &mut cases,
        "wrong-message",
        "verified for another message",
        pk1s,
        PURPOSE,
        b"hellp",
        &hello,
        Some(Error::VerifyFailed),
    );
    verify_case(
        &mut cases,
        "wrong-key",
        "verified with another public key",
        &sig_pks[1],
        PURPOSE,
        b"hello",
        &hello,
        Some(Error::VerifyFailed),
    );
    for (name, index) in [
        ("flip-mldsa-first", 2),
        ("flip-mldsa-middle", 2 + MLDSA_SIG / 2),
        ("flip-mldsa-last", ml_end - 1),
        // DER: 30 81 LL 02 rl r (rl bytes) ...; the last byte of r is at offset 4 + rl.
        ("flip-ecdsa-r-last", ml_end + 4 + hello[ml_end + 4] as usize),
        ("flip-ecdsa-s-last", hello.len() - 1),
    ] {
        verify_case(
            &mut cases,
            name,
            "one bit flipped in this field",
            pk1s,
            PURPOSE,
            b"hello",
            &flip(&hello, index),
            Some(Error::VerifyFailed),
        );
    }
    let ml_valid_ec_invalid = [&hello[..ml_end], &other[ml_end..]].concat();
    verify_case(
        &mut cases,
        "mldsa-valid-ecdsa-invalid",
        "valid ML-DSA half, ECDSA half from a signature over another message",
        pk1s,
        PURPOSE,
        b"hello",
        &ml_valid_ec_invalid,
        Some(Error::VerifyFailed),
    );
    let ml_invalid_ec_valid = [&other[..ml_end], &hello[ml_end..]].concat();
    verify_case(
        &mut cases,
        "mldsa-invalid-ecdsa-valid",
        "ML-DSA half from a signature over another message, valid ECDSA half",
        pk1s,
        PURPOSE,
        b"hello",
        &ml_invalid_ec_valid,
        Some(Error::VerifyFailed),
    );
    for (name, comment, point) in &sig_bad_points {
        verify_case(
            &mut cases,
            &format!("pk-p521-{name}"),
            &format!("P-521 part of the public key: {comment}"),
            &with_sig_point(pk1s, point),
            PURPOSE,
            b"hello",
            &hello,
            Some(Error::VerifyFailed),
        );
    }
    for (name, comment, suite) in [
        ("suite-0x0000", "unknown suite id", 0x0000u16),
        ("suite-0x0002-seal", "the seal suite", 0x0002),
        (
            "suite-0x0101-retired",
            "retired level-3 signature suite (ML-DSA-65 + Ed25519)",
            0x0101,
        ),
        ("suite-0x0102-reserved", "reserved suite id", 0x0102),
        (
            "suite-0x0103-retired",
            "retired signature suite (ML-DSA-87 + ECDSA P-384, replaced by 0x0104)",
            0x0103,
        ),
        ("suite-0x0105", "unassigned signature-range id", 0x0105),
        ("suite-0x0001-retired", "retired level-3 seal suite", 0x0001),
    ] {
        verify_case(
            &mut cases,
            name,
            &format!("suite id is not the built signature suite: {comment}"),
            pk1s,
            PURPOSE,
            b"hello",
            &with_suite(&hello, suite),
            Some(Error::UnsupportedSuite),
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
        Some(Error::Malformed),
    );
    verify_case(
        &mut cases,
        "len-1",
        "shorter than the suite id",
        pk1s,
        PURPOSE,
        b"hello",
        &hello[..1],
        Some(Error::Malformed),
    );
    verify_case(
        &mut cases,
        "len-4636",
        "one byte shorter than the minimum 4637 (suite id, ML-DSA-87 signature, 8-byte DER)",
        pk1s,
        PURPOSE,
        b"hello",
        &hello[..4636],
        Some(Error::Malformed),
    );
    verify_case(
        &mut cases,
        "len-4769",
        "one byte longer than the maximum 4768",
        pk1s,
        PURPOSE,
        b"hello",
        &[hello.as_slice(), &vec![0u8; 4769 - hello.len()]].concat(),
        Some(Error::Malformed),
    );
    verify_case(
        &mut cases,
        "truncated-1",
        "last byte removed (the DER no longer matches its length)",
        pk1s,
        PURPOSE,
        b"hello",
        &hello[..hello.len() - 1],
        Some(Error::VerifyFailed),
    );
    verify_case(
        &mut cases,
        "appended-1",
        "one byte appended (trailing data after the DER SEQUENCE; if the signature already has the maximum length 4768 the length check refuses it first)",
        pk1s,
        PURPOSE,
        b"hello",
        &[hello.as_slice(), &[0]].concat(),
        Some(if hello.len() == 4768 {
            Error::Malformed
        } else {
            Error::VerifyFailed
        }),
    );
    verify_case(
        &mut cases,
        "pk-len-2724",
        "public key one byte short",
        &pk1s[..2724],
        PURPOSE,
        b"hello",
        &hello,
        Some(Error::InvalidKey),
    );
    verify_case(
        &mut cases,
        "pk-seal-key",
        "a seal public key (1665 bytes)",
        pk1,
        PURPOSE,
        b"hello",
        &hello,
        Some(Error::InvalidKey),
    );
    verify_case(
        &mut cases,
        "purpose-empty",
        "empty purpose",
        pk1s,
        b"",
        b"hello",
        &hello,
        Some(Error::InvalidPurpose),
    );
    verify_case(
        &mut cases,
        "precedence-key-before-suite",
        "bad key length and retired suite: the key is checked first",
        &pk1s[..2724],
        PURPOSE,
        b"hello",
        &with_suite(&hello, 0x0101),
        Some(Error::InvalidKey),
    );
    verify_case(
        &mut cases,
        "precedence-suite-before-length",
        "retired suite in a 2-byte signature: the suite is checked before the length",
        pk1s,
        PURPOSE,
        b"hello",
        &[0x01, 0x01],
        Some(Error::UnsupportedSuite),
    );

    // ---- verify: ECDSA encoding strictness ------------------------------------------------
    // The ML-DSA-87 half stays valid; only the ECDSA DER changes.
    for (name, comment, der, err) in ecdsa_variants(&hello[ml_end..]) {
        let sig = [&hello[..ml_end], &der[..]].concat();
        // A variant that makes the whole signature longer than 4768 bytes (possible for the
        // longer forms of a 138-byte DER) is caught by the length check first.
        let err = if err.is_some() && !(4637..=4768).contains(&sig.len()) {
            Some(Error::Malformed)
        } else {
            err
        };
        verify_case(
            &mut cases, name, comment, pk1s, PURPOSE, b"hello", &sig, err,
        );
    }

    // ---- verify: the RFC 10073 example (low S) and its high-S twin ------------------------
    {
        use base64::Engine as _;
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/third-party/rfc10073/testvectors.json");
        let file: Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("rfc10073")).unwrap();
        let b64 = |v: &Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str().unwrap())
                .unwrap()
        };
        let tc = file["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"] == "id-MLDSA87-ECDSA-P521-SHA512")
            .unwrap();
        let (m, ctx, pk, sk) = (
            b64(&file["m"]),
            b64(&file["ctx"]),
            b64(&tc["pk"]),
            b64(&tc["sk"]),
        );
        let body = b64(&tc["sWithContext"]);
        let sig = [&[0x01u8, 0x04][..], &body].concat();
        cases.push(
            "sig_public_key/rfc10073",
            "sig_public_key",
            "RFC 10073 Appendix E id-MLDSA87-ECDSA-P521-SHA512: sk to pk",
            json!({ "private_key": h(&sk) }),
            json!({ "output": h(&pk) }),
        );
        verify_case(
            &mut cases,
            "rfc10073-with-context",
            "RFC 10073 Appendix E id-MLDSA87-ECDSA-P521-SHA512, sWithContext (ctx is a valid purpose); its ECDSA half is low S",
            &pk,
            &ctx,
            &m,
            &sig,
            None,
        );
        let twin = [&[0x01u8, 0x04][..], &other_s_form(&body)].concat();
        verify_case(
            &mut cases,
            "rfc10073-with-context-high-s",
            "the RFC 10073 signature with the ECDSA s replaced by n - s (high S): also valid",
            &pk,
            &ctx,
            &m,
            &twin,
            None,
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
    for (name, comment, private) in [
        (
            "private-len-113",
            "private key of the wrong length",
            priv1[..113].to_vec(),
        ),
        (
            "private-ec-scalar-zero",
            "ECPrivateKey with the scalar 0",
            sig_private(&priv1[..32], &[0u8; SCALAR521]),
        ),
    ] {
        assert_eq!(
            pqc::sign(&private, PURPOSE, b"\x00"),
            Err(Error::InvalidKey)
        );
        cases.push(
            &format!("sign/{name}"),
            "sign",
            comment,
            json!({ "private_key": h(&private), "purpose": h(PURPOSE), "message": "00" }),
            expect_err(Error::InvalidKey),
        );
    }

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
    for len in [32usize, 1216, 1984, 2689] {
        cases.push(
            &format!("key_id/len-{len}"),
            "key_id",
            "input is neither a seal (1665) nor a signature (2725) public key (1216 and 1984 were the retired level-3 sizes, 2689 the retired P-384 signature key size)",
            json!({ "public_key": h(&pattern(len, 0)) }),
            expect_err(Error::InvalidKey),
        );
    }

    // ---- check_kem_public_key (G4) ---------------------------------------------------------
    let check_kem = |cases: &mut Cases, id: &str, comment: &str, pk: &[u8], err: Option<Error>| {
        let got = pqc::check_kem_public_key(pk);
        assert_eq!(got, err.map_or(Ok(()), Err), "{id}");
        // Exactly seal's verdict on the key.
        assert_eq!(
            got,
            pqc::seal(pk, PURPOSE, b"", b"").map(|_| ()),
            "{id}: check and seal disagree"
        );
        cases.push(
            &format!("check_kem_public_key/{id}"),
            "check_kem_public_key",
            comment,
            json!({ "public_key": h(pk) }),
            err.map_or(json!({ "valid": true }), expect_err),
        );
    };
    for (i, pk) in kem_pks.iter().enumerate() {
        check_kem(
            &mut cases,
            &format!("ok-{}", i + 1),
            "a derived public key",
            pk,
            None,
        );
    }
    for (name, comment, pk) in &bad_pks {
        check_kem(&mut cases, name, comment, pk, Some(Error::InvalidKey));
    }
    check_kem(
        &mut cases,
        "swapped-layout",
        "the same key in the wrong layout P-384 (97) || ML-KEM (1568): the first 1568 bytes fail the modulus check and the last 97 are not a point",
        &[&pk1[MLKEM_EK..], &pk1[..MLKEM_EK]].concat(),
        Some(Error::InvalidKey),
    );
    check_kem(
        &mut cases,
        "sig-key",
        "a signature public key (2725 bytes)",
        pk1s,
        Some(Error::InvalidKey),
    );

    // ---- check_sig_public_key (G4) ---------------------------------------------------------
    let check_sig = |cases: &mut Cases, id: &str, comment: &str, pk: &[u8], err: Option<Error>| {
        assert_eq!(
            pqc::check_sig_public_key(pk),
            err.map_or(Ok(()), Err),
            "{id}"
        );
        cases.push(
            &format!("check_sig_public_key/{id}"),
            "check_sig_public_key",
            comment,
            json!({ "public_key": h(pk) }),
            err.map_or(json!({ "valid": true }), expect_err),
        );
    };
    for (i, pk) in sig_pks.iter().enumerate() {
        check_sig(
            &mut cases,
            &format!("ok-{}", i + 1),
            "a derived public key",
            pk,
            None,
        );
    }
    check_sig(
        &mut cases,
        "len-2724",
        "public key one byte short",
        &pk1s[..2724],
        Some(Error::InvalidKey),
    );
    check_sig(
        &mut cases,
        "len-2726",
        "public key one byte long",
        &[pk1s.as_slice(), &[0]].concat(),
        Some(Error::InvalidKey),
    );
    check_sig(
        &mut cases,
        "kem-key",
        "a seal public key (1665 bytes)",
        pk1,
        Some(Error::InvalidKey),
    );
    check_sig(
        &mut cases,
        "swapped-layout",
        "the same key in the wrong layout P-521 (133) || ML-DSA-87 (2592): the last 133 bytes are not a point",
        &[&pk1s[MLDSA_PK..], &pk1s[..MLDSA_PK]].concat(),
        Some(Error::InvalidKey),
    );
    for (name, comment, point) in &sig_bad_points {
        check_sig(
            &mut cases,
            &format!("p521-{name}"),
            &format!("P-521 part: {comment}"),
            &with_sig_point(pk1s, point),
            Some(Error::InvalidKey),
        );
    }

    // ---- kem_encapsulate_export / kem_decapsulate_export (G5, suite 0x0004) -----------------
    let mut exported = Vec::new();
    for (n, (name, comment, purpose, len)) in [
        ("len-32", "32-byte secret", PURPOSE.to_vec(), 32usize),
        ("len-16", "shortest secret (16 bytes)", PURPOSE.to_vec(), 16),
        ("len-64", "longest secret (64 bytes)", PURPOSE.to_vec(), 64),
        (
            "purpose-255",
            "purpose of the maximum length 255",
            long_purpose.clone(),
            32,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut encap_seed = [0u8; ENCAP_SEED_LEN];
        encap_seed.copy_from_slice(&pattern(ENCAP_SEED_LEN, 0x90 + n as u8));
        let (frame, secret) =
            kem_encapsulate_export_with_encap_seed(pk1, &purpose, len, &encap_seed)
                .expect("export");
        cases.push(
            &format!("kem_encapsulate_export/{name}"),
            "kem_encapsulate_export",
            comment,
            json!({ "public_key": h(pk1), "purpose": h(&purpose), "length": len, "encap_seed": h(&encap_seed) }),
            json!({ "output": { "encapsulation": h(&frame), "secret": h(&secret) } }),
        );
        cases.push(
            &format!("kem_decapsulate_export/{name}"),
            "kem_decapsulate_export",
            comment,
            json!({ "seed": h(seed1), "purpose": h(&purpose), "encapsulation": h(&frame), "length": len }),
            json!({ "output": h(&secret) }),
        );
        exported.push((purpose, len, frame, secret));
    }
    let enc_export_err = |cases: &mut Cases,
                          id: &str,
                          comment: &str,
                          pk: &[u8],
                          purpose: &[u8],
                          len: usize,
                          err: Error| {
        assert_eq!(
            pqc::kem_encapsulate_export(pk, purpose, len).map(|_| ()),
            Err(err),
            "kem_encapsulate_export/{id}"
        );
        cases.push(
            &format!("kem_encapsulate_export/{id}"),
            "kem_encapsulate_export",
            comment,
            json!({ "public_key": h(pk), "purpose": h(purpose), "length": len, "encap_seed": zero_encap }),
            expect_err(err),
        );
    };
    enc_export_err(
        &mut cases,
        "purpose-empty",
        "empty purpose",
        pk1,
        b"",
        32,
        Error::InvalidPurpose,
    );
    enc_export_err(
        &mut cases,
        "purpose-non-ascii",
        "invalid purpose label",
        pk1,
        &bad_purposes[5].1,
        32,
        Error::InvalidPurpose,
    );
    for len in [0usize, 15, 65, 8160] {
        enc_export_err(
            &mut cases,
            &format!("length-{len}"),
            "secret length outside 16..=64",
            pk1,
            PURPOSE,
            len,
            Error::InvalidLength,
        );
    }
    enc_export_err(
        &mut cases,
        "pk-len-1664",
        "public key one byte short",
        &pk1[..1664],
        PURPOSE,
        32,
        Error::InvalidKey,
    );
    enc_export_err(
        &mut cases,
        "pk-modulus",
        "ML-KEM part fails the encapsulation-key check",
        &modulus_failing_public_key(pk1),
        PURPOSE,
        32,
        Error::InvalidKey,
    );
    enc_export_err(
        &mut cases,
        "pk-p384-off-curve",
        "P-384 part of the public key is not on the curve",
        &with_kem_point(pk1, &bad_points[0].2),
        PURPOSE,
        32,
        Error::InvalidKey,
    );
    enc_export_err(
        &mut cases,
        "pk-p384-hybrid-tag",
        "P-384 part of the public key in the hybrid encoding",
        &with_kem_point(pk1, &bad_points[6].2),
        PURPOSE,
        32,
        Error::InvalidKey,
    );
    enc_export_err(
        &mut cases,
        "precedence-purpose-before-length",
        "invalid purpose and length: the purpose is checked first",
        b"",
        b"",
        0,
        Error::InvalidPurpose,
    );
    enc_export_err(
        &mut cases,
        "precedence-length-before-key",
        "invalid length and key: the length is checked first",
        b"",
        PURPOSE,
        0,
        Error::InvalidLength,
    );

    let (purpose, len, frame, secret) = exported[0].clone();
    let dec_case = |cases: &mut Cases,
                    id: &str,
                    comment: &str,
                    seed: &[u8],
                    purpose: &[u8],
                    frame: &[u8],
                    len: usize,
                    expected: Value| {
        if let Some(e) = expected.get("error") {
            assert_eq!(
                pqc::kem_decapsulate_export(seed, purpose, frame, len)
                    .map(|_| ())
                    .map_err(|e| e.name()),
                Err(e.as_str().unwrap()),
                "kem_decapsulate_export/{id}"
            );
        }
        cases.push(
            &format!("kem_decapsulate_export/{id}"),
            "kem_decapsulate_export",
            comment,
            json!({ "seed": h(seed), "purpose": h(purpose), "encapsulation": h(frame), "length": len }),
            expected,
        );
    };
    // Implicit rejection: no error, a different secret (pinned so every binding agrees).
    let other = |seed: &[u8], p: &[u8], f: &[u8], l: usize| {
        let out = pqc::kem_decapsulate_export(seed, p, f, l).expect("implicit rejection");
        assert_ne!(&out[..out.len().min(len)], &secret[..len.min(out.len())]);
        json!({ "output": h(&out) })
    };
    dec_case(
        &mut cases,
        "wrong-purpose",
        "another purpose: no error, an unrelated secret",
        seed1,
        OTHER_PURPOSE,
        &frame,
        len,
        other(seed1, OTHER_PURPOSE, &frame, len),
    );
    dec_case(
        &mut cases,
        "wrong-seed",
        "another recipient's seed: no error, an unrelated secret",
        &kem_seeds[1],
        &purpose,
        &frame,
        len,
        other(&kem_seeds[1], &purpose, &frame, len),
    );
    dec_case(
        &mut cases,
        "other-length",
        "length 33 instead of 32: the length is bound, an unrelated secret",
        seed1,
        &purpose,
        &frame,
        33,
        other(seed1, &purpose, &frame, 33),
    );
    let bad = flip(&frame, 2);
    dec_case(
        &mut cases,
        "flip-enc-mlkem-first",
        "one bit flipped in the ML-KEM part of enc: implicit rejection, an unrelated secret and no error",
        seed1,
        &purpose,
        &bad,
        len,
        other(seed1, &purpose, &bad, len),
    );
    let other_point = with_enc_point(&frame, &point1);
    dec_case(
        &mut cases,
        "ct-p384-other-valid-point",
        "P-384 part of enc replaced by another valid point: no error, an unrelated secret",
        seed1,
        &purpose,
        &other_point,
        len,
        other(seed1, &purpose, &other_point, len),
    );
    dec_case(
        &mut cases,
        "flip-enc-p384-y-last",
        "one bit flipped in the last byte of the P-384 part of enc: not a curve point, refused as in open",
        seed1,
        &purpose,
        &flip(&frame, frame.len() - 1),
        len,
        expect_err(Error::OpenFailed),
    );
    for (name, comment, point) in &bad_points {
        dec_case(
            &mut cases,
            &format!("ct-p384-{name}"),
            &format!("P-384 part of enc: {comment}; refused as in open"),
            seed1,
            &purpose,
            &with_enc_point(&frame, point),
            len,
            expect_err(Error::OpenFailed),
        );
    }
    dec_case(
        &mut cases,
        "purpose-empty",
        "empty purpose",
        seed1,
        b"",
        &frame,
        len,
        expect_err(Error::InvalidPurpose),
    );
    dec_case(
        &mut cases,
        "length-15",
        "secret length outside 16..=64",
        seed1,
        &purpose,
        &frame,
        15,
        expect_err(Error::InvalidLength),
    );
    dec_case(
        &mut cases,
        "length-65",
        "secret length outside 16..=64",
        seed1,
        &purpose,
        &frame,
        65,
        expect_err(Error::InvalidLength),
    );
    dec_case(
        &mut cases,
        "seed-len-31",
        "seed of the wrong length",
        &seed1[..31],
        &purpose,
        &frame,
        len,
        expect_err(Error::InvalidKey),
    );
    dec_case(
        &mut cases,
        "len-0",
        "empty encapsulation",
        seed1,
        &purpose,
        b"",
        len,
        expect_err(Error::Malformed),
    );
    dec_case(
        &mut cases,
        "len-1",
        "shorter than the suite id",
        seed1,
        &purpose,
        &frame[..1],
        len,
        expect_err(Error::Malformed),
    );
    dec_case(
        &mut cases,
        "len-1666",
        "one byte short",
        seed1,
        &purpose,
        &frame[..1666],
        len,
        expect_err(Error::Malformed),
    );
    dec_case(
        &mut cases,
        "appended-1",
        "one byte appended",
        seed1,
        &purpose,
        &[frame.as_slice(), &[0]].concat(),
        len,
        expect_err(Error::Malformed),
    );
    let (_, _, _, sealed_hello) = &sealed_ok[1];
    dec_case(
        &mut cases,
        "suite-0x0002-seal",
        "the first 1667 bytes of a sealed message (suite 0x0002)",
        seed1,
        &purpose,
        &sealed_hello[..2 + ENC],
        len,
        expect_err(Error::UnsupportedSuite),
    );
    for (name, comment, suite) in [
        (
            "suite-0x0003-retired",
            "retired level-3 export suite",
            0x0003u16,
        ),
        ("suite-0x0005", "unknown suite id", 0x0005),
    ] {
        dec_case(
            &mut cases,
            name,
            comment,
            seed1,
            &purpose,
            &with_suite(&frame, suite),
            len,
            expect_err(Error::UnsupportedSuite),
        );
    }
    dec_case(
        &mut cases,
        "precedence-length-before-seed",
        "invalid length and seed: the length is checked first",
        &seed1[..31],
        &purpose,
        &frame,
        0,
        expect_err(Error::InvalidLength),
    );
    dec_case(
        &mut cases,
        "precedence-seed-before-suite",
        "invalid seed and retired suite: the seed is checked first",
        &seed1[..31],
        &purpose,
        &with_suite(&frame, 0x0003),
        len,
        expect_err(Error::InvalidKey),
    );

    json!({
        "schema": SCHEMA,
        "description": "Contract vectors for the pqc bindings, security level 5: suite 0x0002 (HPKE base, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM), suite 0x0004 (HPKE base exporter, MLKEM1024-P384 / HKDF-SHA384 / export-only) and suite 0x0104 (RFC 10073 id-MLDSA87-ECDSA-P521-SHA512), and public-key checks. The suites 0x0001, 0x0003, 0x0101 (level 3) and 0x0103 (ML-DSA-87 + ECDSA P-384) are retired (UnsupportedSuite). All byte strings are lower-case hex; lengths are numbers. See vectors/README.md.",
        "generator": "cargo run -p pqc --example gen-vectors",
        "suites": { "seal": "0x0002", "export": "0x0004", "sign": "0x0104" },
        "retired_suites": ["0x0001", "0x0003", "0x0101", "0x0103"],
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
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/pqc-v2.json")
}
