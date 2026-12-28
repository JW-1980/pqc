//! Robustness of every operation that parses untrusted bytes: random, truncated, extended,
//! bit-flipped and spliced inputs must give an error (or, where the format has no redundancy,
//! exactly the result an independent rule predicts) and must never panic or be accepted.
//!
//! These are property tests, not coverage-guided fuzzing. The input generator is deterministic,
//! but the valid ciphertexts and signatures that some tests alter are made with OS randomness,
//! so their bytes differ from run to run. They
//! run in the normal suite on stable Rust. Longer runs, from the environment:
//!
//! * `PQC_FUZZ_ROUNDS`: rounds per test (default 300);
//! * `PQC_FUZZ_SEED`: number that selects another input sequence (default 0).
//!
//! A panic inside pqc fails the test. To retry one, run the same test with the same seed and at
//! least as many rounds; a failure that depends on the randomised bytes may not come back. The
//! failure message of an assertion contains the round.

use pqc::suites::*;
use pqc::{EcdsaSignatureFormat, Error};
use sha2::{Digest, Sha256};

const P: &[u8] = b"pqc/robustness/v1";
const KEM_SEED: [u8; 32] = [0x31; 32];
/// Offset of the P-384 point in a seal public key, and of the P-521 point in a signature key.
const P384_AT: usize = 1568;
const P521_AT: usize = MLDSA87_PUBLIC_KEY_LEN;

// ------------------------------------------------------------------------- input generator

/// SHA-256 in counter mode over the test's name and `PQC_FUZZ_SEED`: the same generator output
/// on every machine, and no extra dependency.
struct Gen {
    prefix: Vec<u8>,
    counter: u64,
    block: Vec<u8>,
}

impl Gen {
    fn new(test: &str) -> Self {
        let seed = std::env::var("PQC_FUZZ_SEED").unwrap_or_else(|_| "0".into());
        Gen {
            prefix: format!("{test}/{seed}/").into_bytes(),
            counter: 0,
            block: Vec::new(),
        }
    }

    fn byte(&mut self) -> u8 {
        if self.block.is_empty() {
            let mut h = Sha256::new();
            h.update(&self.prefix);
            h.update(self.counter.to_be_bytes());
            self.block = h.finalize().to_vec();
            self.counter += 1;
        }
        self.block.pop().unwrap()
    }

    /// A number in `0..n` (the modulo bias does not matter here).
    fn below(&mut self, n: usize) -> usize {
        let v = u64::from_be_bytes(std::array::from_fn(|_| self.byte()));
        (v % n as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.byte()).collect()
    }

    /// Changes `valid` in one to three random ways: bit flips, byte overwrites with boundary
    /// values, truncation, extension, removal or insertion in the middle, a random run.
    /// The result always differs from `valid`.
    fn mutate(&mut self, valid: &[u8]) -> Vec<u8> {
        loop {
            let mut out = valid.to_vec();
            for _ in 0..1 + self.below(3) {
                let at = self.below(out.len().max(1));
                match self.below(8) {
                    _ if out.is_empty() => out = self.bytes(3),
                    0..=2 => out[at] ^= 1 << self.below(8),
                    3 => out[at] = [0x00, 0x01, 0x7f, 0x80, 0xff][self.below(5)],
                    4 => out.truncate(at),
                    5 => {
                        let n = 1 + self.below(40);
                        out.extend(self.bytes(n));
                    }
                    6 => {
                        if self.below(2) == 0 {
                            out.remove(at);
                        } else {
                            out.insert(at, self.byte());
                        }
                    }
                    _ => {
                        let end = (at + 1 + self.below(64)).min(out.len());
                        let run = self.bytes(end - at);
                        out[at..end].copy_from_slice(&run);
                    }
                }
            }
            if out != valid {
                return out;
            }
        }
    }

    /// [`Gen::mutate`] restricted to `range`, keeping the total length.
    fn mutate_in(&mut self, valid: &[u8], range: std::ops::Range<usize>) -> Vec<u8> {
        loop {
            let mut out = valid.to_vec();
            for _ in 0..1 + self.below(3) {
                let at = range.start + self.below(range.len());
                match self.below(3) {
                    0 => out[at] ^= 1 << self.below(8),
                    1 => out[at] = [0x00, 0x01, 0x7f, 0x80, 0xff][self.below(5)],
                    _ => out[at] = self.byte(),
                }
            }
            if out != valid {
                return out;
            }
        }
    }

    /// Random bytes of a random length up to `max`, half of the time starting with `header`.
    fn random_input(&mut self, header: &[u8], max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        let mut out = self.bytes(len);
        if self.below(2) == 0 {
            out.splice(..header.len().min(len), header.iter().copied());
        }
        out
    }
}

fn rounds() -> usize {
    std::env::var("PQC_FUZZ_ROUNDS").map_or(300, |v| v.parse().expect("PQC_FUZZ_ROUNDS"))
}

// ------------------------------------------------------------------------- fixtures

fn kem_pk() -> Vec<u8> {
    pqc::kem_public_key(&KEM_SEED).unwrap()
}

fn sig_private_with(seed: &[u8; 32], scalar: &[u8]) -> Vec<u8> {
    let prefix = [0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42];
    let suffix = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    [&seed[..], &prefix, scalar, &suffix].concat()
}

fn sig_private() -> Vec<u8> {
    let mut scalar = [0x29u8; 66];
    scalar[0] = 0;
    sig_private_with(&[0x42; 32], &scalar)
}

/// The order n of P-521 (SP 800-186 §3.2.1.5), 66 bytes big-endian.
fn p521_n() -> Vec<u8> {
    hex::decode(concat!(
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51",
        "868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409"
    ))
    .unwrap()
}

/// `1 <= v < n` for a big-endian integer of any length without the use of a library.
fn in_scalar_range(v: &[u8]) -> bool {
    let first = v.iter().position(|b| *b != 0);
    let Some(first) = first else { return false };
    let v = &v[first..];
    if v.len() > 66 {
        return false;
    }
    let padded = [vec![0; 66 - v.len()], v.to_vec()].concat();
    padded < p521_n()
}

// ------------------------------------------------------------------------- seal / open

fn assert_not_opened(aad: &[u8], sealed: &[u8], context: &str) {
    let result = pqc::open(&KEM_SEED, P, aad, sealed);
    let expected = if sealed.len() < SUITE_ID_LEN {
        Error::Malformed
    } else if sealed[..2] != SEAL_SUITE_ID.to_be_bytes() {
        Error::UnsupportedSuite
    } else if sealed.len() < SEAL_OVERHEAD {
        Error::Malformed
    } else {
        Error::OpenFailed
    };
    assert_eq!(result.map(|_| ()), Err(expected), "{context}");
}

#[test]
fn open_refuses_every_damaged_message() {
    let mut g = Gen::new("open");
    let sealed = pqc::seal(&kem_pk(), P, b"aad", b"a short plaintext").unwrap();
    assert!(pqc::open(&KEM_SEED, P, b"aad", &sealed).is_ok());
    for len in 0..sealed.len() {
        assert_not_opened(b"aad", &sealed[..len], &format!("truncated to {len}"));
    }
    for i in 0..rounds() {
        assert_not_opened(b"aad", &g.mutate(&sealed), &format!("round {i}: mutated"));
        let point = g.mutate_in(&sealed, 2 + P384_AT..2 + SEAL_ENC_LEN);
        assert_not_opened(b"aad", &point, &format!("round {i}: P-384 part"));
        let random = g.random_input(&SEAL_SUITE_ID.to_be_bytes(), 2 * SEAL_OVERHEAD);
        assert_not_opened(b"aad", &random, &format!("round {i}: random"));
        // A valid message with a different aad or purpose.
        assert_not_opened(&g.mutate(b"aad"), &sealed, &format!("round {i}: aad"));
        let purpose = g.mutate(P);
        let result = pqc::open(&KEM_SEED, &purpose, b"aad", &sealed).map(|_| ());
        let printable = purpose.iter().all(|b| (0x20..=0x7e).contains(b));
        let expected = if printable && (1..=255).contains(&purpose.len()) {
            Error::OpenFailed
        } else {
            Error::InvalidPurpose
        };
        assert_eq!(result, Err(expected), "round {i}: purpose");
        // A private seed of any length.
        let seed = g.mutate(&KEM_SEED);
        let expected = if seed.len() == 32 {
            Error::OpenFailed
        } else {
            Error::InvalidKey
        };
        let result = pqc::open(&seed, P, b"aad", &sealed).map(|_| ());
        assert_eq!(result, Err(expected), "round {i}: seed");
    }
}

/// ML-KEM rejects implicitly, so a damaged encapsulation of the right form gives a secret, but
/// never the sender's.
#[test]
fn export_never_gives_the_senders_secret_for_a_damaged_encapsulation() {
    let mut g = Gen::new("export");
    let (enc, secret) = pqc::kem_encapsulate_export(&kem_pk(), P, 32).unwrap();
    assert_eq!(
        pqc::kem_decapsulate_export(&KEM_SEED, P, &enc, 32).unwrap(),
        secret
    );
    let check = |input: &[u8], context: &str| {
        let result = pqc::kem_decapsulate_export(&KEM_SEED, P, input, 32);
        if input.len() >= 2 && input[..2] != EXPORT_SUITE_ID.to_be_bytes() {
            assert_eq!(result.unwrap_err(), Error::UnsupportedSuite, "{context}");
        } else if input.len() != EXPORT_ENCAPSULATION_LEN {
            assert_eq!(result.unwrap_err(), Error::Malformed, "{context}");
        } else if input[2 + P384_AT..] != enc[2 + P384_AT..] {
            assert_eq!(result.unwrap_err(), Error::OpenFailed, "{context}");
        } else {
            assert_ne!(result.unwrap(), secret, "{context}");
        }
    };
    for len in 0..enc.len() {
        check(&enc[..len], &format!("truncated to {len}"));
    }
    for i in 0..rounds() {
        check(&g.mutate(&enc), &format!("round {i}: mutated"));
        let ml_kem = g.mutate_in(&enc, 2..2 + P384_AT);
        check(&ml_kem, &format!("round {i}: ML-KEM part"));
        let point = g.mutate_in(&enc, 2 + P384_AT..enc.len());
        check(&point, &format!("round {i}: P-384 part"));
        let random = g.random_input(&EXPORT_SUITE_ID.to_be_bytes(), 2 * enc.len());
        check(&random, &format!("round {i}: random"));
    }
}

// ------------------------------------------------------------------------- public keys

/// FIPS 203 §7.2 modulus check, written out here: all 1024 12-bit coefficients are below 3329.
fn ml_kem_key_in_range(ek: &[u8]) -> bool {
    ek[..1536].chunks(3).all(|c| {
        let a = u16::from(c[0]) | (u16::from(c[1] & 0x0f) << 8);
        let b = u16::from(c[1] >> 4) | (u16::from(c[2]) << 4);
        a < 3329 && b < 3329
    })
}

#[test]
fn seal_public_key_checks_follow_the_rules() {
    let mut g = Gen::new("kem-public-key");
    let pk = kem_pk();
    let (mut accepted, mut refused) = (0, 0);
    let mut check = |key: &[u8], context: &str| {
        // A changed point is off the curve (a random change hits another point with
        // negligible probability); the ML-KEM part has only the modulus rule.
        let valid = key.len() == SEAL_PUBLIC_KEY_LEN
            && key[P384_AT..] == pk[P384_AT..]
            && ml_kem_key_in_range(key);
        let expected = if valid {
            Ok(())
        } else {
            Err(Error::InvalidKey)
        };
        assert_eq!(pqc::check_kem_public_key(key), expected, "{context}");
        let sealed = pqc::seal(key, P, b"", b"m");
        assert_eq!(
            sealed.as_ref().map(|_| ()).map_err(|e| *e),
            expected,
            "{context}"
        );
        assert_eq!(
            pqc::kem_encapsulate_export(key, P, 32).map(|_| ()),
            expected,
            "{context}"
        );
        assert_eq!(pqc::key_id(key).is_ok(), key.len() == SEAL_PUBLIC_KEY_LEN);
        if let Ok(sealed) = sealed {
            accepted += 1;
            // Sealed to a different key: the holder of the original key cannot open it.
            assert_not_opened(b"", &sealed, context);
        } else {
            refused += 1;
        }
    };
    for i in 0..rounds() {
        check(&g.mutate(&pk), &format!("round {i}: mutated"));
        check(
            &g.mutate_in(&pk, 0..P384_AT),
            &format!("round {i}: ML-KEM part"),
        );
        check(
            &g.mutate_in(&pk, P384_AT..pk.len()),
            &format!("round {i}: P-384 part"),
        );
        check(&g.bytes(SEAL_PUBLIC_KEY_LEN), &format!("round {i}: random"));
        check(
            &g.random_input(&[], 4000),
            &format!("round {i}: any length"),
        );
    }
    assert!(accepted > 0 && refused > 0, "{accepted}/{refused}");
}

#[test]
fn signature_public_key_checks_follow_the_rules() {
    let mut g = Gen::new("sig-public-key");
    let pk = pqc::sig_public_key(&sig_private()).unwrap();
    let signature = pqc::sign(&sig_private(), P, b"m").unwrap();
    for i in 0..rounds() {
        for key in [
            g.mutate(&pk),
            g.mutate_in(&pk, 0..P521_AT),
            g.mutate_in(&pk, P521_AT..pk.len()),
            g.bytes(SIG_PUBLIC_KEY_LEN),
            g.random_input(&[], 6000),
        ] {
            // The ML-DSA part has no invalid encodings (FIPS 204 Algorithm 23).
            let valid = key.len() == SIG_PUBLIC_KEY_LEN && key[P521_AT..] == pk[P521_AT..];
            let expected = if valid {
                Ok(())
            } else {
                Err(Error::InvalidKey)
            };
            assert_eq!(pqc::check_sig_public_key(&key), expected, "round {i}");
            assert_eq!(
                pqc::sign_prepare(&key, P, b"m").map(|_| ()),
                expected,
                "round {i}"
            );
            if key.len() >= P521_AT {
                let (ml, point) = key.split_at(P521_AT);
                assert_eq!(
                    pqc::sig_public_key_from_parts(ml, point).map(|_| ()),
                    expected,
                    "round {i}"
                );
            }
            // A signature of the original key never verifies under a changed one.
            let expected = if key.len() == SIG_PUBLIC_KEY_LEN {
                Error::VerifyFailed
            } else {
                Error::InvalidKey
            };
            assert_eq!(
                pqc::verify(&key, P, b"m", &signature),
                Err(expected),
                "round {i}"
            );
        }
    }
}

// ------------------------------------------------------------------------- verify

fn assert_not_verified(pk: &[u8], message: &[u8], signature: &[u8], context: &str) {
    let expected = if signature.len() < SUITE_ID_LEN {
        Error::Malformed
    } else if signature[..2] != SIG_SUITE_ID.to_be_bytes() {
        Error::UnsupportedSuite
    } else if !(SIG_SIGNATURE_MIN_LEN..=SIG_SIGNATURE_MAX_LEN).contains(&signature.len()) {
        Error::Malformed
    } else {
        Error::VerifyFailed
    };
    assert_eq!(
        pqc::verify(pk, P, message, signature),
        Err(expected),
        "{context}"
    );
}

#[test]
fn verify_refuses_every_damaged_signature() {
    let mut g = Gen::new("verify");
    let pk = pqc::sig_public_key(&sig_private()).unwrap();
    let message = b"the signed message";
    let signature = pqc::sign(&sig_private(), P, message).unwrap();
    assert_eq!(pqc::verify(&pk, P, message, &signature), Ok(()));
    let ec_at = 2 + MLDSA87_SIGNATURE_LEN;
    // The last 83 bytes of an ML-DSA-87 signature are the packed hint (FIPS 204 Algorithm 20,
    // omega + k = 75 + 8), the only part with its own decoding rules.
    let hint = ec_at - 83..ec_at;
    for len in 0..signature.len() {
        assert_not_verified(&pk, message, &signature[..len], &format!("length {len}"));
    }
    for bit in 0..8 * (signature.len() - hint.start) {
        let mut bad = signature.clone();
        bad[hint.start + bit / 8] ^= 1 << (bit % 8);
        assert_not_verified(&pk, message, &bad, &format!("hint/ECDSA bit {bit}"));
    }
    for i in 0..rounds() {
        let context = format!("round {i}");
        assert_not_verified(&pk, message, &g.mutate(&signature), &context);
        assert_not_verified(&pk, message, &g.mutate_in(&signature, 2..ec_at), &context);
        assert_not_verified(
            &pk,
            message,
            &g.mutate_in(&signature, hint.clone()),
            &context,
        );
        let ec = g.mutate(&signature[ec_at..]);
        let bad = [&signature[..ec_at], &ec].concat();
        assert_not_verified(&pk, message, &bad, &context);
        let random = g.random_input(&SIG_SUITE_ID.to_be_bytes(), 2 * signature.len());
        assert_not_verified(&pk, message, &random, &context);
        // Right header and length, random content.
        let len = SIG_SIGNATURE_MIN_LEN - 2 + g.below(132);
        let random = [&SIG_SUITE_ID.to_be_bytes()[..], &g.bytes(len)].concat();
        assert_not_verified(&pk, message, &random, &context);
        assert_not_verified(&pk, &g.mutate(message), &signature, &context);
    }
}

// ------------------------------------------------------------------------- DER

/// The one accepted encoding of `(r, s)`, written out here (X.690 DER, minimal INTEGERs).
fn der_encode(r: &[u8], s: &[u8]) -> Vec<u8> {
    let integer = |v: &[u8]| {
        let start = v.iter().position(|b| *b != 0).unwrap_or(v.len());
        let mut v = v[start..].to_vec();
        if v.first().is_none_or(|b| b & 0x80 != 0) {
            v.insert(0, 0);
        }
        [&[0x02, v.len() as u8][..], &v].concat()
    };
    let body = [integer(r), integer(s)].concat();
    let header = if body.len() < 0x80 {
        vec![0x30, body.len() as u8]
    } else {
        vec![0x30, 0x81, body.len() as u8]
    };
    [header, body].concat()
}

/// Independent oracle: reads `r` and `s` leniently at the places DER would have them, and
/// accepts only if encoding them again gives the same bytes and both are in `[1, n-1]`.
fn der_oracle(der: &[u8]) -> bool {
    fn read(input: &[u8]) -> Option<(Vec<u8>, &[u8])> {
        let len = *input.get(1)? as usize;
        let value = input.get(2..2 + len)?;
        Some((value.to_vec(), &input[2 + len..]))
    }
    let body = match der.get(1) {
        Some(0x81) => der.get(3..),
        _ => der.get(2..),
    };
    let Some((r, rest)) = body.and_then(read) else {
        return false;
    };
    let Some((s, _)) = read(rest) else {
        return false;
    };
    let small = r.len() <= 67 && s.len() <= 67;
    small && in_scalar_range(&r) && in_scalar_range(&s) && der_encode(&r, &s) == der
}

/// `sign_finish` reports an unparseable ECDSA signature (`Malformed`) apart from one that
/// parses but does not verify (`VerifyFailed`), so it shows what the strict parser accepts.
fn finish(pk: &[u8], ecdsa: &[u8], format: EcdsaSignatureFormat) -> Result<(), Error> {
    let prepared = pqc::sign_prepare(pk, P, b"m").unwrap();
    pqc::sign_finish(prepared, &[0x42; 32], ecdsa, format).map(|_| ())
}

#[test]
fn ecdsa_parsers_accept_exactly_the_strict_encodings() {
    let mut g = Gen::new("der");
    let private = sig_private();
    let pk = pqc::sig_public_key(&private).unwrap();
    let (mut parsed, mut refused) = (0, 0);
    let mut check = |der: &[u8], context: &str| {
        let expected = if der_oracle(der) {
            parsed += 1;
            Error::VerifyFailed
        } else {
            refused += 1;
            Error::Malformed
        };
        assert_eq!(
            finish(&pk, der, EcdsaSignatureFormat::Der),
            Err(expected),
            "{context}: {}",
            hex::encode(der)
        );
        // The verifier's entry to the same parser gives one error for both.
        assert_eq!(
            pqc::hazmat::ecdsa_p521_sha512_verify(&pk[P521_AT..], b"m", der),
            Err(Error::VerifyFailed)
        );
    };
    let n = p521_n();
    for i in 0..rounds() {
        // Integers of every size, near the bounds as well.
        let integer = |g: &mut Gen| match g.below(6) {
            0 => n.clone(),
            1 => {
                let mut v = n.clone();
                v[65] = v[65].wrapping_add(g.byte() % 3).wrapping_sub(1);
                v
            }
            2 => vec![0],
            _ => {
                let len = 1 + g.below(66);
                let mut v = g.bytes(len);
                if len == 66 {
                    v[0] &= 1;
                }
                v
            }
        };
        let (r, s) = (integer(&mut g), integer(&mut g));
        let der = der_encode(&r, &s);
        check(&der, &format!("round {i}: encoded"));
        check(&g.mutate(&der), &format!("round {i}: mutated"));
        // Structure bytes: the outer header and the header of r, then s.
        let headers = 0..6.min(der.len());
        check(&g.mutate_in(&der, headers), &format!("round {i}: headers"));
        check(&g.random_input(&[0x30], 160), &format!("round {i}: random"));

        // Raw r || s: 132 bytes with both in range, nothing else.
        let len = [132, 131, 133, 0, 66, 264][g.below(6)];
        let mut raw = g.bytes(len);
        if len == 132 && g.below(4) > 0 {
            raw[0] &= 1;
            raw[66] &= 1;
        }
        let ok = raw.len() == 132 && in_scalar_range(&raw[..66]) && in_scalar_range(&raw[66..]);
        let expected = if ok {
            Error::VerifyFailed
        } else {
            Error::Malformed
        };
        assert_eq!(
            finish(&pk, &raw, EcdsaSignatureFormat::Raw),
            Err(expected),
            "round {i}: raw {}",
            hex::encode(&raw)
        );
    }
    assert!(parsed > 0 && refused > 0, "{parsed}/{refused}");
}

/// Other encodings (BER, padding, trailing bytes) of a *valid* signature are refused; the
/// signature itself and its high-S twin are the only accepted ones.
#[test]
fn valid_ecdsa_signature_in_another_encoding_is_refused() {
    let pk = pqc::sig_public_key(&sig_private()).unwrap();
    let signature = pqc::sign(&sig_private(), P, b"m").unwrap();
    let m_prime = pqc::hazmat::message_representative(P, b"m").unwrap();
    let der = &signature[2 + MLDSA87_SIGNATURE_LEN..];
    let verify = |der: &[u8]| pqc::hazmat::ecdsa_p521_sha512_verify(&pk[P521_AT..], &m_prime, der);
    assert_eq!(verify(der), Ok(()));
    assert!(der_oracle(der));

    let body = if der[1] == 0x81 { &der[3..] } else { &der[2..] };
    let r_len = body[1] as usize;
    let (r, s) = (&body[2..2 + r_len], &body[4 + r_len..]);
    let sequence = |header: &[u8], body: &[u8]| [header, body].concat();
    let len = body.len() as u8;
    let tlv = |v: &[u8]| [&[0x02, v.len() as u8][..], v].concat();
    let pad = |v: &[u8]| [&[0x00][..], v].concat();
    let with = |r: &[u8], s: &[u8]| {
        let body = [r, s].concat();
        sequence(&[0x30, 0x81, body.len() as u8], &body)
    };
    let long = |v: &[u8]| [&[0x02, 0x81, v.len() as u8][..], v].concat();
    let cases = [
        ("three-byte length", sequence(&[0x30, 0x82, 0, len], body)),
        ("four-byte length", sequence(&[0x30, 0x83, 0, 0, len], body)),
        (
            "indefinite length",
            [&[0x30, 0x80][..], body, &[0, 0]].concat(),
        ),
        ("SET tag", sequence(&[0x31, 0x81, len], body)),
        ("primitive SEQUENCE", sequence(&[0x10, 0x81, len], body)),
        ("padded r", with(&tlv(&pad(r)), &tlv(s))),
        ("padded s", with(&tlv(r), &tlv(&pad(s)))),
        ("long-form length of r", with(&long(r), &tlv(s))),
        ("long-form length of s", with(&tlv(r), &long(s))),
        ("s before r", with(&tlv(s), &tlv(r))),
        ("trailing byte", [der, &[0]].concat()),
        ("trailing NULL inside", {
            let body = [body, &[5, 0]].concat();
            sequence(&[0x30, 0x81, body.len() as u8], &body)
        }),
        ("twice", [der, der].concat()),
        ("body only", body.to_vec()),
        ("raw r || s", [r, s].concat()),
    ];
    for (name, bad) in cases {
        assert_ne!(bad, der, "{name}");
        assert_eq!(verify(&bad), Err(Error::VerifyFailed), "{name}");
        let composite = [&signature[..2 + MLDSA87_SIGNATURE_LEN], &bad].concat();
        assert!(pqc::verify(&pk, P, b"m", &composite).is_err(), "{name}");
    }
}

/// The 114-byte signature private key: any change of the ECPrivateKey structure is refused; a
/// change of the ML-DSA seed or of the scalar (in range) gives another key.
#[test]
fn private_key_parser_accepts_only_the_exact_structure() {
    let mut g = Gen::new("private-key");
    let key = sig_private();
    let pk = pqc::sig_public_key(&key).unwrap();
    let scalar = 39..105;
    let check = |input: &[u8], context: &str| {
        let valid = input.len() == key.len()
            && input[32..scalar.start] == key[32..scalar.start]
            && input[scalar.end..] == key[scalar.end..]
            && in_scalar_range(&input[scalar.clone()]);
        let result = pqc::sig_public_key(input);
        if valid {
            assert_ne!(result.unwrap(), pk, "{context}");
        } else {
            assert_eq!(result, Err(Error::InvalidKey), "{context}");
            let signed = pqc::sign(input, P, b"m");
            assert_eq!(signed, Err(Error::InvalidKey), "{context}");
        }
    };
    for len in 0..key.len() {
        check(&key[..len], &format!("truncated to {len}"));
    }
    // Every bit of the structure bytes.
    for at in (32..scalar.start).chain(scalar.end..key.len()) {
        for bit in 0..8 {
            let mut bad = key.clone();
            bad[at] ^= 1 << bit;
            check(&bad, &format!("byte {at}, bit {bit}"));
        }
    }
    for i in 0..rounds() {
        check(&g.mutate(&key), &format!("round {i}: mutated"));
        let changed = g.mutate_in(&key, scalar.clone());
        check(&changed, &format!("round {i}: scalar"));
        check(&g.bytes(key.len()), &format!("round {i}: random"));
        check(&g.random_input(&[], 300), &format!("round {i}: any length"));
        let seed = g.random_input(&[], 64);
        assert_eq!(
            pqc::sig_mldsa_public_key(&seed).is_ok(),
            seed.len() == 32,
            "round {i}"
        );
        assert_eq!(pqc::kem_public_key(&seed).is_ok(), seed.len() == 32);
    }
    // The bounds of the scalar, which also pin `p521_n`.
    let n = p521_n();
    assert_eq!(n.len(), 66);
    let mut n_minus_1 = n.clone();
    n_minus_1[65] -= 1;
    let public = |scalar: &[u8]| pqc::sig_public_key(&sig_private_with(&[0x42; 32], scalar));
    assert!(public(&n_minus_1).is_ok());
    assert_eq!(public(&n), Err(Error::InvalidKey));
    assert_eq!(public(&[0; 66]), Err(Error::InvalidKey));
}
