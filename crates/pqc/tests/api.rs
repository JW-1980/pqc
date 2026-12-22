//! Round-trips, every error path and the negative list of FD §9.4, through the public API.

use pqc::suites::*;
use pqc::{
    Error, hazmat, kem_generate, kem_public_key, key_id, open, seal, sig_generate, sig_public_key,
    sign, verify,
};

const P: &[u8] = b"pqc/test/v1";
const KEM_SEED: [u8; 32] = [0x11; 32];
/// Index of the first ECDSA byte in a signature: suite id (2) + ML-DSA-87 signature (4627).
const ML_END: usize = 2 + MLDSA87_SIGNATURE_LEN;

/// A 114-byte composite private key: ML-DSA-87 seed || RFC 5915 ECPrivateKey (RFC 10073 §4).
/// The P-521 scalar is `scalar` in every byte, except that the top byte (which holds 1 bit of
/// the 521) is `scalar & 1`: 0 gives zero (invalid), 0xff gives 0x01ff..ff above n (invalid),
/// 0xfe and the other test values give a valid scalar below n.
fn sig_key_from(seed: u8, scalar: u8) -> Vec<u8> {
    let prefix = [0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42];
    let suffix = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    let mut s = [scalar; 66];
    s[0] = scalar & 1;
    [&[seed; 32][..], &prefix, &s, &suffix].concat()
}

fn kem_pk() -> Vec<u8> {
    kem_public_key(&KEM_SEED).unwrap()
}
fn sig_key() -> Vec<u8> {
    sig_key_from(0x22, 0x22)
}
fn sig_pk() -> Vec<u8> {
    sig_public_key(&sig_key()).unwrap()
}
fn with_suite(bytes: &[u8], suite: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[..2].copy_from_slice(&suite.to_be_bytes());
    b
}

// ---------------------------------------------------------------- seal / open

#[test]
fn seal_open_round_trip_and_sizes() {
    for len in [0usize, 1, 16, 1000] {
        let msg = vec![0x5a; len];
        let sealed = seal(&kem_pk(), P, b"aad", &msg).unwrap();
        assert_eq!(sealed.len(), len + SEAL_OVERHEAD);
        assert_eq!(&sealed[..2], &SEAL_SUITE_ID.to_be_bytes());
        assert_eq!(open(&KEM_SEED, P, b"aad", &sealed).unwrap().as_slice(), msg);
    }
}

#[test]
fn generated_kem_key_matches_key_from_seed() {
    let (seed, pk) = kem_generate().unwrap();
    assert_eq!(pk.len(), SEAL_PUBLIC_KEY_LEN);
    assert_eq!(kem_public_key(seed.as_bytes()).unwrap(), pk);
    let (seed2, _) = kem_generate().unwrap();
    assert_ne!(seed.as_bytes(), seed2.as_bytes());
    let sealed = seal(&pk, P, b"", b"hi").unwrap();
    assert_eq!(
        open(seed.as_bytes(), P, b"", &sealed).unwrap().as_slice(),
        b"hi"
    );
}

#[test]
fn seal_is_randomised() {
    let a = seal(&kem_pk(), P, b"", b"same").unwrap();
    let b = seal(&kem_pk(), P, b"", b"same").unwrap();
    assert_ne!(a, b);
}

#[test]
fn seal_with_encap_seed_is_deterministic() {
    let a = hazmat::seal_with_encap_seed(&kem_pk(), P, b"", b"m", &[3; 80]).unwrap();
    let b = hazmat::seal_with_encap_seed(&kem_pk(), P, b"", b"m", &[3; 80]).unwrap();
    let c = hazmat::seal_with_encap_seed(&kem_pk(), P, b"", b"m", &[4; 80]).unwrap();
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn seal_errors() {
    let pk = kem_pk();
    assert_eq!(seal(&pk, b"", b"", b"m"), Err(Error::InvalidPurpose));
    assert_eq!(
        seal(&pk, b"bad\npurpose", b"", b"m"),
        Err(Error::InvalidPurpose)
    );
    assert_eq!(
        seal(&pk, &[b'a'; 256], b"", b"m"),
        Err(Error::InvalidPurpose)
    );
    assert!(seal(&pk, &[b'a'; 255], b"", b"m").is_ok());
    assert_eq!(seal(&pk[..1664], P, b"", b"m"), Err(Error::InvalidKey));
    assert_eq!(
        seal(&[pk.as_slice(), &[0]].concat(), P, b"", b"m"),
        Err(Error::InvalidKey)
    );
    assert_eq!(seal(&sig_pk(), P, b"", b"m"), Err(Error::InvalidKey));
    // Purpose is checked before the key.
    assert_eq!(seal(&[], b"", b"", b"m"), Err(Error::InvalidPurpose));
}

#[test]
fn seal_refuses_encapsulation_key_failing_modulus_check() {
    let mut pk = kem_pk();
    // First ML-KEM coefficient = 0xfff > q - 1.
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    assert_eq!(seal(&pk, P, b"", b"m"), Err(Error::InvalidKey));
}

#[test]
fn open_errors_in_order() {
    let sealed = seal(&kem_pk(), P, b"aad", b"msg").unwrap();
    assert_eq!(
        open(&KEM_SEED, b"", b"aad", &sealed).unwrap_err(),
        Error::InvalidPurpose
    );
    assert_eq!(
        open(&KEM_SEED[..31], P, b"aad", &sealed).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        open(&[0; 33], P, b"aad", &sealed).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        open(&KEM_SEED[..31], b"", b"aad", &sealed).unwrap_err(),
        Error::InvalidPurpose
    );
    assert_eq!(
        open(&KEM_SEED, P, b"aad", &[]).unwrap_err(),
        Error::Malformed
    );
    assert_eq!(
        open(&KEM_SEED, P, b"aad", &sealed[..1]).unwrap_err(),
        Error::Malformed
    );
}

#[test]
fn open_unknown_suites() {
    let sealed = seal(&kem_pk(), P, b"", b"msg").unwrap();
    for suite in [
        0x0000, 0x0001, 0x0003, 0x0004, 0x0101, 0x0102, 0x0103, 0xffff,
    ] {
        assert_eq!(
            open(&KEM_SEED, P, b"", &with_suite(&sealed, suite)).unwrap_err(),
            Error::UnsupportedSuite,
            "{suite:#06x}"
        );
        // Unknown suite wins over a short body.
        assert_eq!(
            open(&KEM_SEED, P, b"", &suite.to_be_bytes()).unwrap_err(),
            Error::UnsupportedSuite
        );
    }
}

#[test]
fn open_every_truncation_and_extension() {
    let sealed = seal(&kem_pk(), P, b"", b"0123456789").unwrap();
    for cut in 2..sealed.len() {
        let expected = if cut < SEAL_OVERHEAD {
            Error::Malformed
        } else {
            Error::OpenFailed
        };
        assert_eq!(
            open(&KEM_SEED, P, b"", &sealed[..cut]).unwrap_err(),
            expected,
            "cut {cut}"
        );
    }
    let longer = [sealed.as_slice(), &[0]].concat();
    assert_eq!(
        open(&KEM_SEED, P, b"", &longer).unwrap_err(),
        Error::OpenFailed
    );
}

#[test]
fn open_every_flipped_byte_fails() {
    let sealed = seal(&kem_pk(), P, b"aad", b"x").unwrap();
    for i in 0..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 0x01;
        let expected = if i < 2 {
            Error::UnsupportedSuite
        } else {
            Error::OpenFailed
        };
        assert_eq!(
            open(&KEM_SEED, P, b"aad", &bad).unwrap_err(),
            expected,
            "byte {i}"
        );
    }
}

#[test]
fn open_wrong_context() {
    let sealed = seal(&kem_pk(), P, b"aad", b"msg").unwrap();
    assert_eq!(
        open(&KEM_SEED, b"pqc/test/v2", b"aad", &sealed).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(
        open(&KEM_SEED, P, b"aaD", &sealed).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(
        open(&KEM_SEED, P, b"", &sealed).unwrap_err(),
        Error::OpenFailed
    );
    assert_eq!(
        open(&[0x12; 32], P, b"aad", &sealed).unwrap_err(),
        Error::OpenFailed
    );
    // Purpose/aad boundary is unambiguous: moving a byte between them fails.
    let s2 = seal(&kem_pk(), b"ab", b"c", b"m").unwrap();
    assert_eq!(
        open(&KEM_SEED, b"a", b"bc", &s2).unwrap_err(),
        Error::OpenFailed
    );
}

// ---------------------------------------------------------------- sign / verify

#[test]
fn sign_verify_round_trip_and_sizes() {
    for msg in [&b""[..], b"m", &[7u8; 5000]] {
        let sig = sign(&sig_key(), P, msg).unwrap();
        assert!((SIG_SIGNATURE_MIN_LEN..=SIG_SIGNATURE_MAX_LEN).contains(&sig.len()));
        assert_eq!(&sig[..2], &SIG_SUITE_ID.to_be_bytes());
        assert_eq!(verify(&sig_pk(), P, msg, &sig), Ok(()));
    }
}

#[test]
fn generated_sig_key_matches_key_from_private() {
    let (sk, pk) = sig_generate().unwrap();
    assert_eq!(pk.len(), SIG_PUBLIC_KEY_LEN);
    assert_eq!(sig_public_key(sk.as_bytes()).unwrap(), pk);
    let sig = sign(sk.as_bytes(), P, b"m").unwrap();
    assert_eq!(verify(&pk, P, b"m", &sig), Ok(()));
}

#[test]
fn sign_is_hedged_and_deterministic_variant_is_not() {
    let a = sign(&sig_key(), P, b"m").unwrap();
    let b = sign(&sig_key(), P, b"m").unwrap();
    assert_ne!(a[2..ML_END], b[2..ML_END], "ML-DSA half must differ");
    assert_ne!(a[ML_END..], b[ML_END..], "ECDSA nonce is hedged");
    let d1 = hazmat::sign_deterministic(&sig_key(), P, b"m").unwrap();
    let d2 = hazmat::sign_deterministic(&sig_key(), P, b"m").unwrap();
    assert_eq!(d1, d2);
    assert_eq!(verify(&sig_pk(), P, b"m", &d1), Ok(()));
}

#[test]
fn sign_and_key_errors() {
    assert_eq!(sign(&sig_key(), b"", b"m"), Err(Error::InvalidPurpose));
    assert_eq!(
        sign(&sig_key(), "pqc/é".as_bytes(), b"m"),
        Err(Error::InvalidPurpose)
    );
    assert_eq!(sign(&sig_key()[..113], P, b"m"), Err(Error::InvalidKey));
    assert_eq!(sign(&[0; 115], P, b"m"), Err(Error::InvalidKey));
    assert_eq!(sign(&[0; 114], P, b"m"), Err(Error::InvalidKey));
    assert_eq!(sig_public_key(&[0; 113]), Err(Error::InvalidKey));
    assert_eq!(sig_public_key(&[0; 114]), Err(Error::InvalidKey));
    // The ECDSA scalar must be in [1, n-1].
    assert_eq!(sig_public_key(&sig_key_from(1, 0)), Err(Error::InvalidKey));
    assert_eq!(
        sig_public_key(&sig_key_from(1, 0xff)),
        Err(Error::InvalidKey)
    );
    assert!(sig_public_key(&sig_key_from(1, 0xfe)).is_ok());
    assert_eq!(kem_public_key(&[0; 31]), Err(Error::InvalidKey));
    assert_eq!(kem_public_key(&[0; 33]), Err(Error::InvalidKey));
}

#[test]
fn verify_errors_in_order() {
    let sig = sign(&sig_key(), P, b"m").unwrap();
    let pk = sig_pk();
    assert_eq!(verify(&pk, b"", b"m", &sig), Err(Error::InvalidPurpose));
    assert_eq!(verify(&pk[..2724], P, b"m", &sig), Err(Error::InvalidKey));
    assert_eq!(verify(&kem_pk(), P, b"m", &sig), Err(Error::InvalidKey));
    assert_eq!(verify(&pk, P, b"m", &[]), Err(Error::Malformed));
    assert_eq!(verify(&pk, P, b"m", &sig[..1]), Err(Error::Malformed));
    for suite in [
        0x0000, 0x0001, 0x0002, 0x0004, 0x0100, 0x0101, 0x0102, 0x0103, 0x0105, 0xffff,
    ] {
        assert_eq!(
            verify(&pk, P, b"m", &with_suite(&sig, suite)),
            Err(Error::UnsupportedSuite)
        );
    }
    for cut in 2..sig.len() {
        let expected = if cut < SIG_SIGNATURE_MIN_LEN {
            Error::Malformed
        } else {
            Error::VerifyFailed
        };
        assert_eq!(
            verify(&pk, P, b"m", &sig[..cut]),
            Err(expected),
            "cut {cut}"
        );
    }
    // One trailing byte: trailing data after the DER (VerifyFailed), or already past the
    // maximum length of 4768 when the signature had the maximum length (Malformed).
    let expected = if sig.len() == SIG_SIGNATURE_MAX_LEN {
        Error::Malformed
    } else {
        Error::VerifyFailed
    };
    assert_eq!(
        verify(&pk, P, b"m", &[sig.as_slice(), &[0]].concat()),
        Err(expected)
    );
    let padded = [
        sig.as_slice(),
        &vec![0; SIG_SIGNATURE_MAX_LEN + 1 - sig.len()],
    ]
    .concat();
    assert_eq!(verify(&pk, P, b"m", &padded), Err(Error::Malformed));
}

#[test]
fn verify_wrong_context() {
    let sig = sign(&sig_key(), P, b"m").unwrap();
    assert_eq!(
        verify(&sig_pk(), b"pqc/test/v2", b"m", &sig),
        Err(Error::VerifyFailed)
    );
    assert_eq!(verify(&sig_pk(), P, b"n", &sig), Err(Error::VerifyFailed));
    let other = sig_public_key(&sig_key_from(0x23, 0x23)).unwrap();
    assert_eq!(verify(&other, P, b"m", &sig), Err(Error::VerifyFailed));
}

#[test]
fn verify_flipped_bytes_in_every_field() {
    let sig = sign(&sig_key(), P, b"m").unwrap();
    let pk = sig_pk();
    // Every byte of the ECDSA DER half, and a spread over the ML-DSA half
    // (checking all 4627 ML-DSA bytes is slow in debug builds and adds little).
    let indices = (2..ML_END)
        .step_by(7)
        .chain([2, ML_END - 1])
        .chain(ML_END..sig.len());
    for i in indices {
        let mut bad = sig.clone();
        bad[i] ^= 0x80;
        assert_eq!(
            verify(&pk, P, b"m", &bad),
            Err(Error::VerifyFailed),
            "byte {i}"
        );
    }
    // Public-key field flips: ML-DSA part and P-521 part (tag, x, y).
    for i in [0, 1000, 2591, 2592, 2593, 2640, 2724] {
        let mut bad = pk.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            verify(&bad, P, b"m", &sig),
            Err(Error::VerifyFailed),
            "pk byte {i}"
        );
    }
}

#[test]
fn verify_rejects_one_valid_half_in_both_orders() {
    let m = b"m";
    let good = sign(&sig_key(), P, m).unwrap();
    let other_key = sig_key_from(0x33, 0x33);
    let other = sign(&other_key, P, m).unwrap();
    let pk = sig_pk();
    // Valid ML-DSA half, foreign ECDSA half.
    let mixed1 = [&good[..ML_END], &other[ML_END..]].concat();
    // Foreign ML-DSA half, valid ECDSA half.
    let mixed2 = [&other[..ML_END], &good[ML_END..]].concat();
    assert_eq!(verify(&pk, P, m, &mixed1), Err(Error::VerifyFailed));
    assert_eq!(verify(&pk, P, m, &mixed2), Err(Error::VerifyFailed));
    // Same with the halves of a signature on another message by the right key.
    let m2 = sign(&sig_key(), P, b"other").unwrap();
    assert_eq!(
        verify(&pk, P, m, &[&good[..ML_END], &m2[ML_END..]].concat()),
        Err(Error::VerifyFailed)
    );
    assert_eq!(
        verify(&pk, P, m, &[&m2[..ML_END], &good[ML_END..]].concat()),
        Err(Error::VerifyFailed)
    );
    // And a key with one foreign half.
    let opk = sig_public_key(&other_key).unwrap();
    assert_eq!(
        verify(&[&pk[..2592], &opk[2592..]].concat(), P, m, &good),
        Err(Error::VerifyFailed)
    );
    assert_eq!(
        verify(&[&opk[..2592], &pk[2592..]].concat(), P, m, &good),
        Err(Error::VerifyFailed)
    );
}

#[test]
fn verify_rejects_p521_key_that_is_not_a_point() {
    let sig = sign(&sig_key(), P, b"m").unwrap();
    let mut pk = sig_pk();
    // x = y = 2^528 - 1: both coordinates exceed p = 2^521 - 1.
    pk[2593..].copy_from_slice(&[0xff; 132]);
    assert_eq!(verify(&pk, P, b"m", &sig), Err(Error::VerifyFailed));
    assert_eq!(pqc::check_sig_public_key(&pk), Err(Error::InvalidKey));
}

#[test]
fn message_representative_layout() {
    let m_prime = hazmat::message_representative(P, b"m").unwrap();
    let mut expected = COMPOSITE_PREFIX.to_vec();
    expected.extend_from_slice(COMPOSITE_LABEL);
    expected.push(P.len() as u8);
    expected.extend_from_slice(P);
    assert_eq!(&m_prime[..expected.len()], expected.as_slice());
    assert_eq!(m_prime.len(), expected.len() + 64);
    assert_eq!(
        hazmat::message_representative(b"", b"m"),
        Err(Error::InvalidPurpose)
    );
}

// ---------------------------------------------------------------- misc

#[test]
fn key_id_rules() {
    let a = key_id(&kem_pk()).unwrap();
    let b = key_id(&sig_pk()).unwrap();
    assert_ne!(a, b);
    assert_eq!(key_id(&kem_pk()).unwrap(), a);
    assert_eq!(key_id(&[]), Err(Error::InvalidKey));
    assert_eq!(key_id(&[0; 1664]), Err(Error::InvalidKey));
    // The retired level-3 sizes.
    assert_eq!(key_id(&[0; 1216]), Err(Error::InvalidKey));
    assert_eq!(key_id(&[0; 1984]), Err(Error::InvalidKey));
    // The retired P-384 signature key size.
    assert_eq!(key_id(&[0; 2689]), Err(Error::InvalidKey));
    assert_eq!(key_id(&[0; 2725]).map(|_| ()), Ok(()));
    assert_eq!(key_id(&[0; 32]), Err(Error::InvalidKey));
}

#[test]
fn secrets_are_redacted_in_debug() {
    let (seed, _) = kem_generate().unwrap();
    let text = format!("{seed:?}");
    assert!(!text.contains(&format!("{:?}", seed.as_bytes())), "{text}");
    assert_eq!(text, "Secret<32>(..)");
    let (sk, _) = sig_generate().unwrap();
    assert!(!format!("{sk:?}").contains(&format!("{:?}", sk.as_bytes())));
    assert_eq!(format!("{sk:?}"), "Secret<114>(..)");
}

#[test]
fn error_names_and_display_are_stable() {
    use Error::*;
    let all = [
        InvalidPurpose,
        InvalidKey,
        UnsupportedSuite,
        Malformed,
        OpenFailed,
        VerifyFailed,
        RandomnessUnavailable,
    ];
    for e in all {
        assert_eq!(format!("{e:?}"), e.name());
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }
}
