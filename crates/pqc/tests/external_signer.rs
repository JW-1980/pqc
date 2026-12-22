//! The external-signer API (`sig_mldsa_*`, `sig_public_key_from_parts`, `sign_prepare`,
//! `sign_finish`): the ML-DSA-87 half is signed by pqc, the P-521 half by a "hardware" key,
//! here a software `p521` signing key that stands in for Android Keystore or Windows CNG.

use p521::ecdsa::signature::Signer as _;
use p521::ecdsa::signature::hazmat::PrehashSigner as _;
use pqc::{EcdsaSignatureFormat, Error};

const P: &[u8] = b"pqc/external/v1";

/// A composite key whose ECDSA scalar the test knows: (ML-DSA seed, P-521 key, public key,
/// the 114-byte private key the ordinary `sign` takes).
fn keys(seed: u8, scalar_byte: u8) -> (Vec<u8>, p521::ecdsa::SigningKey, Vec<u8>, Vec<u8>) {
    let mut scalar = [scalar_byte; 66];
    scalar[0] = 0; // well below n
    let ec = p521::ecdsa::SigningKey::from_bytes(&scalar.into()).unwrap();
    let ml_seed = vec![seed; 32];
    let mldsa_public = pqc::sig_mldsa_public_key(&ml_seed).unwrap();
    let point = ec.verifying_key().to_sec1_point(false);
    let public = pqc::sig_public_key_from_parts(&mldsa_public, point.as_bytes()).unwrap();
    let mut private = ml_seed.clone();
    private.extend_from_slice(&[0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42]);
    private.extend_from_slice(&scalar);
    private.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23]);
    (ml_seed, ec, public, private)
}

/// The software "hardware signer": signs the SHA-512 digest (CNG style).
fn sign_digest(ec: &p521::ecdsa::SigningKey, prehash: &[u8; 64]) -> p521::ecdsa::Signature {
    ec.sign_prehash(prehash).unwrap()
}

/// `n - s` as a high-S twin: the same (r, s') verifies as well.
fn high_s(sig: &p521::ecdsa::Signature) -> p521::ecdsa::Signature {
    let (r, s) = sig.split_bytes();
    let s = *p521::NonZeroScalar::from_repr(s).unwrap().as_ref();
    let neg: p521::Scalar = -s;
    p521::ecdsa::Signature::from_scalars(
        r,
        p521::elliptic_curve::scalar::ScalarValue::from(neg).to_bytes(),
    )
    .unwrap()
}

/// The `s` value of the ECDSA half of a composite signature, as 66 big-endian bytes.
fn ecdsa_half(sig: &[u8]) -> p521::ecdsa::Signature {
    p521::ecdsa::Signature::from_der(&sig[2 + 4627..]).unwrap()
}

#[test]
fn public_key_from_parts_equals_the_ordinary_key() {
    let (ml_seed, _, public, private) = keys(7, 0x42);
    assert_eq!(public, pqc::sig_public_key(&private).unwrap());
    assert_eq!(public.len(), 2725);
    assert_eq!(
        &public[..2592],
        pqc::sig_mldsa_public_key(&ml_seed).unwrap()
    );
    pqc::check_sig_public_key(&public).unwrap();
    let (seed, pk) = pqc::sig_mldsa_generate().unwrap();
    assert_eq!(pk, pqc::sig_mldsa_public_key(seed.as_bytes()).unwrap());
}

#[test]
fn seed_and_part_errors() {
    for len in [0usize, 31, 33, 114] {
        assert_eq!(
            pqc::sig_mldsa_public_key(&vec![1; len]),
            Err(Error::InvalidKey)
        );
        assert_eq!(
            pqc::sign_prepare(&vec![1; len], P, b"m").map(|_| ()),
            Err(Error::InvalidKey)
        );
    }
    assert_eq!(
        pqc::sign_prepare(&[1; 32], b"", b"m").map(|_| ()),
        Err(Error::InvalidPurpose)
    );
    let (_, ec, _, _) = keys(7, 0x42);
    let mldsa = pqc::sig_mldsa_public_key(&[7; 32]).unwrap();
    let point = ec.verifying_key().to_sec1_point(false).as_bytes().to_vec();
    assert_eq!(
        pqc::sig_public_key_from_parts(&mldsa[..2591], &point),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        pqc::sig_public_key_from_parts(&mldsa, &point[..132]),
        Err(Error::InvalidKey)
    );
    let mut off = point.clone();
    off[132] ^= 1;
    assert_eq!(
        pqc::sig_public_key_from_parts(&mldsa, &off),
        Err(Error::InvalidKey)
    );
    let mut compressed = point.clone();
    compressed[0] = 0x02;
    assert_eq!(
        pqc::sig_public_key_from_parts(&mldsa, &compressed),
        Err(Error::InvalidKey)
    );
    // A P-384 point (97 bytes) is not a P-521 point.
    assert_eq!(
        pqc::sig_public_key_from_parts(&mldsa, &[4u8; 97]),
        Err(Error::InvalidKey)
    );
}

#[test]
fn prepared_values_are_what_the_signer_needs() {
    use sha2::{Digest, Sha512};
    let prepared = pqc::sign_prepare(&[7; 32], P, b"hello").unwrap();
    assert_eq!(
        prepared.message_representative(),
        pqc::hazmat::message_representative(P, b"hello").unwrap()
    );
    assert_eq!(
        prepared.prehash().as_slice(),
        Sha512::digest(prepared.message_representative()).as_slice()
    );
    assert_eq!(prepared.mldsa_signature().len(), 4627);
    // Hedged: two preparations differ.
    let again = pqc::sign_prepare(&[7; 32], P, b"hello").unwrap();
    assert_ne!(prepared.mldsa_signature(), again.mldsa_signature());
}

#[test]
fn der_digest_signer_round_trip_and_matches_the_ordinary_format() {
    let (ml_seed, ec, public, _) = keys(7, 0x42);
    let prepared = pqc::sign_prepare(&ml_seed, P, b"hello").unwrap();
    let sig = sign_digest(&ec, prepared.prehash());
    let out = pqc::sign_finish(
        &public,
        P,
        b"hello",
        &prepared,
        sig.to_der().as_bytes(),
        EcdsaSignatureFormat::Der,
    )
    .unwrap();
    pqc::verify(&public, P, b"hello", &out).unwrap();
    assert!((4637..=4768).contains(&out.len()));
    assert_eq!(&out[..2], &[0x01, 0x04]);
    assert_eq!(&out[2..2 + 4627], prepared.mldsa_signature());
}

#[test]
fn message_signer_and_raw_format() {
    // A signer that hashes by itself (SHA512withECDSA) over M' gives the same ECDSA signature
    // as one that signs the digest: RFC 6979 is deterministic.
    let (ml_seed, ec, public, _) = keys(8, 0x43);
    let prepared = pqc::sign_prepare(&ml_seed, P, b"raw").unwrap();
    let by_message: p521::ecdsa::Signature = ec.sign(prepared.message_representative());
    assert_eq!(by_message, sign_digest(&ec, prepared.prehash()));
    let out = pqc::sign_finish(
        &public,
        P,
        b"raw",
        &prepared,
        &by_message.to_bytes(),
        EcdsaSignatureFormat::Raw,
    )
    .unwrap();
    pqc::verify(&public, P, b"raw", &out).unwrap();
}

#[test]
fn high_s_is_normalised_to_low_s() {
    let (ml_seed, ec, public, _) = keys(7, 0x42);
    let prepared = pqc::sign_prepare(&ml_seed, P, b"hello").unwrap();
    let low = sign_digest(&ec, prepared.prehash()).normalize_s();
    let high = high_s(&low);
    assert_ne!(low, high);
    // Both forms are valid ECDSA for the key, and both finish to the same low-S bytes.
    let a = pqc::sign_finish(
        &public,
        P,
        b"hello",
        &prepared,
        low.to_der().as_bytes(),
        EcdsaSignatureFormat::Der,
    )
    .unwrap();
    let b = pqc::sign_finish(
        &public,
        P,
        b"hello",
        &prepared,
        high.to_der().as_bytes(),
        EcdsaSignatureFormat::Der,
    )
    .unwrap();
    let c = pqc::sign_finish(
        &public,
        P,
        b"hello",
        &prepared,
        &high.to_bytes(),
        EcdsaSignatureFormat::Raw,
    )
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(a, c);
    assert_eq!(ecdsa_half(&b), low, "the emitted s is the low one");
    assert_ne!(ecdsa_half(&b), high);
}

#[test]
fn wrong_key_wrong_m_prime_and_wrong_inputs_are_refused() {
    let (ml_seed, ec, public, _) = keys(7, 0x42);
    let (_, other_ec, _, _) = keys(7, 0x55);
    let prepared = pqc::sign_prepare(&ml_seed, P, b"hello").unwrap();
    let der = |s: p521::ecdsa::Signature| s.to_der().as_bytes().to_vec();

    // The ECDSA signature of another key.
    let wrong_key = der(sign_digest(&other_ec, prepared.prehash()));
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hello",
            &prepared,
            &wrong_key,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // The right key over another M' (another message).
    let other = pqc::sign_prepare(&ml_seed, P, b"other").unwrap();
    let wrong_m = der(sign_digest(&ec, other.prehash()));
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hello",
            &prepared,
            &wrong_m,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // The right key over M' of another purpose.
    let other_purpose = pqc::sign_prepare(&ml_seed, b"pqc/external/v2", b"hello").unwrap();
    let wrong_p = der(sign_digest(&ec, other_purpose.prehash()));
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hello",
            &prepared,
            &wrong_p,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // The ECDSA signature is right, the preparation is for another message.
    let good = der(sign_digest(&ec, prepared.prehash()));
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hellp",
            &prepared,
            &good,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // A signature over the message M instead of M' (a signer that was handed the wrong bytes).
    let over_message: p521::ecdsa::Signature = ec.sign(b"hello");
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hello",
            &prepared,
            &der(over_message),
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // A preparation made with another ML-DSA seed.
    let foreign = pqc::sign_prepare(&[9; 32], P, b"hello").unwrap();
    assert_eq!(
        pqc::sign_finish(
            &public,
            P,
            b"hello",
            &foreign,
            &good,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // A public key of another composite key.
    let (_, _, other_public, _) = keys(9, 0x42);
    assert_eq!(
        pqc::sign_finish(
            &other_public,
            P,
            b"hello",
            &prepared,
            &good,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::VerifyFailed)
    );
    // Key and purpose errors come from verify.
    assert_eq!(
        pqc::sign_finish(
            &public[..2724],
            P,
            b"hello",
            &prepared,
            &good,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::InvalidKey)
    );
    assert_eq!(
        pqc::sign_finish(
            &public,
            b"",
            b"hello",
            &prepared,
            &good,
            EcdsaSignatureFormat::Der
        ),
        Err(Error::InvalidPurpose)
    );
}

#[test]
fn malformed_external_signatures_are_refused() {
    let (ml_seed, ec, public, _) = keys(7, 0x42);
    let prepared = pqc::sign_prepare(&ml_seed, P, b"hello").unwrap();
    let sig = sign_digest(&ec, prepared.prehash());
    let der = sig.to_der().as_bytes().to_vec();
    let raw = sig.to_bytes().to_vec();
    let finish = |s: &[u8], f| pqc::sign_finish(&public, P, b"hello", &prepared, s, f);
    use EcdsaSignatureFormat::{Der, Raw};
    // Raw in the DER slot and DER in the raw slot.
    assert_eq!(finish(&raw, Der), Err(Error::Malformed));
    assert_eq!(finish(&der, Raw), Err(Error::Malformed));
    // Wrong lengths, empty, trailing byte, raw with a zero half.
    assert_eq!(finish(&[], Der), Err(Error::Malformed));
    assert_eq!(finish(&[], Raw), Err(Error::Malformed));
    assert_eq!(finish(&raw[..131], Raw), Err(Error::Malformed));
    assert_eq!(
        finish(&[raw.as_slice(), &[0]].concat(), Raw),
        Err(Error::Malformed)
    );
    assert_eq!(
        finish(&[der.as_slice(), &[0]].concat(), Der),
        Err(Error::Malformed)
    );
    let mut r_zero = raw.clone();
    r_zero[..66].fill(0);
    assert_eq!(finish(&r_zero, Raw), Err(Error::Malformed));
    let mut s_big = raw.clone();
    s_big[66..].fill(0xff);
    assert_eq!(finish(&s_big, Raw), Err(Error::Malformed));
    // The good one still passes.
    assert!(finish(&der, Der).is_ok());
    assert!(finish(&raw, Raw).is_ok());
}
