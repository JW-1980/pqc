//! Public-key validation without use (FD §3, gap G4) and the SHA-512 pre-hash of signing
//! (FD §4.2, gap G8).

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::scalar::Scalar;
use pqc::Error;
use sha2::{Digest, Sha512};

fn sig_pk() -> Vec<u8> {
    pqc::sig_public_key(&[3u8; 64]).unwrap()
}

fn with_ed(pk: &[u8], ed: &[u8; 32]) -> Vec<u8> {
    [&pk[..1952], &ed[..]].concat()
}

#[test]
fn generated_keys_pass() {
    for _ in 0..8 {
        let (_, kem) = pqc::kem_generate().unwrap();
        assert_eq!(pqc::check_kem_public_key(&kem), Ok(()));
        let (_, sig) = pqc::sig_generate().unwrap();
        assert_eq!(pqc::check_sig_public_key(&sig), Ok(()));
    }
}

#[test]
fn lengths_and_kinds() {
    let kem = pqc::kem_public_key(&[3u8; 32]).unwrap();
    let sig = sig_pk();
    for bad in [
        &kem[..1215],
        &[kem.as_slice(), &[0]].concat()[..],
        &[],
        &sig[..],
    ] {
        assert_eq!(pqc::check_kem_public_key(bad), Err(Error::InvalidKey));
    }
    for bad in [
        &sig[..1983],
        &[sig.as_slice(), &[0]].concat()[..],
        &[],
        &kem[..],
    ] {
        assert_eq!(pqc::check_sig_public_key(bad), Err(Error::InvalidKey));
    }
}

/// G12: a key in the swapped layout (X25519 || ML-KEM, same 1216 bytes) is refused.
#[test]
fn swapped_kem_layout_is_refused() {
    for seed in 0u8..16 {
        let pk = pqc::kem_public_key(&[seed; 32]).unwrap();
        let swapped = [&pk[1184..], &pk[..1184]].concat();
        assert_eq!(pqc::check_kem_public_key(&swapped), Err(Error::InvalidKey));
        assert_eq!(
            pqc::seal(&swapped, b"p/q/v1", b"", b""),
            Err(Error::InvalidKey)
        );
    }
}

#[test]
fn ed25519_part_rules() {
    let pk = sig_pk();
    let a = ED25519_BASEPOINT_POINT * Scalar::from(7u8);
    let cases: [(&str, [u8; 32], bool); 5] = [
        ("prime-order point", a.compress().to_bytes(), true),
        (
            "identity",
            curve25519_dalek::EdwardsPoint::default()
                .compress()
                .to_bytes(),
            false,
        ),
        (
            "order-8 point",
            EIGHT_TORSION[1].compress().to_bytes(),
            false,
        ),
        (
            "mixed order aB + T8",
            (a + EIGHT_TORSION[1]).compress().to_bytes(),
            false,
        ),
        (
            "y = p + 3 (non-canonical)",
            {
                let mut y = [0xffu8; 32];
                y[0] = 0xf0;
                y[31] = 0x7f;
                y
            },
            false,
        ),
    ];
    for (name, ed, ok) in cases {
        let expected = if ok { Ok(()) } else { Err(Error::InvalidKey) };
        assert_eq!(
            pqc::check_sig_public_key(&with_ed(&pk, &ed)),
            expected,
            "{name}"
        );
    }
    // Not a point at all.
    let mut not_point = [0u8; 32];
    not_point[0] = 2;
    assert!(ed25519_dalek::VerifyingKey::from_bytes(&not_point).is_err());
    assert_eq!(
        pqc::check_sig_public_key(&with_ed(&pk, &not_point)),
        Err(Error::InvalidKey)
    );
}

/// G8: the message enters the composite signature only as SHA-512(M) (RFC 10073 §3.2), so
/// signing cost beyond one hash pass does not grow with the message, and `M'` has a fixed
/// length for a given purpose.
#[test]
fn message_is_prehashed_with_sha512() {
    let purpose = b"pqc/prehash/v1";
    for len in [0usize, 1, 1000, 1 << 20] {
        let message = vec![0x5au8; len];
        let m_prime = pqc::hazmat::message_representative(purpose, &message).unwrap();
        assert_eq!(m_prime.len(), 32 + 30 + 1 + purpose.len() + 64, "{len}");
        assert_eq!(
            &m_prime[m_prime.len() - 64..],
            Sha512::digest(&message).as_slice()
        );
    }
}
