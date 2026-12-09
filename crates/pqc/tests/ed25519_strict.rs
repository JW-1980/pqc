//! Ed25519 strictness of `pqc::verify` (review F3, `docs/security.md` "Ed25519 rule").
//!
//! The rule is ed25519-dalek's `verify_strict`: S canonical (< L), R and A not of small
//! order, R compared as bytes with the canonical encoding of [S]B - [h]A (so a
//! non-canonical R fails), and the cofactorless equation. libsodium 1.0.18 to 1.0.22
//! (`crypto_sign_verify_detached`, used by the PHP package) decides the same on every case
//! below. For each crafted case the table also records what a lax (non-strict,
//! cofactorless) verifier and a cofactored verifier (`[8]([S]B - [h]A - R) = O`, the rule
//! in libsodium's unreleased `master` branch) would answer, so that a change of rule in
//! the code or in a backend shows up here and in the contract vectors.

#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;
#[path = "support/vectors_gen.rs"]
mod vectors_gen;

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha512};

const PURPOSE: &[u8] = b"pqc/vectors/v1";

/// (case, verify_strict / pqc, lax cofactorless, cofactored); `None` = key does not decode.
const TABLE: &[(&str, bool, bool, Option<bool>)] = &[
    ("ed-r-plus-torsion", false, false, Some(true)),
    ("ed-mixed-order-key", false, false, Some(true)),
    ("ed-mixed-order-key-h-0-mod-8", true, true, Some(true)),
    ("ed-small-order-key-r-small-s-0", false, true, Some(true)),
    ("ed-identity-key-r-identity-s-0", false, true, Some(true)),
    ("ed-identity-key", false, true, Some(true)),
    ("ed-noncanonical-identity-key", false, true, Some(true)),
    ("ed-s-plus-l", false, false, None),
    ("ed-noncanonical-r", false, false, Some(false)),
    ("ed-identity-r", false, true, Some(true)),
    ("ed-small-order-r", false, false, Some(true)),
];

/// `[8]([S]B - [h]A - R) == O` with canonical S required; `None` if S, R or A do not decode.
fn cofactored(a: &[u8; 32], sig: &[u8; 64], m: &[u8]) -> Option<bool> {
    let a_pt = CompressedEdwardsY(*a).decompress()?;
    let r_pt = CompressedEdwardsY(sig[..32].try_into().unwrap()).decompress()?;
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(sig[32..].try_into().unwrap()))?;
    let digest: [u8; 64] = Sha512::new()
        .chain_update(&sig[..32])
        .chain_update(a)
        .chain_update(m)
        .finalize()
        .into();
    let h = Scalar::from_bytes_mod_order_wide(&digest);
    let check = EdwardsPoint::mul_base(&s) - h * a_pt - r_pt;
    Some(check.mul_by_cofactor().is_identity())
}

#[test]
fn edge_cases_through_pqc_verify() {
    let private = (0u8..64).collect::<Vec<u8>>(); // sig-key-1 of the vectors
    let public = pqc::sig_public_key(&private).unwrap();
    let cases = vectors_gen::ed25519_edge_cases(PURPOSE);
    assert_eq!(cases.len(), TABLE.len());
    for (case, &(name, strict, lax, cof)) in cases.iter().zip(TABLE) {
        assert_eq!(case.name, name);
        let m_prime = pqc::hazmat::message_representative(PURPOSE, &case.message).unwrap();
        let det = pqc::hazmat::sign_deterministic(&private, PURPOSE, &case.message).unwrap();
        let sig = [&det[..2 + 3309], &case.ed_signature[..]].concat();
        let pk = [&public[..1952], &case.ed_public[..]].concat();
        let got = pqc::verify(&pk, PURPOSE, &case.message, &sig);
        assert_eq!(got.is_ok(), strict, "{name}: pqc::verify");
        if !strict {
            assert_eq!(got, Err(pqc::Error::VerifyFailed), "{name}");
        }
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&case.ed_public).expect(name);
        let s = ed25519_dalek::Signature::from_bytes(&case.ed_signature);
        assert_eq!(
            vk.verify_strict(&m_prime, &s).is_ok(),
            strict,
            "{name}: verify_strict"
        );
        assert_eq!(
            ed25519_dalek::Verifier::verify(&vk, &m_prime, &s).is_ok(),
            lax,
            "{name}: lax verify"
        );
        assert_eq!(
            cofactored(&case.ed_public, &case.ed_signature, &m_prime),
            cof,
            "{name}: cofactored"
        );
    }
}

/// The cases separate the strict rule from both alternatives: at least one case where a lax
/// verifier accepts and strict rejects, and one where a cofactored verifier does.
#[test]
fn table_distinguishes_the_rules() {
    assert!(TABLE.iter().any(|&(_, s, lax, _)| lax && !s));
    assert!(TABLE.iter().any(|&(_, s, _, c)| c == Some(true) && !s));
    assert!(
        TABLE.iter().any(|&(_, s, _, _)| s),
        "one accepted case pins mixed-order keys"
    );
}
