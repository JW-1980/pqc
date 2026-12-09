//! Non-contributory X25519 shares in suite 0x0001 (review F1): `seal` refuses a public key
//! whose X25519 part is a low-order point (`InvalidKey`), and `open` refuses a sealed
//! message whose X25519 ciphertext part is a low-order point (`OpenFailed`), as libsodium
//! 1.0.22's X-Wing and ext-sodium do.
//!
//! Each refusal is shown to come from the contributory check and not from some other
//! failure: the same inputs succeed with the `hpke` crate's accepting `XWing` variant.

#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;
#[path = "support/vectors_gen.rs"]
mod vectors_gen;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS};
use vectors_gen::{seal_with_x25519_part, with_x25519_public_part, x25519_low_order_points};

/// Deterministic test generator (a constant byte); only used to make hpke encapsulate.
struct FixedRng(u8);

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.fill(self.0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}

const PURPOSE: &[u8] = b"pqc/noncontrib/v1";
const AAD: &[u8] = b"aad";
const PLAINTEXT: &[u8] = b"non-contributory";

fn key() -> ([u8; 32], Vec<u8>) {
    let seed = [0x42u8; 32];
    (seed, pqc::kem_public_key(&seed).unwrap())
}

fn hpke_aad() -> Vec<u8> {
    [&[0x00, 0x01, PURPOSE.len() as u8][..], PURPOSE, AAD].concat()
}

/// Opens with hpke's X-Wing that ACCEPTS an all-zero X25519 shared secret.
fn accepting_open(seed: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    let sk = <XWing as Kem>::PrivateKey::from_bytes(seed).ok()?;
    let enc = <XWing as Kem>::EncappedKey::from_bytes(&sealed[2..1122]).ok()?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        PURPOSE,
        &sealed[1122..],
        &hpke_aad(),
    )
    .ok()
}

#[test]
fn seal_refuses_low_order_x25519_public_part() {
    let (_, pk) = key();
    let points = x25519_low_order_points();
    assert_eq!(points.len(), 5);
    for (name, _, point) in points {
        let bad = with_x25519_public_part(&pk, &point);
        assert_eq!(
            pqc::seal(&bad, PURPOSE, AAD, PLAINTEXT),
            Err(pqc::Error::InvalidKey),
            "{name}"
        );
        assert_eq!(
            pqc::hazmat::seal_with_encap_seed(&bad, PURPOSE, AAD, PLAINTEXT, &[7u8; 64]),
            Err(pqc::Error::InvalidKey),
            "{name}: deterministic path"
        );
        // The key is otherwise valid: hpke's own X-Wing encapsulates to it without
        // complaint, so the refusal is pqc's contributory check.
        let parsed = <XWing as Kem>::PublicKey::from_bytes(&bad).expect("ML-KEM part valid");
        let mut rng = FixedRng(0x17);
        assert!(
            hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeS::Base,
                &parsed,
                PURPOSE,
                PLAINTEXT,
                AAD,
                &mut rng,
            )
            .is_ok(),
            "{name}: accepting X-Wing seals"
        );
    }
}

#[test]
fn seal_accepts_ordinary_x25519_public_parts() {
    // Precedence and false positives: other X25519 parts (including the all-ones string,
    // which reduces to u = 18 and is not low order) are accepted.
    let (_, pk) = key();
    for pk_x in [[0xffu8; 32], [0x09; 32], {
        let mut b = [0u8; 32];
        b[0] = 9; // the base point
        b
    }] {
        let other = with_x25519_public_part(&pk, &pk_x);
        assert!(
            pqc::seal(&other, PURPOSE, AAD, PLAINTEXT).is_ok(),
            "{pk_x:02x?}"
        );
    }
    // A bad purpose is still reported before the key.
    let bad = with_x25519_public_part(&pk, &[0u8; 32]);
    assert_eq!(
        pqc::seal(&bad, b"", AAD, PLAINTEXT),
        Err(pqc::Error::InvalidPurpose)
    );
}

/// The hand-built construction is an ordinary X-Wing seal when given honest X25519 values,
/// so the low-order messages below differ from valid ones only in the X25519 part.
#[test]
fn hand_built_seal_with_honest_x25519_part_opens() {
    let (seed, pk) = key();
    let e = x25519_dalek::StaticSecret::from([0x33u8; 32]);
    let ct_x = x25519_dalek::PublicKey::from(&e).to_bytes();
    let pk_x: [u8; 32] = pk[1184..].try_into().unwrap();
    let ss_x = e
        .diffie_hellman(&x25519_dalek::PublicKey::from(pk_x))
        .to_bytes();
    let sealed = seal_with_x25519_part(&pk, PURPOSE, AAD, PLAINTEXT, &[1u8; 32], &ct_x, &ss_x);
    assert_eq!(
        &pqc::open(&seed, PURPOSE, AAD, &sealed).unwrap()[..],
        PLAINTEXT
    );
    // And with a wrong ss_x it does not open (the construction is not vacuous).
    let wrong = seal_with_x25519_part(&pk, PURPOSE, AAD, PLAINTEXT, &[1u8; 32], &ct_x, &[0u8; 32]);
    assert_eq!(
        pqc::open(&seed, PURPOSE, AAD, &wrong),
        Err(pqc::Error::OpenFailed)
    );
}

#[test]
fn open_refuses_low_order_x25519_ciphertext_part() {
    let (seed, pk) = key();
    for (name, _, point) in x25519_low_order_points() {
        let sealed =
            seal_with_x25519_part(&pk, PURPOSE, AAD, PLAINTEXT, &[2u8; 32], &point, &[0u8; 32]);
        assert_eq!(
            accepting_open(&seed, &sealed).as_deref(),
            Some(PLAINTEXT),
            "{name}: an accepting X-Wing opens it"
        );
        assert_eq!(
            pqc::open(&seed, PURPOSE, AAD, &sealed),
            Err(pqc::Error::OpenFailed),
            "{name}"
        );
    }
}

/// The contract vectors carry the same cases; check that each would open under an
/// accepting X-Wing, so the vector tests the check rather than some other failure.
#[test]
fn open_vectors_would_open_without_the_check() {
    let text = std::fs::read_to_string(vectors_gen::path()).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    let mut n = 0;
    for c in file["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        if !id.starts_with("open/non-contributory-") {
            continue;
        }
        let i = &c["inputs"];
        let b = |k: &str| hex::decode(i[k].as_str().unwrap()).unwrap();
        let seed: [u8; 32] = b("seed").try_into().unwrap();
        let sk = <XWing as Kem>::PrivateKey::from_bytes(&seed).unwrap();
        let sealed = b("sealed");
        let enc = <XWing as Kem>::EncappedKey::from_bytes(&sealed[2..1122]).unwrap();
        let aad = [
            &[0x00, 0x01, b("purpose").len() as u8][..],
            &b("purpose"),
            &b("aad"),
        ]
        .concat();
        let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
            &OpModeR::Base,
            &sk,
            &enc,
            &b("purpose"),
            &sealed[1122..],
            &aad,
        );
        assert_eq!(opened.as_deref(), Ok(&b"hello"[..]), "{id}");
        assert_eq!(c["expected"]["error"], "OpenFailed", "{id}");
        n += 1;
    }
    assert_eq!(n, 2);
}
