//! Suite `0x0002`: HPKE base mode, single shot, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM.
//!
//! All cryptography is done by the `hpke` crate (which uses `ml-kem`, `p384`, `sha3`,
//! `hkdf` and `aes-gcm`). This module only checks inputs and lays out the bytes of FD §4.1:
//!
//! ```text
//! sealed    = suite_id (2) || enc (1665) || ciphertext (len(plaintext) + 16)
//! HPKE info = purpose
//! HPKE aad  = suite_id (2) || len(purpose) (1) || purpose || aad
//! ```
//!
//! The KEM is MLKEM1024-P384 of draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 (the CG
//! framework of draft-irtf-cfrg-hybrid-kems-12 §5.5, HPKE KEM id `0x0051` in
//! draft-ietf-hpke-pq-05): `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

pub(crate) use crate::rng::FixedRng;
use crate::secret::{KemSeed, Secret};
use crate::suites::{
    SEAL_ENC_LEN, SEAL_PRIVATE_KEY_LEN, SEAL_PUBLIC_KEY_LEN, SEAL_SUITE_ID, SEAL_TAG_LEN,
    SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

pub(crate) type PrivateKey = <MlKem1024P384 as Kem>::PrivateKey;
pub(crate) type PublicKey = <MlKem1024P384 as Kem>::PublicKey;
pub(crate) type EncappedKey = <MlKem1024P384 as Kem>::EncappedKey;

/// Bytes of randomness one MLKEM1024-P384 encapsulation consumes: 32 for ML-KEM-1024
/// (FIPS 203 `m`), then 48 for the P-384 ephemeral scalar (`Group_T.Nseed`), in this order
/// (draft-irtf-cfrg-hybrid-kems-12 Appendix A; the `ikmE` of draft-ietf-hpke-pq-05 A.6).
pub(crate) const ENCAP_SEED_LEN: usize = 80;

/// Generates a recipient key pair: a fresh 32-byte private seed and its 1665-byte public key.
pub fn kem_generate() -> Result<(KemSeed, Vec<u8>), Error> {
    let mut seed = Secret::new([0u8; SEAL_PRIVATE_KEY_LEN]);
    os_random(seed.as_mut())?;
    let public_key = kem_public_key(seed.as_bytes())?;
    Ok((seed, public_key))
}

/// Derives the 1665-byte public key from a 32-byte private seed (MLKEM1024-P384
/// `DeriveKeyPair`: SHAKE256 expands the seed into the ML-KEM-1024 seed `d || z` and the
/// P-384 scalar seed).
pub fn kem_public_key(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let sk = private_key(seed)?;
    Ok(MlKem1024P384::sk_to_pk(&sk).to_bytes().to_vec())
}

/// Seals `plaintext` to `public_key` for `purpose`, authenticating `aad` as well.
///
/// The public key must pass the checks of [`check_kem_public_key`], else
/// [`Error::InvalidKey`].
pub fn seal(
    public_key: &[u8],
    purpose: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let (pk, purpose_len) = prepare_seal(public_key, purpose)?;
    let mut encap_seed = Zeroizing::new([0u8; ENCAP_SEED_LEN]);
    os_random(encap_seed.as_mut())?;
    seal_prepared(&pk, purpose, purpose_len, aad, plaintext, &encap_seed)
}

/// Opens a sealed message with the recipient's 32-byte private seed.
///
/// After the purpose, the key length and the suite header are checked, every failure is
/// [`Error::OpenFailed`], whatever its cause, including a P-384 part of `enc` that is not a
/// point of the curve. The plaintext is wiped when dropped.
pub fn open(
    seed: &[u8],
    purpose: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let purpose_len = purpose::check(purpose)?;
    // Error precedence (vectors/README.md): purpose, key, suite, length. Only the seed
    // length is checked here; the key is expanded (an ML-KEM key generation and a P-384
    // scalar multiplication) after the header checks, so malformed input costs no expansion.
    check_seed_len(seed)?;
    if sealed.len() < SUITE_ID_LEN {
        return Err(Error::Malformed);
    }
    if sealed[..SUITE_ID_LEN] != SEAL_SUITE_ID.to_be_bytes() {
        return Err(Error::UnsupportedSuite);
    }
    if sealed.len() < SUITE_ID_LEN + SEAL_ENC_LEN + SEAL_TAG_LEN {
        return Err(Error::Malformed);
    }
    let sk = private_key(seed)?;
    let (enc, ciphertext) = sealed[SUITE_ID_LEN..].split_at(SEAL_ENC_LEN);
    // Refuses a P-384 part that is not an uncompressed SEC1 encoding; decapsulation refuses
    // one that is not a curve point (hpke 0.15.2, `PublicKey::from_sec1_point`). Both are
    // public data, so the explicit failure reveals nothing secret (draft-irtf-cfrg-hybrid-
    // kems-12 §4.2: explicitly rejecting nominal groups).
    let enc = EncappedKey::from_bytes(enc).map_err(|_| Error::OpenFailed)?;
    let aad = hpke_aad(purpose, purpose_len, aad);
    hpke::single_shot_open::<AesGcm256, HkdfSha384, MlKem1024P384>(
        &OpModeR::Base,
        &sk,
        &enc,
        purpose,
        ciphertext,
        &aad,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error::OpenFailed)
}

/// Checks the purpose and parses the public key.
pub(crate) fn prepare_seal(public_key: &[u8], purpose: &[u8]) -> Result<(PublicKey, u8), Error> {
    let purpose_len = purpose::check(purpose)?;
    Ok((parse_public_key(public_key)?, purpose_len))
}

/// Checks a seal public key without using it: exactly the checks [`seal`] runs on its
/// `public_key` argument (FD §3, §6).
///
/// The key must be 1665 bytes, laid out as the ML-KEM-1024 encapsulation key (1568 bytes)
/// followed by the P-384 public key (97 bytes). The ML-KEM part must pass the FIPS 203
/// §7.2 encapsulation-key (modulus) check. The P-384 part must be an uncompressed SEC1
/// point (`0x04 || x || y`, 48-byte big-endian coordinates) with `x, y < p` that lies on
/// the curve; the point at infinity has no such encoding, and P-384 has cofactor 1, so every
/// accepted point has prime order. Any failure is [`Error::InvalidKey`]. A key that passes
/// is accepted by [`seal`] (and by `kem_encapsulate_export`) in every binding.
///
/// A key in the swapped layout (P-384 first) has the right length and is refused: its first
/// 1568 bytes then fail the modulus check with overwhelming probability, and its last 97
/// bytes are a valid curve point with negligible probability.
pub fn check_kem_public_key(public_key: &[u8]) -> Result<(), Error> {
    parse_public_key(public_key).map(|_| ())
}

/// Length, encapsulation-key check and P-384 point validation (all [`Error::InvalidKey`]).
pub(crate) fn parse_public_key(public_key: &[u8]) -> Result<PublicKey, Error> {
    if public_key.len() != SEAL_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    // hpke 0.15.2 parses the ML-KEM part with `EncapsulationKey::new` (the FIPS 203 §7.2
    // modulus check), refuses a P-384 part that is compressed or not a SEC1 encoding of the
    // right length, and validates the point with `PublicKey::from_sec1_point` (coordinates
    // below p, on the curve, not the identity).
    PublicKey::from_bytes(public_key).map_err(|_| Error::InvalidKey)
}

/// Seals with the given 80 bytes of encapsulation randomness.
pub(crate) fn seal_prepared(
    pk: &PublicKey,
    purpose: &[u8],
    purpose_len: u8,
    aad: &[u8],
    plaintext: &[u8],
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<Vec<u8>, Error> {
    let aad = hpke_aad(purpose, purpose_len, aad);
    let mut rng = FixedRng::new(encap_seed);
    // The only failures left are an encapsulation error (impossible for a parsed key) and a
    // plaintext beyond the AEAD's length limit: report them as Malformed.
    let (enc, ciphertext) =
        hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha384, MlKem1024P384>(
            &OpModeS::Base,
            pk,
            purpose,
            plaintext,
            &aad,
            &mut rng,
        )
        .map_err(|_| Error::Malformed)?;
    rng.finish();
    let mut sealed = Vec::with_capacity(SUITE_ID_LEN + SEAL_ENC_LEN + ciphertext.len());
    sealed.extend_from_slice(&SEAL_SUITE_ID.to_be_bytes());
    sealed.extend_from_slice(&enc.to_bytes());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

pub(crate) fn check_seed_len(seed: &[u8]) -> Result<(), Error> {
    if seed.len() != SEAL_PRIVATE_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

pub(crate) fn private_key(seed: &[u8]) -> Result<PrivateKey, Error> {
    check_seed_len(seed)?;
    // The hpke private key is the 32-byte hybrid seed; hpke expands it (`expandDecapsKeyG`).
    PrivateKey::from_bytes(seed).map_err(|_| Error::InvalidKey)
}

fn hpke_aad(purpose: &[u8], purpose_len: u8, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUITE_ID_LEN + 1 + purpose.len() + aad.len());
    out.extend_from_slice(&SEAL_SUITE_ID.to_be_bytes());
    out.push(purpose_len);
    out.extend_from_slice(purpose);
    out.extend_from_slice(aad);
    out
}
