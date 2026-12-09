//! Suite `0x0003`: establish a shared secret with the HPKE exporter, single shot (RFC 9180
//! §5.3 and §6.2, base mode), X-Wing / HKDF-SHA256 / export-only AEAD `0xffff`.
//!
//! All cryptography is done by the `hpke` crate; this module only checks inputs and lays
//! out the bytes of FD §4.4:
//!
//! ```text
//! encapsulation    = suite_id (2) || enc (1120)
//! HPKE info        = purpose
//! exporter_context = suite_id (2) || len(purpose) (1) || purpose
//! secret           = Export(exporter_context, length), 16 <= length <= 64
//! ```
//!
//! The export-only AEAD id `0xffff` (RFC 9180 §7.3) is part of the HPKE key schedule's
//! suite id, so a secret exported here is cryptographically separate from anything a seal
//! (AEAD `0x0003`) of the same encapsulation could produce.

use hpke::aead::ExportOnlyAead;
use hpke::kdf::HkdfSha256;
use hpke::kem::{XWing, XWingRejectNonContrib};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use crate::kem::{ENCAP_SEED_LEN, OneShotRng, check_seed_len, parse_public_key};
use crate::suites::{
    EXPORT_ENCAPSULATION_LEN, EXPORT_MAX_LEN, EXPORT_MIN_LEN, EXPORT_SUITE_ID, SEAL_ENC_LEN,
    SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

type OpenPrivateKey = <XWingRejectNonContrib as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
type EncappedKey = <XWing as Kem>::EncappedKey;

/// Establishes a fresh shared secret of `length` bytes with the holder of `public_key`, for
/// `purpose`. Returns the 1122-byte encapsulation to send to the recipient and the secret.
///
/// The public key is checked as in [`crate::seal`] ([`Error::InvalidKey`]); `length` must be
/// 16 to 64 ([`Error::InvalidLength`]). There is no sender authentication (HPKE base mode):
/// the recipient learns only that whoever sent the encapsulation knows the secret.
pub fn kem_encapsulate_export(
    public_key: &[u8],
    purpose: &[u8],
    length: usize,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (pk, purpose_len) = prepare(public_key, purpose, length)?;
    let mut encap_seed = Zeroizing::new([0u8; ENCAP_SEED_LEN]);
    os_random(encap_seed.as_mut())?;
    encapsulate_prepared(&pk, purpose, purpose_len, length, &encap_seed)
}

/// Recovers the shared secret of [`kem_encapsulate_export`] with the recipient's 32-byte
/// private seed.
///
/// After the purpose, the length, the seed length and the frame (suite id `0x0003`, 1122
/// bytes) are checked, the only failure is a low-order X25519 part of `enc`
/// ([`Error::OpenFailed`]). A tampered `enc` does **not** fail: ML-KEM decapsulation uses
/// implicit rejection, so the recipient then derives a different, unrelated secret. Callers
/// confirm the secret (for example with a MAC or an AEAD under a derived key) before
/// relying on it.
pub fn kem_decapsulate_export(
    seed: &[u8],
    purpose: &[u8],
    encapsulation: &[u8],
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let purpose_len = purpose::check(purpose)?;
    check_length(length)?;
    check_seed_len(seed)?;
    if encapsulation.len() < SUITE_ID_LEN {
        return Err(Error::Malformed);
    }
    if encapsulation[..SUITE_ID_LEN] != EXPORT_SUITE_ID.to_be_bytes() {
        return Err(Error::UnsupportedSuite);
    }
    if encapsulation.len() != EXPORT_ENCAPSULATION_LEN {
        return Err(Error::Malformed);
    }
    let sk = OpenPrivateKey::from_bytes(seed).map_err(|_| Error::InvalidKey)?;
    let enc =
        EncappedKey::from_bytes(&encapsulation[SUITE_ID_LEN..]).map_err(|_| Error::OpenFailed)?;
    // XWingRejectNonContrib: fails only for a low-order X25519 part of enc (public data).
    let ctx = hpke::setup_receiver::<ExportOnlyAead, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        &sk,
        &enc,
        purpose,
    )
    .map_err(|_| Error::OpenFailed)?;
    let mut secret = Zeroizing::new(vec![0u8; length]);
    ctx.export(&exporter_context(purpose, purpose_len), &mut secret)
        .map_err(|_| Error::OpenFailed)?;
    Ok(secret)
}

fn check_length(length: usize) -> Result<(), Error> {
    if !(EXPORT_MIN_LEN..=EXPORT_MAX_LEN).contains(&length) {
        return Err(Error::InvalidLength);
    }
    Ok(())
}

/// Error precedence (vectors/README.md): purpose, length, public key.
pub(crate) fn prepare(
    public_key: &[u8],
    purpose: &[u8],
    length: usize,
) -> Result<(PublicKey, u8), Error> {
    let purpose_len = purpose::check(purpose)?;
    check_length(length)?;
    Ok((parse_public_key(public_key)?, purpose_len))
}

/// Encapsulates with the given 64 bytes of X-Wing randomness and exports.
pub(crate) fn encapsulate_prepared(
    pk: &PublicKey,
    purpose: &[u8],
    purpose_len: u8,
    length: usize,
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let mut rng = OneShotRng::new(encap_seed);
    // Cannot fail for X-Wing with a parsed key, nor the export at 16..=64 bytes.
    let (enc, ctx) = hpke::setup_sender_with_rng::<ExportOnlyAead, HkdfSha256, XWing>(
        &OpModeS::Base,
        pk,
        purpose,
        &mut rng,
    )
    .map_err(|_| Error::InvalidKey)?;
    let mut secret = Zeroizing::new(vec![0u8; length]);
    ctx.export(&exporter_context(purpose, purpose_len), &mut secret)
        .map_err(|_| Error::InvalidLength)?;
    let mut encapsulation = Vec::with_capacity(EXPORT_ENCAPSULATION_LEN);
    encapsulation.extend_from_slice(&EXPORT_SUITE_ID.to_be_bytes());
    encapsulation.extend_from_slice(&enc.to_bytes());
    debug_assert_eq!(encapsulation.len(), SUITE_ID_LEN + SEAL_ENC_LEN);
    Ok((encapsulation, secret))
}

fn exporter_context(purpose: &[u8], purpose_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUITE_ID_LEN + 1 + purpose.len());
    out.extend_from_slice(&EXPORT_SUITE_ID.to_be_bytes());
    out.push(purpose_len);
    out.extend_from_slice(purpose);
    out
}
