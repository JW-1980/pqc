//! Suite `0x0001`: HPKE base mode, single shot, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305.
//!
//! All cryptography is done by the `hpke` crate (which uses `x-wing` and `ml-kem`). This
//! module only checks inputs and lays out the bytes of FD §4.1:
//!
//! ```text
//! sealed    = suite_id (2) || enc (1120) || ciphertext (len(plaintext) + 16)
//! HPKE info = purpose
//! HPKE aad  = suite_id (2) || len(purpose) (1) || purpose || aad
//! ```

use core::convert::Infallible;

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use rand_core::{TryCryptoRng, TryRng, utils};
use zeroize::Zeroizing;

use crate::secret::{KemSeed, Secret};
use crate::suites::{
    SEAL_ENC_LEN, SEAL_PRIVATE_KEY_LEN, SEAL_PUBLIC_KEY_LEN, SEAL_SUITE_ID, SEAL_TAG_LEN,
    SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

type PrivateKey = <XWing as Kem>::PrivateKey;
type PublicKey = <XWing as Kem>::PublicKey;
type EncappedKey = <XWing as Kem>::EncappedKey;

/// Bytes of randomness one X-Wing encapsulation consumes (draft-connolly-cfrg-xwing-kem
/// §5.4.1 `eseed`: 32 bytes for ML-KEM, then 32 bytes for the X25519 ephemeral key).
pub(crate) const ENCAP_SEED_LEN: usize = 64;

/// Generates a recipient key pair: a fresh 32-byte private seed and its 1216-byte public key.
pub fn kem_generate() -> Result<(KemSeed, Vec<u8>), Error> {
    let mut seed = Secret::new([0u8; SEAL_PRIVATE_KEY_LEN]);
    os_random(seed.as_mut())?;
    let public_key = kem_public_key(seed.as_bytes())?;
    Ok((seed, public_key))
}

/// Derives the 1216-byte public key from a 32-byte private seed (X-Wing key derivation).
pub fn kem_public_key(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let sk = private_key(seed)?;
    Ok(XWing::sk_to_pk(&sk).to_bytes().to_vec())
}

/// Seals `plaintext` to `public_key` for `purpose`, authenticating `aad` as well.
///
/// The public key must pass the FIPS 203 encapsulation-key check, else [`Error::InvalidKey`].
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
/// [`Error::OpenFailed`], whatever its cause. The plaintext is wiped when dropped.
pub fn open(
    seed: &[u8],
    purpose: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let purpose_len = purpose::check(purpose)?;
    let sk = private_key(seed)?;
    if sealed.len() < SUITE_ID_LEN {
        return Err(Error::Malformed);
    }
    if sealed[..SUITE_ID_LEN] != SEAL_SUITE_ID.to_be_bytes() {
        return Err(Error::UnsupportedSuite);
    }
    if sealed.len() < SUITE_ID_LEN + SEAL_ENC_LEN + SEAL_TAG_LEN {
        return Err(Error::Malformed);
    }
    let (enc, ciphertext) = sealed[SUITE_ID_LEN..].split_at(SEAL_ENC_LEN);
    let enc = EncappedKey::from_bytes(enc).map_err(|_| Error::OpenFailed)?;
    let aad = hpke_aad(purpose, purpose_len, aad);
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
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

/// Checks the purpose and parses the public key (length and encapsulation-key check).
pub(crate) fn prepare_seal(public_key: &[u8], purpose: &[u8]) -> Result<(PublicKey, u8), Error> {
    let purpose_len = purpose::check(purpose)?;
    if public_key.len() != SEAL_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    // hpke parses through x_wing::EncapsulationKey::new, which runs the FIPS 203 §7.2
    // encapsulation-key (modulus) check on the ML-KEM part.
    let pk = PublicKey::from_bytes(public_key).map_err(|_| Error::InvalidKey)?;
    Ok((pk, purpose_len))
}

/// Seals with the given 64 bytes of encapsulation randomness.
pub(crate) fn seal_prepared(
    pk: &PublicKey,
    purpose: &[u8],
    purpose_len: u8,
    aad: &[u8],
    plaintext: &[u8],
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<Vec<u8>, Error> {
    let aad = hpke_aad(purpose, purpose_len, aad);
    let mut rng = OneShotRng(Some(encap_seed));
    // The only failures left are an encapsulation error (impossible for X-Wing with a
    // parsed key) and a plaintext beyond the AEAD's length limit: report them as Malformed.
    let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        pk,
        purpose,
        plaintext,
        &aad,
        &mut rng,
    )
    .map_err(|_| Error::Malformed)?;
    let mut sealed = Vec::with_capacity(SUITE_ID_LEN + SEAL_ENC_LEN + ciphertext.len());
    sealed.extend_from_slice(&SEAL_SUITE_ID.to_be_bytes());
    sealed.extend_from_slice(&enc.to_bytes());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

fn private_key(seed: &[u8]) -> Result<PrivateKey, Error> {
    if seed.len() != SEAL_PRIVATE_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    // The hpke X-Wing private key is the 32-byte X-Wing decapsulation key (the seed).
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

/// Hands hpke exactly the encapsulation randomness drawn (or supplied) beforehand.
///
/// hpke 0.15.2 draws exactly one 64-byte block per X-Wing encapsulation
/// (`XWing::encap_with_rng`), so a second draw or a different size is a broken
/// invariant of the pinned dependency and panics rather than yielding predictable bytes.
/// The X-Wing known-answer test through `hazmat::seal_with_encap_seed` checks this.
struct OneShotRng<'a>(Option<&'a [u8; ENCAP_SEED_LEN]>);

impl TryRng for OneShotRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        let seed = self.0.take().expect("encapsulation randomness drawn twice");
        assert_eq!(
            dest.len(),
            seed.len(),
            "unexpected encapsulation randomness size"
        );
        dest.copy_from_slice(seed);
        Ok(())
    }
}

impl TryCryptoRng for OneShotRng<'_> {}
