//! Suite `0x0101`: composite ML-DSA-65 + Ed25519 with SHA-512 pre-hash (RFC 10073,
//! `id-MLDSA65-Ed25519-SHA512`, OID 1.3.6.1.5.5.7.6.48), with `ctx = purpose`.
//!
//! ```text
//! M'          = Prefix || Label || len(ctx) (1) || ctx || SHA-512(M)        (RFC 10073 §3.2)
//! signature   = suite_id (2) || ML-DSA-65 sig (3309) || Ed25519 sig (64)
//! public key  = ML-DSA-65 public key (1952) || Ed25519 public key (32)
//! private key = ML-DSA-65 seed (32) || Ed25519 seed (32)
//! ```
//!
//! ML-DSA-65 signs `M'` with the Label as its FIPS 204 context; Ed25519 signs `M'`.
//! The message representative and the concatenations are the only cryptographic code
//! written here; the component algorithms come from `ml-dsa` and `ed25519-dalek`.

use core::convert::Infallible;

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, VerifyingKey};
use rand_core::{TryCryptoRng, TryRng, utils};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::secret::{Secret, SigPrivateKey};
use crate::suites::{
    COMPOSITE_LABEL, COMPOSITE_PREFIX, ED25519_SIGNATURE_LEN, MLDSA65_SIGNATURE_LEN,
    SIG_PRIVATE_KEY_LEN, SIG_PUBLIC_KEY_LEN, SIG_SIGNATURE_LEN, SIG_SUITE_ID, SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

const MLDSA_SEED_LEN: usize = 32;
const MLDSA_PUBLIC_KEY_LEN: usize = 1952;

/// Generates a signing key pair: 64 fresh private bytes (two independent seeds) and the
/// 1984-byte public key.
pub fn sig_generate() -> Result<(SigPrivateKey, Vec<u8>), Error> {
    let mut private = Secret::new([0u8; SIG_PRIVATE_KEY_LEN]);
    os_random(private.as_mut())?;
    let public_key = sig_public_key(private.as_bytes())?;
    Ok((private, public_key))
}

/// Derives the 1984-byte public key from the 64-byte private key.
pub fn sig_public_key(private: &[u8]) -> Result<Vec<u8>, Error> {
    let (ml, ed) = signing_keys(private)?;
    let mut out = Vec::with_capacity(SIG_PUBLIC_KEY_LEN);
    out.extend_from_slice(&ml.verifying_key().encode());
    out.extend_from_slice(ed.verifying_key().as_bytes());
    Ok(out)
}

/// Checks a signature public key without using it (FD §3, §6).
///
/// The key must be 1984 bytes: the ML-DSA-65 public key (1952 bytes) followed by the Ed25519
/// public key (32 bytes). Every 1952-byte string decodes as an ML-DSA-65 public key (`rho`
/// and the 10-bit packed `t1` have no invalid encodings, FIPS 204 Algorithm 23), so only its
/// length is checked. The Ed25519 part must be a canonical encoding (`y < p`, and the sign
/// bit not set for `x = 0`) of a curve point that is not of small order and lies in the
/// prime-order subgroup, the rule of libsodium's `crypto_core_ed25519_is_valid_point`. Any
/// failure is [`Error::InvalidKey`].
///
/// This is stricter than [`verify`], which (RFC 10073 §3.3, `verify_strict`) accepts a
/// signature under a mixed-order Ed25519 key in rare cases; an honestly generated key always
/// passes. A key that passes here can still fail to verify a given signature, of course.
pub fn check_sig_public_key(public_key: &[u8]) -> Result<(), Error> {
    if public_key.len() != SIG_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let ed: &[u8; 32] = public_key[MLDSA_PUBLIC_KEY_LEN..]
        .try_into()
        .map_err(|_| Error::InvalidKey)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| Error::InvalidKey)?;
    let point = key.to_edwards();
    // Re-encoding the decoded point gives the input back only for a canonical encoding.
    if key.is_weak() || !point.is_torsion_free() || point.compress().as_bytes() != ed {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Signs `message` for `purpose`. ML-DSA-65 is hedged with fresh randomness (FIPS 204
/// Algorithm 2, randomised variant); Ed25519 is deterministic by definition.
pub fn sign(private: &[u8], purpose: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    let m_prime = prepare_sign(private, purpose, message)?;
    os_random(rnd.as_mut())?;
    sign_prepared(private, &m_prime, |key, m| {
        key.sign_randomized(m, COMPOSITE_LABEL, &mut OneShotRng(Some(&rnd)))
    })
}

/// Verifies a composite signature. Accepts only if both the ML-DSA-65 and the Ed25519
/// signature verify over `M'` (Ed25519 with strict verification, see `docs/security.md`).
pub fn verify(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let ctx_len = purpose::check(purpose)?;
    if public_key.len() != SIG_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    if signature.len() < SUITE_ID_LEN {
        return Err(Error::Malformed);
    }
    if signature[..SUITE_ID_LEN] != SIG_SUITE_ID.to_be_bytes() {
        return Err(Error::UnsupportedSuite);
    }
    if signature.len() != SIG_SIGNATURE_LEN {
        return Err(Error::Malformed);
    }
    let m_prime = message_representative(COMPOSITE_LABEL, ctx_len, purpose, message);
    verify_components(public_key, &m_prime, &signature[SUITE_ID_LEN..])
}

/// RFC 10073 §3.3 steps 2 and 4 on lengths already checked: both components over `M'`.
fn verify_components(public_key: &[u8], m_prime: &[u8], body: &[u8]) -> Result<(), Error> {
    let (ml_pk, ed_pk) = public_key.split_at(MLDSA_PUBLIC_KEY_LEN);
    let (ml_sig, ed_sig) = body.split_at(MLDSA65_SIGNATURE_LEN);

    let ml_pk = EncodedVerifyingKey::<MlDsa65>::try_from(ml_pk).map_err(|_| Error::InvalidKey)?;
    let ml_ok = EncodedSignature::<MlDsa65>::try_from(ml_sig)
        .ok()
        .and_then(|enc| ml_dsa::Signature::<MlDsa65>::decode(&enc))
        .is_some_and(|sig| {
            VerifyingKey::<MlDsa65>::decode(&ml_pk).verify_with_context(
                m_prime,
                COMPOSITE_LABEL,
                &sig,
            )
        });
    if !ml_ok {
        return Err(Error::VerifyFailed);
    }

    // RFC 10073 §3.3 step 2: a component key or signature that does not decode means
    // "Invalid signature".
    let ed_pk: &[u8; 32] = ed_pk.try_into().map_err(|_| Error::InvalidKey)?;
    let ed_sig: &[u8; ED25519_SIGNATURE_LEN] = ed_sig.try_into().map_err(|_| Error::Malformed)?;
    let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(ed_pk).map_err(|_| Error::VerifyFailed)?;
    ed_pk
        .verify_strict(m_prime, &ed25519_dalek::Signature::from_bytes(ed_sig))
        .map_err(|_| Error::VerifyFailed)
}

/// Checks the purpose and the private key length and builds `M'`.
pub(crate) fn prepare_sign(
    private: &[u8],
    purpose: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let ctx_len = purpose::check(purpose)?;
    if private.len() != SIG_PRIVATE_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    Ok(message_representative(
        COMPOSITE_LABEL,
        ctx_len,
        purpose,
        message,
    ))
}

/// Signs `M'` with both components; `ml_sign` chooses hedged or deterministic ML-DSA.
pub(crate) fn sign_prepared(
    private: &[u8],
    m_prime: &[u8],
    ml_sign: impl FnOnce(
        &ExpandedSigningKey<MlDsa65>,
        &[u8],
    ) -> Result<ml_dsa::Signature<MlDsa65>, ml_dsa::signature::Error>,
) -> Result<Vec<u8>, Error> {
    let (ml, ed) = signing_keys(private)?;
    // The context is the fixed 30-byte label and the randomness was drawn beforehand, so
    // the only remaining failure would be ML-DSA rejection sampling exhausting its whole
    // nonce space, which has negligible probability (far below 2^-1000).
    let ml_sig = ml_sign(&ml, m_prime).expect("ML-DSA-65 signing cannot fail here");
    let ed_sig = ed.sign(m_prime);
    let mut out = Vec::with_capacity(SIG_SIGNATURE_LEN);
    out.extend_from_slice(&SIG_SUITE_ID.to_be_bytes());
    out.extend_from_slice(&ml_sig.encode());
    out.extend_from_slice(&ed_sig.to_bytes());
    Ok(out)
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` (RFC 10073 §2.2, §3.2).
pub(crate) fn message_representative(
    label: &[u8],
    ctx_len: u8,
    ctx: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(ctx_len);
    out.extend_from_slice(ctx);
    out.extend_from_slice(&Sha512::digest(message));
    out
}

fn signing_keys(
    private: &[u8],
) -> Result<(ExpandedSigningKey<MlDsa65>, ed25519_dalek::SigningKey), Error> {
    if private.len() != SIG_PRIVATE_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let (ml_seed, ed_seed) = private.split_at(MLDSA_SEED_LEN);
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(ml_seed);
    let ml = ExpandedSigningKey::<MlDsa65>::from_seed(&seed);
    seed.zeroize();
    let ed_seed: &[u8; 32] = ed_seed.try_into().map_err(|_| Error::InvalidKey)?;
    Ok((ml, ed25519_dalek::SigningKey::from_bytes(ed_seed)))
}

/// Hands ml-dsa exactly the 32 bytes of signing randomness (`rnd`) drawn beforehand, so
/// that a generator failure is reported as [`Error::RandomnessUnavailable`] before signing.
struct OneShotRng<'a>(Option<&'a [u8; 32]>);

impl TryRng for OneShotRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        let rnd = self.0.take().expect("signing randomness drawn twice");
        assert_eq!(dest.len(), rnd.len(), "unexpected signing randomness size");
        dest.copy_from_slice(rnd);
        Ok(())
    }
}

impl TryCryptoRng for OneShotRng<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 10073 Appendix D: both M' examples (MLDSA65-ECDSA-P256-SHA512, which is the
    /// algorithm the RFC chose for its examples; the construction is the same for every
    /// label), checked byte for byte.
    #[test]
    fn rfc10073_appendix_d_message_representative() {
        let label = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512";
        let m = unhex("00010203040506070809");
        let expected_no_ctx = unhex(
            "436f6d706f73697465416c676f726974686d5369676e6174757265733230323
             5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132
             000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2
             02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
        );
        assert_eq!(message_representative(label, 0, b"", &m), expected_no_ctx);

        let ctx = unhex("0813061205162623");
        let expected_ctx = unhex(
            "436f6d706f73697465416c676f726974686d5369676e6174757265733230323
             5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132
             0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c
             3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85
             4c342f903533",
        );
        assert_eq!(message_representative(label, 8, &ctx, &m), expected_ctx);
    }

    /// RFC 10073 Appendix E, `id-MLDSA65-Ed25519-SHA512`, signature `s` over an empty ctx.
    /// The public API requires a non-empty purpose, so the empty-ctx signature is checked
    /// at the component level here; `tests/rfc10073.rs` covers `sWithContext` end to end.
    #[test]
    fn rfc10073_empty_ctx_signature() {
        use base64::Engine as _;
        let b64 = |v: &serde_json::Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str().unwrap())
                .unwrap()
        };
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/third-party/rfc10073/testvectors.json"
        );
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let tc = file["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"] == "id-MLDSA65-Ed25519-SHA512")
            .unwrap();
        let (m, pk, s) = (b64(&file["m"]), b64(&tc["pk"]), b64(&tc["s"]));
        let m_prime = message_representative(COMPOSITE_LABEL, 0, b"", &m);
        assert_eq!(verify_components(&pk, &m_prime, &s), Ok(()));
        let other = message_representative(COMPOSITE_LABEL, 0, b"", b"other message");
        assert_eq!(verify_components(&pk, &other, &s), Err(Error::VerifyFailed));
    }

    #[test]
    fn prefix_and_label_bytes() {
        assert_eq!(
            COMPOSITE_PREFIX,
            unhex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235").as_slice()
        );
        assert_eq!(COMPOSITE_LABEL.len(), 30);
    }
}
