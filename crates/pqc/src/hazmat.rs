//! Deterministic variants for test vectors only (FD §3). Enabled by the `hazmat` feature.
//!
//! **Do not use these in a product.** Reusing an encapsulation seed destroys the
//! confidentiality of every message sealed with it; deterministic ML-DSA signing gives up
//! the hedging against fault and side-channel attacks that [`crate::sign`] provides. The
//! WebAssembly and PHP packages must not export anything from this module.
//!
//! Feature unification: enabling `hazmat` anywhere in a build (for example through a crate
//! that lists `pqc` with this feature as a normal dependency) makes this module available
//! to every crate in that build. Products must enable it only in `[dev-dependencies]`.

use zeroize::Zeroizing;

use crate::{Error, export, kem, sig};

/// Length of the caller-supplied encapsulation seed: draft-connolly-cfrg-xwing-kem §5.4.1
/// `eseed` (first 32 bytes for ML-KEM-768, last 32 bytes for the X25519 ephemeral key).
pub const ENCAP_SEED_LEN: usize = kem::ENCAP_SEED_LEN;

/// [`crate::seal`] with the X-Wing encapsulation randomness supplied by the caller.
pub fn seal_with_encap_seed(
    public_key: &[u8],
    purpose: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<Vec<u8>, Error> {
    let (pk, purpose_len) = kem::prepare_seal(public_key, purpose)?;
    kem::seal_prepared(&pk, purpose, purpose_len, aad, plaintext, encap_seed)
}

/// [`crate::kem_encapsulate_export`] with the X-Wing encapsulation randomness supplied by
/// the caller.
pub fn kem_encapsulate_export_with_encap_seed(
    public_key: &[u8],
    purpose: &[u8],
    length: usize,
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (pk, purpose_len) = export::prepare(public_key, purpose, length)?;
    export::encapsulate_prepared(&pk, purpose, purpose_len, length, encap_seed)
}

/// [`crate::sign`] with the deterministic variant of ML-DSA-65 (FIPS 204 Algorithm 2 with
/// `rnd` = 32 zero bytes). Ed25519 is deterministic in both.
pub fn sign_deterministic(
    private: &[u8],
    purpose: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let m_prime = sig::prepare_sign(private, purpose, message)?;
    sig::sign_prepared(private, &m_prime, |key, m| {
        key.sign_deterministic(m, crate::suites::COMPOSITE_LABEL)
    })
}

/// The RFC 10073 message representative `M'` for `purpose` as ctx, for debugging bindings.
pub fn message_representative(purpose: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let ctx_len = crate::purpose::check(purpose)?;
    Ok(sig::message_representative(
        crate::suites::COMPOSITE_LABEL,
        ctx_len,
        purpose,
        message,
    ))
}
