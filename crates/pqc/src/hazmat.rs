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

/// Length of the caller-supplied encapsulation randomness: 32 bytes for ML-KEM-1024 (FIPS 203
/// `m`), then 48 bytes for the P-384 ephemeral scalar (the `ikmE` of draft-ietf-hpke-pq-05
/// Appendix A.6; draft-irtf-cfrg-hybrid-kems-12 `EncapsDerand`). 48 bytes that are zero or not
/// below the P-384 group order make the call panic (probability below 2^-189 for random bytes).
pub const ENCAP_SEED_LEN: usize = kem::ENCAP_SEED_LEN;

/// [`crate::seal`] with the MLKEM1024-P384 encapsulation randomness supplied by the caller.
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

/// [`crate::kem_encapsulate_export`] with the MLKEM1024-P384 encapsulation randomness
/// supplied by the caller.
pub fn kem_encapsulate_export_with_encap_seed(
    public_key: &[u8],
    purpose: &[u8],
    length: usize,
    encap_seed: &[u8; ENCAP_SEED_LEN],
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (pk, purpose_len) = export::prepare(public_key, purpose, length)?;
    export::encapsulate_prepared(&pk, purpose, purpose_len, length, encap_seed)
}

/// [`crate::sign`] with the deterministic variant of ML-DSA-87 (FIPS 204 Algorithm 2 with
/// `rnd` = 32 zero bytes) and plain RFC 6979 §3.2 ECDSA nonces (P-521, SHA-512) (no extra input). The ECDSA
/// signature is normalised to low S, as in [`crate::sign`].
pub fn sign_deterministic(
    private: &[u8],
    purpose: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    use p521::ecdsa::signature::hazmat::PrehashSigner as _;
    let m_prime = sig::prepare_sign(private, purpose, message)?;
    sig::sign_prepared(
        private,
        &m_prime,
        |key, m| key.sign_deterministic(m, crate::suites::COMPOSITE_LABEL),
        |key, prehash| {
            key.sign_prehash(prehash)
                .expect("RFC 6979 ECDSA signing cannot fail")
        },
    )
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

/// The ECDSA component of [`crate::verify`] on its own: ECDSA P-521 with SHA-512 over
/// `message`, a 133-byte uncompressed SEC1 public key and the same strict DER rules (RFC 10073
/// §3.3, RFC 5480 §2.2.3; high S accepted). For running ECDSA test vectors (Wycheproof)
/// against exactly the code [`crate::verify`] uses; every failure is `VerifyFailed`.
pub fn ecdsa_p521_sha512_verify(
    public_key: &[u8],
    message: &[u8],
    der_signature: &[u8],
) -> Result<(), Error> {
    sig::ecdsa_verify(public_key, message, der_signature)
}
