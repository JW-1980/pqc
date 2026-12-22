//! Suite `0x0104`: composite ML-DSA-87 + ECDSA P-521 with SHA-512 pre-hash (RFC 10073,
//! `id-MLDSA87-ECDSA-P521-SHA512`, OID 1.3.6.1.5.5.7.6.54), with `ctx = purpose`.
//!
//! ```text
//! M'          = Prefix || Label || len(ctx) (1) || ctx || SHA-512(M)          (RFC 10073 §3.2)
//! signature   = suite_id (2) || ML-DSA-87 sig (4627) || ECDSA DER Ecdsa-Sig-Value (8..=139)
//! public key  = ML-DSA-87 public key (2592) || P-521 uncompressed SEC1 point (133)
//! private key = ML-DSA-87 seed (32) || ECPrivateKey DER (82, RFC 5915)        (RFC 10073 §4)
//! ```
//!
//! ML-DSA-87 signs `M'` with the Label as its FIPS 204 context (hedged); ECDSA signs `M'` with
//! SHA-512 (`ecdsa-with-SHA512`, RFC 10073 §6), with an RFC 6979 nonce hedged with 66 fresh
//! random bytes (RFC 6979 §3.6), and the signer always emits the low-S form. The verifier
//! accepts both S forms (FIPS 186-5 ECDSA; in the RFC 10073 P-521 example `s` (empty ctx) is
//! high-S and `sWithContext` is low-S).
//!
//! Everything cryptographic comes from RustCrypto crates: `ml-dsa` (FIPS 204), `p521` and
//! `ecdsa` (ECDSA, SEC1 point decoding with the curve check, RFC 6979 nonces, the strict DER
//! codec of `Ecdsa-Sig-Value`), `sec1` (RFC 5915 `ECPrivateKey`) and `sha2`. This module only
//! writes the thin RFC 10073 layer: `M'`, the concatenations and lengths, the exact private-key
//! form, and the error precedence.

use der::{Decode, Encode};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, VerifyingKey};
use p521::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use sec1::{EcParameters, EcPrivateKey};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::rng::FixedRng;
use crate::secret::{Secret, SigPrivateKey};
use crate::suites::{
    COMPOSITE_LABEL, COMPOSITE_PREFIX, ECDSA_PRIVATE_KEY_DER_LEN, ECDSA_SIGNATURE_MAX_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, P521_POINT_LEN, P521_SCALAR_LEN,
    SIG_PRIVATE_KEY_LEN, SIG_PUBLIC_KEY_LEN, SIG_SIGNATURE_MAX_LEN, SIG_SIGNATURE_MIN_LEN,
    SIG_SUITE_ID, SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

const MLDSA_SEED_LEN: usize = 32;
/// Signing randomness: 32 bytes ML-DSA `rnd`, then 66 bytes of RFC 6979 §3.6 extra input (the
/// `ecdsa` crate draws one field element's worth).
const SIGN_RANDOM_LEN: usize = 32 + P521_SCALAR_LEN;

/// `secp521r1` (1.3.132.0.35), the `namedCurve` of the private key's parameters.
const SECP521R1: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// Generates a signing key pair: a fresh 114-byte private key (an ML-DSA-87 seed and an
/// independent P-521 scalar in its ECPrivateKey form) and the 2725-byte public key.
pub fn sig_generate() -> Result<(SigPrivateKey, Vec<u8>), Error> {
    sig_generate_with(os_random)
}

/// [`sig_generate`] with an injectable randomness source (tests only differ from production
/// in the source). The seed is drawn first, then the scalar in its own draw(s), so the
/// P-521 scalar never derives from the ML-DSA seed.
fn sig_generate_with(
    mut random: impl FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<(SigPrivateKey, Vec<u8>), Error> {
    let mut seed = Zeroizing::new([0u8; MLDSA_SEED_LEN]);
    random(seed.as_mut())?;
    // FIPS 186-5 A.4.2 (rejection sampling): draw 521 bits (66 bytes with the top 7 bits of
    // the first byte cleared) and retry until the scalar is in [1, n-1]. A retry happens with
    // probability below 2^-259.
    let mut scalar = Zeroizing::new([0u8; P521_SCALAR_LEN]);
    loop {
        random(scalar.as_mut())?;
        scalar[0] &= 0x01;
        if signing_key_from_scalar(&scalar).is_some() {
            break;
        }
    }
    let der = ec_private_key_der(&scalar);
    let mut private = Secret::new([0u8; SIG_PRIVATE_KEY_LEN]);
    private.as_mut()[..MLDSA_SEED_LEN].copy_from_slice(seed.as_ref());
    private.as_mut()[MLDSA_SEED_LEN..].copy_from_slice(&der);
    let public_key = sig_public_key(private.as_bytes())?;
    Ok((private, public_key))
}

/// Derives the 2725-byte public key from the 114-byte private key.
///
/// The private key must be the ML-DSA-87 seed followed by exactly the 82-byte DER
/// `ECPrivateKey` of RFC 10073 §4 (version 1, a 66-byte scalar in `[1, n-1]`, the
/// `secp521r1` parameters, no public key), else [`Error::InvalidKey`].
pub fn sig_public_key(private: &[u8]) -> Result<Vec<u8>, Error> {
    let (ml, ec) = signing_keys(private)?;
    let mut out = Vec::with_capacity(SIG_PUBLIC_KEY_LEN);
    out.extend_from_slice(&ml.verifying_key().encode());
    out.extend_from_slice(ec.verifying_key().to_sec1_point(false).as_bytes());
    debug_assert_eq!(out.len(), SIG_PUBLIC_KEY_LEN);
    Ok(out)
}

/// Checks a signature public key without using it (FD §3, §6).
///
/// The key must be 2725 bytes: the ML-DSA-87 public key (2592 bytes) followed by the P-521
/// public key as an uncompressed SEC1 point (133 bytes: `0x04 || x || y`). Every 2592-byte
/// string decodes as an ML-DSA-87 public key (`rho` and the 10-bit packed `t1` have no
/// invalid encodings, FIPS 204 Algorithm 23), so only its length is checked. The P-521 part
/// must start with `0x04` (compressed points and the point at infinity are refused), have
/// `x < p` and `y < p`, and satisfy the curve equation (SP 800-186 §3.2.1.4; P-521 has
/// cofactor 1, so every curve point other than infinity is in the prime-order group). Any
/// failure is [`Error::InvalidKey`].
pub fn check_sig_public_key(public_key: &[u8]) -> Result<(), Error> {
    if public_key.len() != SIG_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    ecdsa_public_key(&public_key[MLDSA87_PUBLIC_KEY_LEN..])
        .map(|_| ())
        .ok_or(Error::InvalidKey)
}

/// Signs `message` for `purpose`. ML-DSA-87 is hedged with 32 fresh random bytes (FIPS 204
/// Algorithm 2, hedged variant); the ECDSA nonce is RFC 6979 with 66 fresh random bytes as
/// extra input (RFC 6979 §3.6). All randomness is drawn before signing, so a generator
/// failure is [`Error::RandomnessUnavailable`].
pub fn sign(private: &[u8], purpose: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let m_prime = prepare_sign(private, purpose, message)?;
    let mut rnd = Zeroizing::new([0u8; SIGN_RANDOM_LEN]);
    os_random(rnd.as_mut())?;
    let (ml_rnd, ec_rnd) = rnd.split_at(32);
    sign_prepared(
        private,
        &m_prime,
        |key, m| {
            let mut rng = FixedRng::new(ml_rnd);
            let sig = key.sign_randomized(m, COMPOSITE_LABEL, &mut rng);
            rng.finish();
            sig
        },
        |key, prehash| {
            let mut rng = FixedRng::new(ec_rnd);
            let sig: p521::ecdsa::Signature = key
                .sign_prehash_with_rng(&mut rng, prehash)
                .expect("ECDSA signing cannot fail with drawn randomness");
            rng.finish();
            sig
        },
    )
}

// ---------------------------------------------------------------------------------------
// External ECDSA signer (RFC 10073 §3.2: "component private keys stored in separate software or
// hardware keystores"): the ML-DSA-87 half is signed here from its 32-byte seed, the P-521 half
// by a key in a keystore that never leaves its module (WebCrypto; whether other keystores offer
// ECDSA P-521 with SHA-512 is not verified here).
//
// The two component keys must never be used on their own anywhere else, in particular not the
// P-521 key for another purpose or protocol and not the ML-DSA-87 seed outside this suite
// (RFC 10073 §9.3 key reuse): a component signature made outside the composite loses the
// binding of the composite label, the purpose and the other half. `docs/security.md` has the
// rule for callers.
//
// Order of the two steps. The order is this library's own, stricter choice inside RFC 10073
// §3.2, not something the RFC prescribes (step 4 makes the two halves independent, step 5 only
// reports an error); the reason is (§9.2.1): a ML-DSA signature over M' that leaves the process alone is a
// valid ML-DSA signature of an attacker-chosen message that carries no ECDSA half, i.e. the
// stripped half the composite exists to prevent): `sign_prepare` returns only `M'` and its
// hash and makes no signature at all. `sign_finish` checks the seed against the public key,
// then the ECDSA half, signs with ML-DSA only after both pass, and verifies the whole result.
// The ML-DSA signature is never exposed on its own.

/// The 32-byte seed of the ML-DSA-87 half of a composite private key, as the signer holds it
/// when the ECDSA half lives in hardware (RFC 10073 §4.2: the ML-DSA private key is the seed).
pub fn sig_mldsa_generate() -> Result<(Secret<MLDSA_SEED_LEN>, Vec<u8>), Error> {
    let mut seed = Secret::new([0u8; MLDSA_SEED_LEN]);
    os_random(seed.as_mut())?;
    let public_key = sig_mldsa_public_key(seed.as_bytes())?;
    Ok((seed, public_key))
}

/// The 2592-byte ML-DSA-87 public key of a 32-byte seed; [`Error::InvalidKey`] for any other
/// length.
pub fn sig_mldsa_public_key(seed: &[u8]) -> Result<Vec<u8>, Error> {
    let ml = mldsa_signing_key(seed)?;
    Ok(ml.verifying_key().encode().to_vec())
}

/// Builds the 2725-byte composite public key from the ML-DSA-87 public key (2592 bytes) and the
/// public point of an external P-521 key as an uncompressed SEC1 point (133 bytes, tag `0x04`).
/// The point is checked like [`check_sig_public_key`] does (`x`, `y` below `p`, on the curve);
/// any failure, also a wrong length, is [`Error::InvalidKey`].
pub fn sig_public_key_from_parts(mldsa_public: &[u8], p521_point: &[u8]) -> Result<Vec<u8>, Error> {
    if mldsa_public.len() != MLDSA87_PUBLIC_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    ecdsa_public_key(p521_point).ok_or(Error::InvalidKey)?;
    Ok([mldsa_public, p521_point].concat())
}

/// How an external signer encodes its ECDSA signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcdsaSignatureFormat {
    /// DER `Ecdsa-Sig-Value`, parsed as strictly as in [`verify`].
    Der,
    /// `r || s`, 66 bytes each (IEEE P1363, the output of WebCrypto `subtle.sign`).
    Raw,
}

/// The state between [`sign_prepare`] and [`sign_finish`]: the public key, purpose and message
/// are fixed here, so `sign_finish` cannot be given others. It is consumed by `sign_finish`
/// (one use), is not `Clone`, and its `Debug` shows no content.
pub struct PreparedSignature {
    public_key: Vec<u8>,
    purpose: Vec<u8>,
    message: Vec<u8>,
    m_prime: Vec<u8>,
    prehash: [u8; 64],
}

impl core::fmt::Debug for PreparedSignature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedSignature").finish_non_exhaustive()
    }
}

impl PreparedSignature {
    /// The message representative `M'` (RFC 10073 §3.2). A signer that hashes by itself
    /// (WebCrypto `subtle.sign` with `SHA-512`)
    /// signs these bytes.
    pub fn message_representative(&self) -> &[u8] {
        &self.m_prime
    }

    /// `SHA-512(M')`, for a signer that signs a digest. These 64 bytes are signed as they
    /// are, never padded: ECDSA P-521 with SHA-512 is `ecdsa-with-SHA512` over `M'`.
    pub fn prehash(&self) -> &[u8; 64] {
        &self.prehash
    }
}

/// First step of signing with an external ECDSA key: checks `purpose` and the 2725-byte
/// composite `public_key` (length, and the P-521 point as in [`check_sig_public_key`]) and
/// builds `M'`. No signature is made. Errors: [`Error::InvalidPurpose`], [`Error::InvalidKey`].
pub fn sign_prepare(
    public_key: &[u8],
    purpose: &[u8],
    message: &[u8],
) -> Result<PreparedSignature, Error> {
    let ctx_len = purpose::check(purpose)?;
    check_sig_public_key(public_key)?;
    let m_prime = message_representative(COMPOSITE_LABEL, ctx_len, purpose, message);
    Ok(PreparedSignature {
        public_key: public_key.to_vec(),
        purpose: purpose.to_vec(),
        message: message.to_vec(),
        prehash: Sha512::digest(&m_prime).into(),
        m_prime,
    })
}

/// Second step. In this order: (1) the 32-byte `mldsa_seed` must belong to the ML-DSA half of
/// the public key ([`Error::InvalidKey`] otherwise); (2) the external signature is parsed
/// strictly in `format` ([`Error::Malformed`]), converted to low S and verified over `M'` with
/// the public key's P-521 point ([`Error::VerifyFailed`]); (3) only then the ML-DSA-87 half is
/// signed (hedged, 32 fresh random bytes); (4) the whole composite signature is verified with
/// [`verify`] before it is returned. The signature is the same bytes [`sign`] would give.
pub fn sign_finish(
    prepared: PreparedSignature,
    mldsa_seed: &[u8],
    ecdsa_signature: &[u8],
    format: EcdsaSignatureFormat,
) -> Result<Vec<u8>, Error> {
    sign_finish_with(prepared, mldsa_seed, ecdsa_signature, format, os_random)
}

/// [`sign_finish`] with an injectable randomness source for the ML-DSA step (tests only; the
/// public function always passes the operating system). `random` is called exactly once, and
/// only after the seed and the ECDSA half have been checked.
fn sign_finish_with(
    prepared: PreparedSignature,
    mldsa_seed: &[u8],
    ecdsa_signature: &[u8],
    format: EcdsaSignatureFormat,
    random: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
    let ml = mldsa_signing_key(mldsa_seed)?;
    let (ml_pk, ec_pk) = prepared.public_key.split_at(MLDSA87_PUBLIC_KEY_LEN);
    if ml.verifying_key().encode().as_slice() != ml_pk {
        return Err(Error::InvalidKey);
    }
    let parsed = match format {
        EcdsaSignatureFormat::Der => parse_ecdsa_der(ecdsa_signature),
        EcdsaSignatureFormat::Raw => p521::ecdsa::Signature::try_from(ecdsa_signature).ok(),
    }
    .ok_or(Error::Malformed)?;
    let der = encode_ecdsa_der(&parsed.normalize_s());
    ecdsa_verify(ec_pk, &prepared.m_prime, &der)?;

    let mut rnd = Zeroizing::new([0u8; 32]);
    random(rnd.as_mut())?;
    let mut rng = FixedRng::new(rnd.as_ref());
    let ml_sig = ml
        .sign_randomized(&prepared.m_prime, COMPOSITE_LABEL, &mut rng)
        .expect("ML-DSA-87 signing cannot fail here");
    rng.finish();
    let mut out = Vec::with_capacity(SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + der.len());
    out.extend_from_slice(&SIG_SUITE_ID.to_be_bytes());
    out.extend_from_slice(&ml_sig.encode());
    out.extend_from_slice(&der);
    verify(
        &prepared.public_key,
        &prepared.purpose,
        &prepared.message,
        &out,
    )?;
    Ok(out)
}

fn mldsa_signing_key(seed: &[u8]) -> Result<ExpandedSigningKey<MlDsa87>, Error> {
    if seed.len() != MLDSA_SEED_LEN {
        return Err(Error::InvalidKey);
    }
    let mut s = ml_dsa::Seed::default();
    s.copy_from_slice(seed);
    let ml = ExpandedSigningKey::<MlDsa87>::from_seed(&s);
    s.zeroize();
    Ok(ml)
}

/// Verifies a composite signature. Accepts only if both the ML-DSA-87 and the ECDSA P-521
/// signature verify over `M'`.
///
/// Error precedence: the purpose ([`Error::InvalidPurpose`]), the public key length
/// ([`Error::InvalidKey`]), fewer than two bytes ([`Error::Malformed`]), a suite id other than
/// `0x0104` ([`Error::UnsupportedSuite`]), a length outside 4637..=4768 bytes
/// ([`Error::Malformed`]); everything else, including a P-521 key that is not a curve point and
/// an ECDSA signature that is not strict DER, is [`Error::VerifyFailed`].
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
    if !(SIG_SIGNATURE_MIN_LEN..=SIG_SIGNATURE_MAX_LEN).contains(&signature.len()) {
        return Err(Error::Malformed);
    }
    let m_prime = message_representative(COMPOSITE_LABEL, ctx_len, purpose, message);
    verify_components(public_key, &m_prime, &signature[SUITE_ID_LEN..])
}

/// RFC 10073 §3.3 on lengths already checked: both components over `M'`. A component key or
/// signature that does not decode means "Invalid signature" (RFC 10073 §3.3 step 2).
fn verify_components(public_key: &[u8], m_prime: &[u8], body: &[u8]) -> Result<(), Error> {
    let (ml_pk, ec_pk) = public_key.split_at(MLDSA87_PUBLIC_KEY_LEN);
    let (ml_sig, ec_sig) = body.split_at(MLDSA87_SIGNATURE_LEN);

    let ml_pk = EncodedVerifyingKey::<MlDsa87>::try_from(ml_pk).map_err(|_| Error::InvalidKey)?;
    let ml_ok = EncodedSignature::<MlDsa87>::try_from(ml_sig)
        .ok()
        .and_then(|enc| ml_dsa::Signature::<MlDsa87>::decode(&enc))
        .is_some_and(|sig| {
            VerifyingKey::<MlDsa87>::decode(&ml_pk).verify_with_context(
                m_prime,
                COMPOSITE_LABEL,
                &sig,
            )
        });
    if !ml_ok {
        return Err(Error::VerifyFailed);
    }

    ecdsa_verify(ec_pk, m_prime, ec_sig)
}

/// The ECDSA component of RFC 10073 §3.3: ECDSA P-521 with SHA-512 over `message`, with an
/// uncompressed SEC1 public key and a strictly DER-encoded signature. Any failure, including
/// a key that is not a curve point, is `VerifyFailed`.
pub(crate) fn ecdsa_verify(public_key: &[u8], message: &[u8], der: &[u8]) -> Result<(), Error> {
    let ec_pk = ecdsa_public_key(public_key).ok_or(Error::VerifyFailed)?;
    let ec_sig = parse_ecdsa_der(der).ok_or(Error::VerifyFailed)?;
    // The pre-hash is the 64-byte SHA-512 digest itself (never padded to 66 bytes: RUSTSEC-2026-0662).
    ec_pk
        .verify_prehash(&Sha512::digest(message), &ec_sig)
        .map_err(|_| Error::VerifyFailed)
}

/// Decodes a 133-byte uncompressed SEC1 P-521 point: tag `0x04`, coordinates below `p`, on the
/// curve. `None` for anything else (compressed, infinity, off-curve, wrong length).
pub(crate) fn ecdsa_public_key(bytes: &[u8]) -> Option<p521::ecdsa::VerifyingKey> {
    if bytes.len() != P521_POINT_LEN || bytes[0] != 0x04 {
        return None;
    }
    p521::ecdsa::VerifyingKey::from_sec1_bytes(bytes).ok()
}

/// Strict DER decoding of `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 5480
/// §2.2.3, X.690 DER), by the `ecdsa` crate (built on the `der` crate, which accepts only
/// minimal definite lengths and minimal non-negative INTEGERs and rejects trailing bytes), plus
/// the bound of at most 66 value bytes per integer and `1 <= r, s < n`. High S is accepted.
pub(crate) fn parse_ecdsa_der(der: &[u8]) -> Option<p521::ecdsa::Signature> {
    if der.len() > ECDSA_SIGNATURE_MAX_LEN {
        return None;
    }
    p521::ecdsa::Signature::from_der(der).ok()
}

/// DER encoding of `Ecdsa-Sig-Value` (minimal INTEGERs), by the `ecdsa` crate.
pub(crate) fn encode_ecdsa_der(sig: &p521::ecdsa::Signature) -> Vec<u8> {
    sig.to_der().as_bytes().to_vec()
}

/// The RFC 5915 `ECPrivateKey` of a scalar as RFC 10073 §4 wants it: version 1, the 66-byte
/// scalar, `[0] namedCurve secp521r1`, no `publicKey`. Built by `sec1`.
fn ec_private_key_der(scalar: &[u8; P521_SCALAR_LEN]) -> Zeroizing<Vec<u8>> {
    let key = EcPrivateKey {
        private_key: scalar,
        parameters: Some(EcParameters::NamedCurve(SECP521R1)),
        public_key: None,
    };
    Zeroizing::new(
        key.to_der()
            .expect("ECPrivateKey of a fixed-size scalar encodes"),
    )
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

/// Signs `M'` with both components; `ml_sign` chooses hedged or deterministic ML-DSA and
/// `ec_sign` hedged or plain RFC 6979 ECDSA over the SHA-512 pre-hash of `M'`.
pub(crate) fn sign_prepared(
    private: &[u8],
    m_prime: &[u8],
    ml_sign: impl FnOnce(
        &ExpandedSigningKey<MlDsa87>,
        &[u8],
    ) -> Result<ml_dsa::Signature<MlDsa87>, ml_dsa::signature::Error>,
    ec_sign: impl FnOnce(&p521::ecdsa::SigningKey, &[u8]) -> p521::ecdsa::Signature,
) -> Result<Vec<u8>, Error> {
    let (ml, ec) = signing_keys(private)?;
    // The context is the fixed 33-byte label and the randomness was drawn beforehand, so
    // the only remaining failure would be ML-DSA rejection sampling exhausting its whole
    // nonce space, which has negligible probability (far below 2^-1000).
    let ml_sig = ml_sign(&ml, m_prime).expect("ML-DSA-87 signing cannot fail here");
    // The signer always emits low S; verifiers accept either form (module docs). The
    // pre-hash is the 64-byte SHA-512 digest, never padded (RUSTSEC-2026-0662).
    let ec_sig = ec_sign(&ec, &Sha512::digest(m_prime)).normalize_s();
    let der = encode_ecdsa_der(&ec_sig);
    let mut out = Vec::with_capacity(SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + der.len());
    out.extend_from_slice(&SIG_SUITE_ID.to_be_bytes());
    out.extend_from_slice(&ml_sig.encode());
    out.extend_from_slice(&der);
    Ok(out)
}

/// `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` (RFC 10073 §3.2).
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

/// Parses the 114-byte private key into the two component signing keys.
fn signing_keys(
    private: &[u8],
) -> Result<(ExpandedSigningKey<MlDsa87>, p521::ecdsa::SigningKey), Error> {
    if private.len() != SIG_PRIVATE_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let (ml_seed, ec_der) = private.split_at(MLDSA_SEED_LEN);
    let ec = parse_ec_private_key(ec_der).ok_or(Error::InvalidKey)?;
    let mut seed = ml_dsa::Seed::default();
    seed.copy_from_slice(ml_seed);
    let ml = ExpandedSigningKey::<MlDsa87>::from_seed(&seed);
    seed.zeroize();
    Ok((ml, ec))
}

/// Accepts exactly the 82-byte RFC 5915 `ECPrivateKey` this crate emits (and the RFC 10073
/// examples use): version 1, a 66-byte scalar in `[1, n-1]`, `[0] secp521r1`, no publicKey.
/// `sec1` parses it; the key is then re-encoded and the bytes must match, which rules out every
/// other DER form of the same fields.
pub(crate) fn parse_ec_private_key(der: &[u8]) -> Option<p521::ecdsa::SigningKey> {
    if der.len() != ECDSA_PRIVATE_KEY_DER_LEN {
        return None;
    }
    let parsed = EcPrivateKey::from_der(der).ok()?;
    if parsed.public_key.is_some() || parsed.parameters != Some(EcParameters::NamedCurve(SECP521R1))
    {
        return None;
    }
    let scalar: &[u8; P521_SCALAR_LEN] = parsed.private_key.try_into().ok()?;
    if *ec_private_key_der(scalar) != *der {
        return None;
    }
    signing_key_from_scalar(scalar)
}

/// The signing key of a 66-byte scalar in `[1, n-1]`; the temporary field-element copy is wiped.
fn signing_key_from_scalar(scalar: &[u8; P521_SCALAR_LEN]) -> Option<p521::ecdsa::SigningKey> {
    let bytes = Zeroizing::new(p521::FieldBytes::from(*scalar));
    p521::ecdsa::SigningKey::from_bytes(&bytes).ok()
}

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

    fn rfc_case() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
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
            .find(|t| t["tcId"] == "id-MLDSA87-ECDSA-P521-SHA512")
            .unwrap();
        (
            b64(&file["m"]),
            b64(&tc["pk"]),
            b64(&tc["sk"]),
            b64(&tc["s"]),
        )
    }

    /// RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P521-SHA512`, signature `s` over an empty ctx.
    /// The public API requires a non-empty purpose, so the empty-ctx signature is checked
    /// at the component level here; `tests/rfc10073.rs` covers `sWithContext` end to end.
    #[test]
    fn rfc10073_empty_ctx_signature() {
        let (m, pk, sk, s) = rfc_case();
        assert_eq!(sig_public_key(&sk).unwrap(), pk);
        let m_prime = message_representative(COMPOSITE_LABEL, 0, b"", &m);
        assert_eq!(verify_components(&pk, &m_prime, &s), Ok(()));
        let other = message_representative(COMPOSITE_LABEL, 0, b"", b"other message");
        assert_eq!(verify_components(&pk, &other, &s), Err(Error::VerifyFailed));
        // Our encoder reproduces the RFC's DER byte for byte (long-form SEQUENCE length).
        let der = &s[MLDSA87_SIGNATURE_LEN..];
        assert_eq!(der[..2], [0x30, 0x81]);
        assert_eq!(encode_ecdsa_der(&parse_ecdsa_der(der).unwrap()), der);
        // The RFC's empty-ctx `s` is high-S (its ECDSA half differs from its low-S twin), and
        // verify accepts it; `sWithContext` is low-S (checked in tests/rfc10073.rs).
        let parsed = parse_ecdsa_der(der).unwrap();
        assert_ne!(
            parsed.normalize_s(),
            parsed,
            "RFC `s` (empty ctx) is high-S"
        );
    }

    /// L4: the P-521 scalar comes from its own draw, not from the ML-DSA seed, and a scalar
    /// outside [1, n-1] is redrawn. A generator that derived the scalar from the seed would
    /// not produce the bytes this injected source hands out for the second and third draw.
    #[test]
    fn scalar_is_drawn_apart_from_the_seed_and_redrawn_when_out_of_range() {
        let mut draws: Vec<usize> = Vec::new();
        let (private, public) = sig_generate_with(|buf: &mut [u8]| {
            draws.push(buf.len());
            match draws.len() {
                1 => buf.fill(0x11),
                // 0x01 ff ... ff is above n: rejected, the scalar is drawn again.
                2 => {
                    buf.fill(0xff);
                    buf[0] = 0xfd; // the generator masks the top byte to 0x01
                }
                _ => {
                    buf.fill(0x22);
                    buf[0] = 0x00;
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(draws, [32, 66, 66]);
        let key = private.as_bytes();
        assert_eq!(&key[..32], &[0x11; 32]);
        let mut scalar = [0x22u8; 66];
        scalar[0] = 0x00;
        assert_eq!(&key[32 + 7..32 + 73], &scalar);
        assert_ne!(&key[32 + 7..32 + 39], &key[..32]);
        assert_eq!(sig_public_key(key).unwrap(), public);
    }

    /// R1: the ML-DSA step draws its randomness (hedging) and runs only after the seed and the
    /// ECDSA half are known good.
    #[test]
    fn finish_hedges_and_draws_randomness_only_after_the_ecdsa_check() {
        use p521::ecdsa::signature::hazmat::PrehashSigner as _;
        let mut scalar = [0x42u8; P521_SCALAR_LEN];
        scalar[0] = 0;
        let ec = p521::ecdsa::SigningKey::from_bytes(&scalar.into()).unwrap();
        let seed = [7u8; MLDSA_SEED_LEN];
        let public = sig_public_key_from_parts(
            &sig_mldsa_public_key(&seed).unwrap(),
            ec.verifying_key().to_sec1_point(false).as_bytes(),
        )
        .unwrap();
        let prep = || sign_prepare(&public, b"pqc/hedge/v1", b"message").unwrap();
        let good: p521::ecdsa::Signature = ec.sign_prehash(prep().prehash()).unwrap();
        let wrong: p521::ecdsa::Signature = ec.sign_prehash(&[1u8; 64]).unwrap();
        let raw = |sig: &p521::ecdsa::Signature| sig.to_bytes().to_vec();
        let ml_half = |out: &[u8]| out[SUITE_ID_LEN..SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN].to_vec();

        // Twice with the same ECDSA half: the ML-DSA halves differ (fresh randomness each time),
        // the ECDSA halves are equal, and both verify.
        let a = sign_finish(prep(), &seed, &raw(&good), EcdsaSignatureFormat::Raw).unwrap();
        let b = sign_finish(prep(), &seed, &raw(&good), EcdsaSignatureFormat::Raw).unwrap();
        assert_ne!(ml_half(&a), ml_half(&b), "ML-DSA is hedged");
        assert_eq!(
            a[SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN..],
            b[SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN..]
        );
        assert_eq!(verify(&public, b"pqc/hedge/v1", b"message", &a), Ok(()));
        assert_eq!(verify(&public, b"pqc/hedge/v1", b"message", &b), Ok(()));

        // The injected source is drawn once, 32 bytes, for a good ECDSA half ...
        let mut draws = Vec::new();
        let out = sign_finish_with(
            prep(),
            &seed,
            &raw(&good),
            EcdsaSignatureFormat::Raw,
            |buf| {
                draws.push(buf.len());
                buf.fill(0x5a);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(draws, [32]);
        assert_eq!(verify(&public, b"pqc/hedge/v1", b"message", &out), Ok(()));
        // ... and never for a wrong ECDSA half, a malformed one or a wrong seed.
        let never = |_: &mut [u8]| -> Result<(), Error> { panic!("ML-DSA step reached") };
        assert_eq!(
            sign_finish_with(
                prep(),
                &seed,
                &raw(&wrong),
                EcdsaSignatureFormat::Raw,
                never
            ),
            Err(Error::VerifyFailed)
        );
        assert_eq!(
            sign_finish_with(prep(), &seed, &[0u8; 131], EcdsaSignatureFormat::Raw, never),
            Err(Error::Malformed)
        );
        assert_eq!(
            sign_finish_with(
                prep(),
                &[9u8; 32],
                &raw(&good),
                EcdsaSignatureFormat::Raw,
                never
            ),
            Err(Error::InvalidKey)
        );
        // A failing source is reported, not replaced.
        assert_eq!(
            sign_finish_with(
                prep(),
                &seed,
                &raw(&good),
                EcdsaSignatureFormat::Raw,
                |_| { Err(Error::RandomnessUnavailable) }
            ),
            Err(Error::RandomnessUnavailable)
        );
    }

    /// R4a: r or s with two leading zero bytes (66-byte `r || s`, so the first byte is zero half
    /// of the time and the second one in 1 of 256) is accepted, and the DER written for it is the
    /// minimal one.
    #[test]
    fn two_leading_zero_bytes_in_r_or_s_survive_the_raw_format() {
        use p521::ecdsa::signature::hazmat::PrehashSigner as _;
        let mut scalar = [0x42u8; P521_SCALAR_LEN];
        scalar[0] = 0;
        let ec = p521::ecdsa::SigningKey::from_bytes(&scalar.into()).unwrap();
        let seed = [7u8; MLDSA_SEED_LEN];
        let public = sig_public_key_from_parts(
            &sig_mldsa_public_key(&seed).unwrap(),
            ec.verifying_key().to_sec1_point(false).as_bytes(),
        )
        .unwrap();
        let (mut r_hits, mut s_hits) = (0, 0);
        for i in 0..20_000u32 {
            let message = i.to_be_bytes();
            let prepared = sign_prepare(&public, b"pqc/zero/v1", &message).unwrap();
            let sig: p521::ecdsa::Signature = ec.sign_prehash(prepared.prehash()).unwrap();
            let raw = sig.to_bytes();
            let (r_zero, s_zero) = (raw[..2] == [0, 0], raw[66..68] == [0, 0]);
            if !(r_zero || s_zero) {
                continue;
            }
            r_hits += usize::from(r_zero);
            s_hits += usize::from(s_zero);
            let out = sign_finish(prepared, &seed, &raw, EcdsaSignatureFormat::Raw).unwrap();
            assert_eq!(verify(&public, b"pqc/zero/v1", &message, &out), Ok(()));
            // The DER holds r without its zero bytes (at most 64 value bytes).
            let parsed = parse_ecdsa_der(&out[SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN..]).unwrap();
            let r = parsed.r().to_bytes();
            assert_eq!(r[..2] == [0, 0], r_zero);
            if r_hits >= 2 && s_hits >= 2 {
                break;
            }
        }
        assert!(
            r_hits >= 2 && s_hits >= 2,
            "r hits {r_hits}, s hits {s_hits}"
        );
    }

    /// Builds `SEQUENCE { INTEGER r, INTEGER s }` from raw INTEGER contents.
    fn enc(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02, r.len() as u8];
        body.extend_from_slice(r);
        body.extend_from_slice(&[0x02, s.len() as u8]);
        body.extend_from_slice(s);
        let mut out = vec![0x30];
        if body.len() >= 0x80 {
            out.push(0x81);
        }
        out.push(body.len() as u8);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn der_parser_is_strict() {
        let (_, _, _, s) = rfc_case();
        let der = s[MLDSA87_SIGNATURE_LEN..].to_vec();
        assert!(parse_ecdsa_der(&der).is_some());
        let mut trailing = der.clone();
        trailing.push(0);
        assert!(parse_ecdsa_der(&trailing).is_none());
        // A trailing byte inside the SEQUENCE (its length adjusted to cover it).
        let mut inner = der.clone();
        inner.push(0);
        inner[2] += 1;
        assert!(parse_ecdsa_der(&inner).is_none());
        // Long form where short form is required, and short form where long form is required.
        let small = [0x01u8];
        let mut long_short = vec![0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        assert!(parse_ecdsa_der(&enc(&small, &small)).is_some());
        assert!(parse_ecdsa_der(&long_short).is_none());
        long_short = der.clone();
        long_short.splice(1..3, [0x82, 0x00, der[2]]);
        assert!(
            parse_ecdsa_der(&long_short).is_none(),
            "two-byte length form"
        );
        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        assert!(parse_ecdsa_der(&wrong_tag).is_none());
        // Raw r || s (132 bytes) is not DER.
        let sig = parse_ecdsa_der(&der).unwrap();
        assert!(parse_ecdsa_der(&sig.to_bytes()).is_none());
        // Non-minimal, negative, zero and empty integers.
        assert!(parse_ecdsa_der(&enc(&[0x00, 0x01], &small)).is_none());
        assert!(parse_ecdsa_der(&enc(&small, &[0x00, 0x01])).is_none());
        assert!(parse_ecdsa_der(&enc(&[0x81], &small)).is_none()); // negative
        assert!(parse_ecdsa_der(&enc(&[0x00], &small)).is_none()); // zero
        assert!(parse_ecdsa_der(&enc(&small, &[0x00])).is_none());
        assert!(parse_ecdsa_der(&enc(&[], &small)).is_none()); // empty integer
        // More than 66 value bytes.
        let mut big = vec![0x01];
        big.extend_from_slice(&[0xff; 66]);
        assert!(parse_ecdsa_der(&enc(&big, &small)).is_none());
        // r = n and r = n + 1 are refused, r = n - 1 is accepted.
        let n = unhex(
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
        );
        assert!(parse_ecdsa_der(&enc(&n, &small)).is_none());
        let mut n_plus_1 = n.clone();
        *n_plus_1.last_mut().unwrap() += 1;
        assert!(parse_ecdsa_der(&enc(&n_plus_1, &small)).is_none());
        let mut n_minus_1 = n.clone();
        *n_minus_1.last_mut().unwrap() -= 1;
        assert!(parse_ecdsa_der(&enc(&n_minus_1, &small)).is_some());
        // The longest DER is 139 bytes: both integers 66 bytes, SEQUENCE length 0x88.
        let max = enc(&n_minus_1, &n_minus_1);
        assert_eq!(max.len(), ECDSA_SIGNATURE_MAX_LEN);
        assert!(parse_ecdsa_der(&max).is_some());
    }

    #[test]
    fn private_key_form_is_strict() {
        let (_, _, sk, _) = rfc_case();
        assert_eq!(sk.len(), SIG_PRIVATE_KEY_LEN);
        assert!(parse_ec_private_key(&sk[32..]).is_some());
        // Every byte outside the scalar is fixed: flipping any of them is refused.
        for i in (0..7).chain(73..82) {
            let mut bad = sk[32..].to_vec();
            bad[i] ^= 0x01;
            assert!(parse_ec_private_key(&bad).is_none(), "byte {i}");
        }
        let mut zero = sk[32..].to_vec();
        zero[7..73].fill(0);
        assert!(parse_ec_private_key(&zero).is_none());
        let mut big = sk[32..].to_vec();
        big[7..73].fill(0xff);
        assert!(parse_ec_private_key(&big).is_none());
        // The same key with its public key included (RFC 5915 version 1 with `[1]`), or with
        // the curve parameters left out, is not the form of RFC 10073 §4.
        assert!(parse_ec_private_key(&sk[32..73]).is_none());
        assert!(parse_ec_private_key(&[]).is_none());
    }

    #[test]
    fn prefix_and_label_bytes() {
        assert_eq!(
            COMPOSITE_PREFIX,
            unhex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235").as_slice()
        );
        assert_eq!(COMPOSITE_LABEL.len(), 33);
        assert_eq!(COMPOSITE_LABEL, b"COMPSIG-MLDSA87-ECDSA-P521-SHA512");
    }
}
