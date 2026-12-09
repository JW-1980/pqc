//! Suite `0x0103`: composite ML-DSA-87 + ECDSA P-384 with SHA-512 pre-hash (RFC 10073,
//! `id-MLDSA87-ECDSA-P384-SHA512`, OID 1.3.6.1.5.5.7.6.49), with `ctx = purpose`.
//!
//! ```text
//! M'          = Prefix || Label || len(ctx) (1) || ctx || SHA-512(M)          (RFC 10073 §3.2)
//! signature   = suite_id (2) || ML-DSA-87 sig (4627) || ECDSA DER Ecdsa-Sig-Value (8..=104)
//! public key  = ML-DSA-87 public key (2592) || P-384 uncompressed SEC1 point (97)
//! private key = ML-DSA-87 seed (32) || ECPrivateKey DER (64, RFC 5915)        (RFC 10073 §5.2)
//! ```
//!
//! ML-DSA-87 signs `M'` with the Label as its FIPS 204 context (hedged); ECDSA signs `M'` with
//! SHA-384 (`ecdsa-with-SHA384`, RFC 10073 §6), with an RFC 6979 nonce hedged with 48 fresh
//! random bytes (RFC 6979 §3.6), and the signer always emits the low-S form. The verifier
//! accepts both S forms (FIPS 186-5 ECDSA; the RFC 10073 example signatures are high-S) but
//! parses the DER strictly (see [`parse_ecdsa_der`]). The component algorithms come from
//! `ml-dsa` and `p384`/`ecdsa`; the message representative, the concatenations, the DER
//! codecs of the ECDSA signature and of the fixed-form ECPrivateKey are written here.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, VerifyingKey};
use p384::ecdsa::signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};
use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::rng::FixedRng;
use crate::secret::{Secret, SigPrivateKey};
use crate::suites::{
    COMPOSITE_LABEL, COMPOSITE_PREFIX, ECDSA_PRIVATE_KEY_DER_LEN, ECDSA_SIGNATURE_MAX_LEN,
    MLDSA87_PUBLIC_KEY_LEN, MLDSA87_SIGNATURE_LEN, P384_POINT_LEN, P384_SCALAR_LEN,
    SIG_PRIVATE_KEY_LEN, SIG_PUBLIC_KEY_LEN, SIG_SIGNATURE_MAX_LEN, SIG_SIGNATURE_MIN_LEN,
    SIG_SUITE_ID, SUITE_ID_LEN,
};
use crate::{Error, os_random, purpose};

const MLDSA_SEED_LEN: usize = 32;
/// Signing randomness: 32 bytes ML-DSA `rnd`, then 48 bytes of RFC 6979 §3.6 extra input.
const SIGN_RANDOM_LEN: usize = 32 + P384_SCALAR_LEN;

/// `ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING (48) ...` (RFC 5915 §3).
const EC_PRIVATE_KEY_PREFIX: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
/// `... parameters [0] namedCurve secp384r1 (1.3.132.0.34) }`, no publicKey (RFC 10073 §5.2).
const EC_PRIVATE_KEY_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

/// Generates a signing key pair: a fresh 96-byte private key (an ML-DSA-87 seed and an
/// independent P-384 scalar in its ECPrivateKey form) and the 2689-byte public key.
pub fn sig_generate() -> Result<(SigPrivateKey, Vec<u8>), Error> {
    let mut private = Secret::new([0u8; SIG_PRIVATE_KEY_LEN]);
    os_random(&mut private.as_mut()[..MLDSA_SEED_LEN])?;
    // FIPS 186-5 A.4.2 (rejection sampling): retry until the scalar is in [1, n-1]. A retry
    // happens with probability below 2^-189.
    let mut scalar = Zeroizing::new([0u8; P384_SCALAR_LEN]);
    loop {
        os_random(scalar.as_mut())?;
        if p384::ecdsa::SigningKey::from_bytes(&(*scalar).into()).is_ok() {
            break;
        }
    }
    let der = &mut private.as_mut()[MLDSA_SEED_LEN..];
    der[..EC_PRIVATE_KEY_PREFIX.len()].copy_from_slice(&EC_PRIVATE_KEY_PREFIX);
    der[EC_PRIVATE_KEY_PREFIX.len()..EC_PRIVATE_KEY_PREFIX.len() + P384_SCALAR_LEN]
        .copy_from_slice(scalar.as_ref());
    der[EC_PRIVATE_KEY_PREFIX.len() + P384_SCALAR_LEN..].copy_from_slice(&EC_PRIVATE_KEY_SUFFIX);
    let public_key = sig_public_key(private.as_bytes())?;
    Ok((private, public_key))
}

/// Derives the 2689-byte public key from the 96-byte private key.
///
/// The private key must be the ML-DSA-87 seed followed by exactly the 64-byte DER
/// `ECPrivateKey` of RFC 10073 §5.2 (version 1, a 48-byte scalar in `[1, n-1]`, the
/// `secp384r1` parameters, no public key), else [`Error::InvalidKey`].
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
/// The key must be 2689 bytes: the ML-DSA-87 public key (2592 bytes) followed by the P-384
/// public key as an uncompressed SEC1 point (97 bytes: `0x04 || x || y`). Every 2592-byte
/// string decodes as an ML-DSA-87 public key (`rho` and the 10-bit packed `t1` have no
/// invalid encodings, FIPS 204 Algorithm 23), so only its length is checked. The P-384 part
/// must start with `0x04` (compressed points and the point at infinity are refused), have
/// `x < p` and `y < p`, and satisfy the curve equation (SP 800-186 §3.2.1.4; P-384 has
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
/// Algorithm 2, hedged variant); the ECDSA nonce is RFC 6979 with 48 fresh random bytes as
/// extra input (RFC 6979 §3.6). All randomness is drawn before signing, so a generator failure
/// is [`Error::RandomnessUnavailable`].
pub fn sign(private: &[u8], purpose: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    let m_prime = prepare_sign(private, purpose, message)?;
    let mut rnd = Zeroizing::new([0u8; SIGN_RANDOM_LEN]);
    os_random(rnd.as_mut())?;
    let (ml_rnd, ec_rnd) = rnd.split_at(32);
    sign_prepared(
        private,
        &m_prime,
        |key, m| key.sign_randomized(m, COMPOSITE_LABEL, &mut FixedRng::new(ml_rnd)),
        |key, prehash| {
            let mut rng = FixedRng::new(ec_rnd);
            let sig: p384::ecdsa::Signature = key
                .sign_prehash_with_rng(&mut rng, prehash)
                .expect("ECDSA signing cannot fail with drawn randomness");
            rng.finish();
            sig
        },
    )
}

/// Verifies a composite signature. Accepts only if both the ML-DSA-87 and the ECDSA P-384
/// signature verify over `M'`.
///
/// Error precedence: the purpose ([`Error::InvalidPurpose`]), the public key length
/// ([`Error::InvalidKey`]), fewer than two bytes ([`Error::Malformed`]), a suite id other than
/// `0x0103` ([`Error::UnsupportedSuite`]), a length outside 4637..=4733 bytes
/// ([`Error::Malformed`]); everything else, including a P-384 key that is not a curve point and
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

/// The ECDSA component of RFC 10073 §3.3: ECDSA P-384 with SHA-384 over `message`, with an
/// uncompressed SEC1 public key and a strictly DER-encoded signature. Any failure, including
/// a key that is not a curve point, is `VerifyFailed`.
pub(crate) fn ecdsa_verify(public_key: &[u8], message: &[u8], der: &[u8]) -> Result<(), Error> {
    let ec_pk = ecdsa_public_key(public_key).ok_or(Error::VerifyFailed)?;
    let ec_sig = parse_ecdsa_der(der).ok_or(Error::VerifyFailed)?;
    ec_pk
        .verify_prehash(&Sha384::digest(message), &ec_sig)
        .map_err(|_| Error::VerifyFailed)
}

/// Decodes a 97-byte uncompressed SEC1 P-384 point: tag `0x04`, coordinates below `p`, on the
/// curve. `None` for anything else (compressed, infinity, off-curve, wrong length).
pub(crate) fn ecdsa_public_key(bytes: &[u8]) -> Option<p384::ecdsa::VerifyingKey> {
    if bytes.len() != P384_POINT_LEN || bytes[0] != 0x04 {
        return None;
    }
    p384::ecdsa::VerifyingKey::from_sec1_bytes(bytes).ok()
}

/// Strict DER decoding of `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 5480
/// §2.2.3, X.690 DER): definite short-form lengths that match the input exactly, no trailing
/// bytes, both INTEGERs non-negative and minimally encoded (a leading `0x00` only when the next
/// byte has its top bit set), at most 48 value bytes, and `1 <= r, s < n`. High S is accepted.
pub(crate) fn parse_ecdsa_der(der: &[u8]) -> Option<p384::ecdsa::Signature> {
    if der.len() < 2 || der.len() > ECDSA_SIGNATURE_MAX_LEN || der[0] != 0x30 {
        return None;
    }
    // Every valid P-384 signature is at most 104 bytes, so the length is short form (< 0x80).
    if der[1] >= 0x80 || usize::from(der[1]) != der.len() - 2 {
        return None;
    }
    let mut pos = 2;
    let r = parse_der_integer(der, &mut pos)?;
    let s = parse_der_integer(der, &mut pos)?;
    if pos != der.len() {
        return None;
    }
    // Rejects r or s equal to zero or not below the group order n.
    p384::ecdsa::Signature::from_scalars(r, s).ok()
}

/// One DER INTEGER at `der[*pos..]`, left-padded to 48 big-endian bytes.
fn parse_der_integer(der: &[u8], pos: &mut usize) -> Option<[u8; P384_SCALAR_LEN]> {
    let header = der.get(*pos..*pos + 2)?;
    if header[0] != 0x02 || header[1] >= 0x80 || header[1] == 0 {
        return None;
    }
    let len = usize::from(header[1]);
    let content = der.get(*pos + 2..*pos + 2 + len)?;
    *pos += 2 + len;
    if content[0] & 0x80 != 0 {
        return None; // negative
    }
    let value = if content[0] == 0x00 && len > 1 {
        if content[1] & 0x80 == 0 {
            return None; // non-minimal leading zero
        }
        &content[1..]
    } else {
        content
    };
    if value.len() > P384_SCALAR_LEN {
        return None;
    }
    let mut out = [0u8; P384_SCALAR_LEN];
    out[P384_SCALAR_LEN - value.len()..].copy_from_slice(value);
    Some(out)
}

/// DER encoding of `Ecdsa-Sig-Value` (minimal INTEGERs).
pub(crate) fn encode_ecdsa_der(sig: &p384::ecdsa::Signature) -> Vec<u8> {
    let (r, s) = sig.split_bytes();
    let mut body = Vec::with_capacity(ECDSA_SIGNATURE_MAX_LEN);
    for value in [r.as_slice(), s.as_slice()] {
        let first = value
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(value.len() - 1);
        let value = &value[first..];
        let pad = value[0] & 0x80 != 0;
        body.push(0x02);
        body.push((value.len() + usize::from(pad)) as u8);
        if pad {
            body.push(0x00);
        }
        body.extend_from_slice(value);
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    out.push(0x30);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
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
/// `ec_sign` hedged or plain RFC 6979 ECDSA over the SHA-384 pre-hash of `M'`.
pub(crate) fn sign_prepared(
    private: &[u8],
    m_prime: &[u8],
    ml_sign: impl FnOnce(
        &ExpandedSigningKey<MlDsa87>,
        &[u8],
    ) -> Result<ml_dsa::Signature<MlDsa87>, ml_dsa::signature::Error>,
    ec_sign: impl FnOnce(&p384::ecdsa::SigningKey, &[u8]) -> p384::ecdsa::Signature,
) -> Result<Vec<u8>, Error> {
    let (ml, ec) = signing_keys(private)?;
    // The context is the fixed 33-byte label and the randomness was drawn beforehand, so
    // the only remaining failure would be ML-DSA rejection sampling exhausting its whole
    // nonce space, which has negligible probability (far below 2^-1000).
    let ml_sig = ml_sign(&ml, m_prime).expect("ML-DSA-87 signing cannot fail here");
    // The signer always emits low S; verifiers accept either form (module docs).
    let ec_sig = ec_sign(&ec, &Sha384::digest(m_prime)).normalize_s();
    let der = encode_ecdsa_der(&ec_sig);
    let mut out = Vec::with_capacity(SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + der.len());
    out.extend_from_slice(&SIG_SUITE_ID.to_be_bytes());
    out.extend_from_slice(&ml_sig.encode());
    out.extend_from_slice(&der);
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

/// Parses the 96-byte private key into the two component signing keys.
fn signing_keys(
    private: &[u8],
) -> Result<(ExpandedSigningKey<MlDsa87>, p384::ecdsa::SigningKey), Error> {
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

/// Accepts exactly the 64-byte RFC 5915 `ECPrivateKey` this crate emits (and the RFC 10073
/// examples use): version 1, a 48-byte scalar in `[1, n-1]`, `[0] secp384r1`, no publicKey.
pub(crate) fn parse_ec_private_key(der: &[u8]) -> Option<p384::ecdsa::SigningKey> {
    if der.len() != ECDSA_PRIVATE_KEY_DER_LEN
        || der[..EC_PRIVATE_KEY_PREFIX.len()] != EC_PRIVATE_KEY_PREFIX
        || der[EC_PRIVATE_KEY_PREFIX.len() + P384_SCALAR_LEN..] != EC_PRIVATE_KEY_SUFFIX
    {
        return None;
    }
    let mut scalar = Zeroizing::new([0u8; P384_SCALAR_LEN]);
    scalar.copy_from_slice(
        &der[EC_PRIVATE_KEY_PREFIX.len()..EC_PRIVATE_KEY_PREFIX.len() + P384_SCALAR_LEN],
    );
    p384::ecdsa::SigningKey::from_bytes(&(*scalar).into()).ok()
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
            .find(|t| t["tcId"] == "id-MLDSA87-ECDSA-P384-SHA512")
            .unwrap();
        (
            b64(&file["m"]),
            b64(&tc["pk"]),
            b64(&tc["sk"]),
            b64(&tc["s"]),
        )
    }

    /// RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P384-SHA512`, signature `s` over an empty ctx.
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
        // Our encoder reproduces the RFC's DER byte for byte.
        let der = &s[MLDSA87_SIGNATURE_LEN..];
        assert_eq!(encode_ecdsa_der(&parse_ecdsa_der(der).unwrap()), der);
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
        inner[1] += 1;
        assert!(parse_ecdsa_der(&inner).is_none());
        let mut long_form = vec![0x30, 0x81, der[1]];
        long_form.extend_from_slice(&der[2..]);
        assert!(parse_ecdsa_der(&long_form).is_none());
        let mut wrong_tag = der.clone();
        wrong_tag[0] = 0x31;
        assert!(parse_ecdsa_der(&wrong_tag).is_none());
        // Raw r || s (96 bytes) is not DER.
        let sig = parse_ecdsa_der(&der).unwrap();
        assert!(parse_ecdsa_der(&sig.to_bytes()).is_none());
        // A non-minimal leading zero on r.
        let (r, s_) = sig.split_bytes();
        let enc = |r: &[u8], s: &[u8]| {
            let mut body = vec![0x02, r.len() as u8];
            body.extend_from_slice(r);
            body.extend_from_slice(&[0x02, s.len() as u8]);
            body.extend_from_slice(s);
            let mut out = vec![0x30, body.len() as u8];
            out.extend_from_slice(&body);
            out
        };
        let small = [0x01u8];
        assert!(parse_ecdsa_der(&enc(&small, &small)).is_some());
        assert!(parse_ecdsa_der(&enc(&[0x00, 0x01], &small)).is_none());
        assert!(parse_ecdsa_der(&enc(&[0x81], &small)).is_none()); // negative
        assert!(parse_ecdsa_der(&enc(&[0x00], &small)).is_none()); // zero
        assert!(parse_ecdsa_der(&enc(&[], &small)).is_none()); // empty integer
        // r = n is refused.
        let n = unhex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        );
        let mut n_pad = vec![0x00];
        n_pad.extend_from_slice(&n);
        assert!(parse_ecdsa_der(&enc(&n_pad, &small)).is_none());
        let _ = (r, s_);
    }

    #[test]
    fn private_key_form_is_strict() {
        let (_, _, sk, _) = rfc_case();
        assert!(parse_ec_private_key(&sk[32..]).is_some());
        for i in [0usize, 1, 4, 6, 55, 63] {
            let mut bad = sk[32..].to_vec();
            bad[i] ^= 0x01;
            assert!(parse_ec_private_key(&bad).is_none(), "byte {i}");
        }
        let mut zero = sk[32..].to_vec();
        zero[7..55].fill(0);
        assert!(parse_ec_private_key(&zero).is_none());
        let mut big = sk[32..].to_vec();
        big[7..55].fill(0xff);
        assert!(parse_ec_private_key(&big).is_none());
    }

    #[test]
    fn prefix_and_label_bytes() {
        assert_eq!(
            COMPOSITE_PREFIX,
            unhex("436F6D706F73697465416C676F726974686D5369676E61747572657332303235").as_slice()
        );
        assert_eq!(COMPOSITE_LABEL.len(), 33);
    }
}
