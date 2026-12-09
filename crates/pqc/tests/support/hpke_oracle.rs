//! Test oracles, written out independently of the `hpke` crate:
//!
//! * the RFC 9180 §5.1 base-mode key schedule for (KEM 0x0051, KDF 0x0002 = HKDF-SHA384,
//!   AEAD 0x0002 = AES-256-GCM), plus single-message seal/open with that key and nonce
//!   (sequence number 0), and the §5.3 exporter;
//! * the MLKEM1024-P384 key derivation and decapsulation combiner of
//!   draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 (CG framework, draft-irtf-cfrg-hybrid-kems-12
//!   §5.5): `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`.
//!
//! It shares only the primitives (`hkdf`, `aes-gcm`, `ml-kem`, `p384`, `sha3`, `shake`) with the code
//! under test, not the key schedule or the combiner. The official HPKE-PQ vector
//! (`tests/hpke_pq.rs`) checks the oracles themselves against draft-ietf-hpke-pq-05
//! Appendix A.6, including its exporter ([`rfc9180_export`] with AEAD `0x0002`); suite
//! `0x0004` uses the same exporter with the export-only AEAD id `0xffff` (`tests/export.rs`).

#![allow(dead_code)]

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{AeadInOut, KeyInit};
use hkdf::Hkdf;
use ml_kem::{Decapsulate, MlKem1024};
use p384::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha384;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};

/// HPKE KEM id of MLKEM1024-P384.
pub const KEM_ID: u16 = 0x0051;
/// HPKE KDF id of HKDF-SHA384.
pub const KDF_ID: u16 = 0x0002;
/// HPKE AEAD id of AES-256-GCM.
pub const AEAD_ID: u16 = 0x0002;

/// RFC 9180 §5.1 `KeySchedule<ROLE>(mode_base, shared_secret, info, "", "")`.
/// Returns (key, base_nonce).
pub fn rfc9180_key_schedule(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    let (key, nonce, _) = key_schedule(shared_secret, info, AEAD_ID);
    (key, nonce)
}

/// RFC 9180 §5.3 `Context.Export(exporter_context, L)` of the base-mode context for
/// (KEM 0x0051, KDF 0x0002, `aead_id`).
pub fn rfc9180_export(
    shared_secret: &[u8],
    info: &[u8],
    aead_id: u16,
    exporter_context: &[u8],
    length: usize,
) -> Vec<u8> {
    let (_, _, exporter_secret) = key_schedule(shared_secret, info, aead_id);
    let suite_id = suite_id(aead_id);
    let len = (length as u16).to_be_bytes();
    let label_info = [
        len.as_slice(),
        b"HPKE-v1",
        &suite_id,
        b"sec",
        exporter_context,
    ]
    .concat();
    let mut out = vec![0u8; length];
    Hkdf::<Sha384>::from_prk(&exporter_secret)
        .unwrap()
        .expand(&label_info, &mut out)
        .unwrap();
    out
}

fn suite_id(aead_id: u16) -> [u8; 10] {
    let k = KEM_ID.to_be_bytes();
    let f = KDF_ID.to_be_bytes();
    let a = aead_id.to_be_bytes();
    [b'H', b'P', b'K', b'E', k[0], k[1], f[0], f[1], a[0], a[1]]
}

/// (key, base_nonce, exporter_secret); key and nonce are meaningless for AEAD 0xffff.
fn key_schedule(shared_secret: &[u8], info: &[u8], aead_id: u16) -> ([u8; 32], [u8; 12], [u8; 48]) {
    let suite_id = suite_id(aead_id);
    let labeled_ikm =
        |label: &[u8], ikm: &[u8]| [b"HPKE-v1".as_slice(), &suite_id, label, ikm].concat();
    let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
        Hkdf::<Sha384>::extract(Some(salt), &labeled_ikm(label, ikm)).0
    };
    let expand = |prk: &[u8], label: &[u8], ctx: &[u8], out: &mut [u8]| {
        let len = (out.len() as u16).to_be_bytes();
        let info = [len.as_slice(), b"HPKE-v1", &suite_id, label, ctx].concat();
        Hkdf::<Sha384>::from_prk(prk)
            .unwrap()
            .expand(&info, out)
            .unwrap();
    };
    let psk_id_hash = extract(b"", b"psk_id_hash", b"");
    let info_hash = extract(b"", b"info_hash", info);
    let context = [&[0x00u8][..], &psk_id_hash, &info_hash].concat();
    let secret = extract(shared_secret, b"secret", b"");
    let mut key = [0u8; 32];
    let mut nonce = [0u8; 12];
    let mut exporter_secret = [0u8; 48];
    expand(&secret, b"key", &context, &mut key);
    expand(&secret, b"base_nonce", &context, &mut nonce);
    expand(&secret, b"exp", &context, &mut exporter_secret);
    (key, nonce, exporter_secret)
}

/// AES-256-GCM encryption: ciphertext || tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = plaintext.to_vec();
    let tag = Aes256Gcm::new(&(*key).into())
        .encrypt_inout_detached(&(*nonce).into(), aad, buf.as_mut_slice().into())
        .expect("encrypt");
    buf.extend_from_slice(&tag);
    buf
}

/// AES-256-GCM decryption of ciphertext || tag; `None` when authentication fails.
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let split = sealed.len().checked_sub(16)?;
    let (ct, tag) = sealed.split_at(split);
    let mut buf = ct.to_vec();
    Aes256Gcm::new(&(*key).into())
        .decrypt_inout_detached(
            &(*nonce).into(),
            aad,
            buf.as_mut_slice().into(),
            tag.try_into().ok()?,
        )
        .ok()?;
    Some(buf)
}

/// HPKE single-shot open with the KEM shared secret given directly.
pub fn open_with_shared_secret(
    shared_secret: &[u8],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    let (key, nonce) = rfc9180_key_schedule(shared_secret, info);
    aead_open(&key, &nonce, aad, ciphertext)
}

/// HPKE single-shot seal with the KEM shared secret given directly.
pub fn seal_with_shared_secret(
    shared_secret: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let (key, nonce) = rfc9180_key_schedule(shared_secret, info);
    aead_seal(&key, &nonce, aad, plaintext)
}

/// The expanded MLKEM1024-P384 key: (ML-KEM-1024 decapsulation key, P-384 secret key).
pub struct ExpandedKey {
    pub dk_pq: ml_kem::DecapsulationKey<MlKem1024>,
    pub dk_t: p384::SecretKey,
    /// The public key `ek_PQ (1568) || ek_T (97)`.
    pub ek: Vec<u8>,
}

/// `expandDecapsKey(seed)`: SHAKE256(seed) -> seed_PQ (64) || seed_T (48);
/// `dk_T = RandomScalar(seed_T)` (OS2IP, must be in [1, n-1]; `None` otherwise, where the
/// specification raises an exception).
pub fn expand_key(seed: &[u8; 32]) -> Option<ExpandedKey> {
    let mut xof = Shake256::default();
    xof.update(seed);
    let mut reader = xof.finalize_xof();
    let mut seed_pq = [0u8; 64];
    let mut seed_t = [0u8; 48];
    reader.read(&mut seed_pq);
    reader.read(&mut seed_t);
    let dk_pq = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed_pq.into());
    let dk_t = p384::SecretKey::from_bytes(&seed_t.into()).ok()?;
    let ek_t = dk_t.public_key().as_affine().to_sec1_point(false);
    use ml_kem::KeyExport as _;
    let ek = [
        dk_pq.encapsulation_key().to_bytes().as_slice(),
        ek_t.as_bytes(),
    ]
    .concat();
    Some(ExpandedKey { dk_pq, dk_t, ek })
}

/// MLKEM1024-P384 `Decaps(seed, ct)`; `None` if `ct_T` is not an uncompressed P-384 point.
pub fn decapsulate(seed: &[u8; 32], ct: &[u8]) -> Option<[u8; 32]> {
    assert_eq!(ct.len(), 1665);
    let key = expand_key(seed)?;
    let (ct_pq, ct_t) = ct.split_at(1568);
    let ss_pq = key
        .dk_pq
        .decapsulate(&ct_pq.try_into().expect("ML-KEM-1024 ciphertext length"));
    if ct_t[0] != 0x04 {
        return None;
    }
    let point = p384::PublicKey::from_sec1_bytes(ct_t).ok()?;
    let ss_t = p384::ecdh::diffie_hellman(key.dk_t.to_nonzero_scalar(), point.as_affine());
    Some(combine(
        &ss_pq,
        ss_t.raw_secret_bytes(),
        ct_t,
        &key.ek[1568..],
    ))
}

/// The CG combiner: `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)`.
pub fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, ss_pq);
    Digest::update(&mut h, ss_t);
    Digest::update(&mut h, ct_t);
    Digest::update(&mut h, ek_t);
    Digest::update(&mut h, b"MLKEM1024-P384");
    h.finalize().into()
}
