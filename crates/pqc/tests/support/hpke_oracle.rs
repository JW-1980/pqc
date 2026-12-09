//! Test oracle: the RFC 9180 §5.1 base-mode key schedule for (KEM 0x647a, KDF 0x0001 =
//! HKDF-SHA256, AEAD 0x0003 = ChaCha20-Poly1305), written out independently of the `hpke`
//! crate, plus single-message seal/open with that key and nonce (sequence number 0).
//!
//! It shares only the primitives (`hkdf`, `chacha20poly1305`) with the code under test, not
//! the key schedule. The official HPKE-PQ vector (`tests/hpke_pq.rs`) checks the oracle
//! itself against draft-ietf-hpke-pq-05 Appendix A.5, including its exporter
//! ([`rfc9180_export`] with AEAD `0x0003`); suite `0x0003` uses the same exporter with the
//! export-only AEAD id `0xffff` (`tests/export.rs`).

#![allow(dead_code)]

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use hkdf::Hkdf;
use sha2::Sha256;

/// RFC 9180 §5.1 `KeySchedule<ROLE>(mode_base, shared_secret, info, "", "")`.
/// Returns (key, base_nonce).
pub fn rfc9180_key_schedule(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    let (key, nonce, _) = key_schedule(shared_secret, info, 0x0003);
    (key, nonce)
}

/// RFC 9180 §5.3 `Context.Export(exporter_context, L)` of the base-mode context for
/// (KEM 0x647a, KDF 0x0001, `aead_id`).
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
    Hkdf::<Sha256>::from_prk(&exporter_secret)
        .unwrap()
        .expand(&label_info, &mut out)
        .unwrap();
    out
}

fn suite_id(aead_id: u16) -> [u8; 10] {
    let a = aead_id.to_be_bytes();
    [b'H', b'P', b'K', b'E', 0x64, 0x7a, 0x00, 0x01, a[0], a[1]]
}

/// (key, base_nonce, exporter_secret); key and nonce are meaningless for AEAD 0xffff.
fn key_schedule(shared_secret: &[u8], info: &[u8], aead_id: u16) -> ([u8; 32], [u8; 12], [u8; 32]) {
    let suite_id = suite_id(aead_id);
    let labeled_ikm =
        |label: &[u8], ikm: &[u8]| [b"HPKE-v1".as_slice(), &suite_id, label, ikm].concat();
    let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
        Hkdf::<Sha256>::extract(Some(salt), &labeled_ikm(label, ikm)).0
    };
    let expand = |prk: &[u8], label: &[u8], ctx: &[u8], out: &mut [u8]| {
        let len = (out.len() as u16).to_be_bytes();
        let info = [len.as_slice(), b"HPKE-v1", &suite_id, label, ctx].concat();
        Hkdf::<Sha256>::from_prk(prk)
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
    let mut exporter_secret = [0u8; 32];
    expand(&secret, b"key", &context, &mut key);
    expand(&secret, b"base_nonce", &context, &mut nonce);
    expand(&secret, b"exp", &context, &mut exporter_secret);
    (key, nonce, exporter_secret)
}

/// ChaCha20-Poly1305 encryption: ciphertext || tag.
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut buf = plaintext.to_vec();
    let tag = ChaCha20Poly1305::new(&(*key).into())
        .encrypt_inout_detached(&(*nonce).into(), aad, buf.as_mut_slice().into())
        .expect("encrypt");
    buf.extend_from_slice(&tag);
    buf
}

/// ChaCha20-Poly1305 decryption of ciphertext || tag; `None` when authentication fails.
pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let split = sealed.len().checked_sub(16)?;
    let (ct, tag) = sealed.split_at(split);
    let mut buf = ct.to_vec();
    ChaCha20Poly1305::new(&(*key).into())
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
