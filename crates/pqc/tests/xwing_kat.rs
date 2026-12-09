//! X-Wing known-answer tests (draft-connolly-cfrg-xwing-kem-11, Appendix C) through the
//! pqc API, with an independent RFC 9180 key schedule as test oracle for the shared secret.
//!
//! * `seed`/`sk` -> `pk`: `pqc::kem_public_key`.
//! * `pk` + `eseed` -> `ct`: the `enc` field of `pqc::hazmat::seal_with_encap_seed`.
//! * `ss`: the oracle derives the HPKE key and nonce from the vector's `ss` and must
//!   decrypt the ciphertext that pqc produced; `pqc::open` must also recover it.

#[path = "support/common.rs"]
mod common;

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use common::{read_json, unhex};
use hkdf::Hkdf;
use sha2::Sha256;

const PURPOSE: &[u8] = b"pqc/xwing-kat/v1";
const AAD: &[u8] = b"caller aad";
const PLAINTEXT: &[u8] = b"X-Wing known-answer test";

/// RFC 9180 §5.1 base-mode key schedule for (KEM 0x647a, KDF 0x0001, AEAD 0x0003),
/// written out independently of the hpke crate. Returns (key, base_nonce).
fn rfc9180_key_schedule(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    let suite_id = [b'H', b'P', b'K', b'E', 0x64, 0x7a, 0x00, 0x01, 0x00, 0x03];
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
    expand(&secret, b"key", &context, &mut key);
    expand(&secret, b"base_nonce", &context, &mut nonce);
    (key, nonce)
}

#[test]
fn xwing_draft11_vectors() {
    let vectors = read_json("vectors/third-party/xwing/xwing-draft-11.json");
    let vectors = vectors.as_array().unwrap();
    assert_eq!(vectors.len(), 3);
    for (i, v) in vectors.iter().enumerate() {
        let (seed, sk, pk, ct, ss) = (
            unhex(&v["seed"]),
            unhex(&v["sk"]),
            unhex(&v["pk"]),
            unhex(&v["ct"]),
            unhex(&v["ss"]),
        );
        let eseed: [u8; 64] = unhex(&v["eseed"]).try_into().unwrap();
        assert_eq!(seed, sk, "vector {i}: the private key is the seed");
        assert_eq!(
            pqc::kem_public_key(&sk).unwrap(),
            pk,
            "vector {i}: public key"
        );

        let sealed =
            pqc::hazmat::seal_with_encap_seed(&pk, PURPOSE, AAD, PLAINTEXT, &eseed).unwrap();
        assert_eq!(&sealed[..2], &[0x00, 0x01]);
        assert_eq!(
            &sealed[2..1122],
            ct.as_slice(),
            "vector {i}: X-Wing ciphertext"
        );

        let (key, nonce) = rfc9180_key_schedule(&ss, PURPOSE);
        let hpke_aad = [&[0x00, 0x01, PURPOSE.len() as u8][..], PURPOSE, AAD].concat();
        let plaintext = ChaCha20Poly1305::new(&key.into())
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &sealed[1122..],
                    aad: &hpke_aad,
                },
            )
            .expect("oracle decrypts with the vector's shared secret");
        assert_eq!(plaintext, PLAINTEXT, "vector {i}: shared secret");

        assert_eq!(
            &pqc::open(&sk, PURPOSE, AAD, &sealed).unwrap()[..],
            PLAINTEXT
        );
    }
}

/// The oracle must also fail on a wrong shared secret, or the test above proves nothing.
#[test]
fn oracle_rejects_wrong_shared_secret() {
    let v = &read_json("vectors/third-party/xwing/xwing-draft-11.json")[0];
    let eseed: [u8; 64] = unhex(&v["eseed"]).try_into().unwrap();
    let sealed =
        pqc::hazmat::seal_with_encap_seed(&unhex(&v["pk"]), PURPOSE, AAD, PLAINTEXT, &eseed)
            .unwrap();
    let mut ss = unhex(&v["ss"]);
    ss[0] ^= 1;
    let (key, nonce) = rfc9180_key_schedule(&ss, PURPOSE);
    let hpke_aad = [&[0x00, 0x01, PURPOSE.len() as u8][..], PURPOSE, AAD].concat();
    assert!(
        ChaCha20Poly1305::new(&key.into())
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &sealed[1122..],
                    aad: &hpke_aad
                }
            )
            .is_err()
    );
}
