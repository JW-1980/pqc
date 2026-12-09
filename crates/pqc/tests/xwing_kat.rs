//! X-Wing known-answer tests (draft-connolly-cfrg-xwing-kem-11, Appendix C) through the
//! pqc API, with an independent RFC 9180 key schedule as test oracle for the shared secret.
//!
//! * `seed`/`sk` -> `pk`: `pqc::kem_public_key`.
//! * `pk` + `eseed` -> `ct`: the `enc` field of `pqc::hazmat::seal_with_encap_seed`.
//! * `ss`: the oracle derives the HPKE key and nonce from the vector's `ss` and must
//!   decrypt the ciphertext that pqc produced; `pqc::open` must also recover it.

#[path = "support/common.rs"]
mod common;

#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;

use common::{read_json, unhex};
use hpke_oracle::{aead_open, rfc9180_key_schedule};

const PURPOSE: &[u8] = b"pqc/xwing-kat/v1";
const AAD: &[u8] = b"caller aad";
const PLAINTEXT: &[u8] = b"X-Wing known-answer test";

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
        let plaintext = aead_open(&key, &nonce, &hpke_aad, &sealed[1122..])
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
    assert!(aead_open(&key, &nonce, &hpke_aad, &sealed[1122..]).is_none());
}
