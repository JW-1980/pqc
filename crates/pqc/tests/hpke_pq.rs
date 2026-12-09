//! The official end-to-end vector for exactly the ciphersuite of suite 0x0001:
//! draft-ietf-hpke-pq-05 Appendix A.5, "MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305"
//! (KEM 0x647a = X-Wing, KDF 0x0001, AEAD 0x0003), vendored in
//! `vectors/third-party/hpke-pq/` (provenance in its README).
//!
//! * key derivation: `pqc::kem_public_key(skRm) == pkRm`, and `hpke`'s DeriveKeyPair(ikmR)
//!   gives skRm;
//! * encapsulation: `pqc::hazmat::seal_with_encap_seed(pkRm, info, .., ikmE)` gives the
//!   draft's `enc` byte for byte, and its ciphertext decrypts under the draft's `key` and
//!   `base_nonce` (with pqc's aad layout, FD §4.1), and `pqc::open` recovers it;
//! * the `hpke` crate in exactly pqc's configuration opens every encryption of the draft
//!   (all ten sequence numbers) and reproduces the exported values;
//! * the independent key-schedule oracle (`support/hpke_oracle.rs`, used by other tests)
//!   gives the draft's `key` and `base_nonce` from its `shared_secret`.

#[path = "support/common.rs"]
mod common;
#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;

use common::{read_json, unhex};
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::{XWing, XWingRejectNonContrib};
use hpke::{Deserializable, Kem, OpModeR, Serializable};

fn vector() -> serde_json::Value {
    read_json("vectors/third-party/hpke-pq/hpke-pq-05-a5.json")
}

#[test]
fn a5_is_the_suite_0x0001_ciphersuite() {
    let v = vector();
    assert_eq!(
        v["section"],
        "A.5.  MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305"
    );
    assert_eq!(
        (v["mode"].as_u64(), v["kem_id"].as_u64()),
        (Some(0), Some(0x647a))
    );
    assert_eq!(
        (v["kdf_id"].as_u64(), v["aead_id"].as_u64()),
        (Some(1), Some(3))
    );
    assert_eq!(v["encryptions"].as_array().unwrap().len(), 10);
    assert_eq!(v["exports"].as_array().unwrap().len(), 5);
}

#[test]
fn a5_keys() {
    let v = vector();
    let sk = unhex(&v["skRm"]);
    assert_eq!(pqc::kem_public_key(&sk).unwrap(), unhex(&v["pkRm"]));
    let (derived, _) = XWing::derive_keypair(&unhex(&v["ikmR"]));
    assert_eq!(derived.to_bytes().to_vec(), sk, "DeriveKeyPair(ikmR)");
}

#[test]
fn a5_encapsulation_through_pqc_seal() {
    let v = vector();
    let (pk, sk, info) = (unhex(&v["pkRm"]), unhex(&v["skRm"]), unhex(&v["info"]));
    // The draft's info (40 bytes of ASCII hex digits) is a valid pqc purpose.
    let ikm_e: [u8; 64] = unhex(&v["ikmE"]).try_into().unwrap();
    let aad = b"pqc aad";
    let pt = b"suite 0x0001 against HPKE-PQ A.5";
    let sealed = pqc::hazmat::seal_with_encap_seed(&pk, &info, aad, pt, &ikm_e).unwrap();
    assert_eq!(&sealed[2..1122], unhex(&v["enc"]).as_slice(), "enc");

    let key: [u8; 32] = unhex(&v["key"]).try_into().unwrap();
    let nonce: [u8; 12] = unhex(&v["base_nonce"]).try_into().unwrap();
    let hpke_aad = [&[0x00, 0x01, info.len() as u8][..], &info, aad].concat();
    assert_eq!(
        hpke_oracle::aead_open(&key, &nonce, &hpke_aad, &sealed[1122..]).as_deref(),
        Some(&pt[..]),
        "pqc's ciphertext under the draft's key and base_nonce"
    );
    assert_eq!(&pqc::open(&sk, &info, aad, &sealed).unwrap()[..], pt);
}

#[test]
fn a5_encryptions_and_exports_through_hpke() {
    let v = vector();
    let sk = <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&unhex(&v["skRm"])).unwrap();
    let enc = <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&unhex(&v["enc"])).unwrap();
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        &sk,
        &enc,
        &unhex(&v["info"]),
    )
    .unwrap();
    for (seq, e) in v["encryptions"].as_array().unwrap().iter().enumerate() {
        assert_eq!(e["sequence_number"].as_u64(), Some(seq as u64));
        let pt = ctx.open(&unhex(&e["ct"]), &unhex(&e["aad"])).unwrap();
        assert_eq!(pt, unhex(&e["pt"]), "sequence number {seq}");
    }
    for x in v["exports"].as_array().unwrap() {
        let mut out = vec![0u8; x["L"].as_u64().unwrap() as usize];
        ctx.export(&unhex(&x["exporter_context"]), &mut out)
            .unwrap();
        assert_eq!(out, unhex(&x["exported_value"]));
    }
    // Single-shot open, as pqc::open calls it, on sequence number 0.
    let e0 = &v["encryptions"][0];
    let pt = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWingRejectNonContrib>(
        &OpModeR::Base,
        &sk,
        &enc,
        &unhex(&v["info"]),
        &unhex(&e0["ct"]),
        &unhex(&e0["aad"]),
    )
    .unwrap();
    assert_eq!(pt, unhex(&e0["pt"]));
}

#[test]
fn a5_checks_the_key_schedule_oracle() {
    let v = vector();
    let (key, nonce) =
        hpke_oracle::rfc9180_key_schedule(&unhex(&v["shared_secret"]), &unhex(&v["info"]));
    assert_eq!(key.to_vec(), unhex(&v["key"]));
    assert_eq!(nonce.to_vec(), unhex(&v["base_nonce"]));
    // And the oracle decrypts the draft's sequence-0 ciphertext with them.
    let e0 = &v["encryptions"][0];
    assert_eq!(
        hpke_oracle::aead_open(&key, &nonce, &unhex(&e0["aad"]), &unhex(&e0["ct"])),
        Some(unhex(&e0["pt"]))
    );
}
