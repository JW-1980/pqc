//! The official end-to-end vector for exactly the ciphersuite of suite 0x0002:
//! draft-ietf-hpke-pq-05 Appendix A.6, "MLKEM1024-P384, HKDF-SHA384, AES-256-GCM"
//! (KEM 0x0051, KDF 0x0002, AEAD 0x0002), vendored in `vectors/third-party/hpke-pq/`
//! (provenance in its README).
//!
//! * key derivation: `pqc::kem_public_key(skRm) == pkRm`, `hpke`'s DeriveKeyPair(ikmR) gives
//!   skRm, and the independent oracle's key expansion gives pkRm;
//! * encapsulation: `pqc::hazmat::seal_with_encap_seed(pkRm, info, .., ikmE)` gives the
//!   draft's `enc` byte for byte (which pins the order of the 80 bytes of randomness), its
//!   ciphertext decrypts under the draft's `key` and `base_nonce` (with pqc's aad layout,
//!   FD §4.1), and `pqc::open` recovers it;
//! * the combiner: the independent oracle (ML-KEM-1024 from `ml-kem`, P-384 ECDH from `p384`,
//!   SHA3-256) decapsulates `enc` to the draft's `shared_secret`, and changing any of its
//!   inputs changes the result;
//! * the `hpke` crate in exactly pqc's configuration opens every encryption of the draft
//!   (all ten sequence numbers) and reproduces the exported values;
//! * the independent key-schedule oracle gives the draft's `key`, `base_nonce` and exports.

#[path = "support/common.rs"]
mod common;
#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;

use common::{read_json, unhex};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha384;
use hpke::kem::MlKem1024P384;
use hpke::{Deserializable, Kem, OpModeR, Serializable};

fn vector() -> serde_json::Value {
    read_json("vectors/third-party/hpke-pq/hpke-pq-05-a6.json")
}

#[test]
fn a6_is_the_suite_0x0002_ciphersuite() {
    let v = vector();
    assert_eq!(
        v["section"],
        "A.6.  MLKEM1024-P384, HKDF-SHA384, AES-256-GCM"
    );
    assert_eq!(
        (v["mode"].as_u64(), v["kem_id"].as_u64()),
        (Some(0), Some(0x0051))
    );
    assert_eq!(
        (v["kdf_id"].as_u64(), v["aead_id"].as_u64()),
        (Some(2), Some(2))
    );
    assert_eq!(v["encryptions"].as_array().unwrap().len(), 10);
    assert_eq!(v["exports"].as_array().unwrap().len(), 5);
}

#[test]
fn a6_keys() {
    let v = vector();
    let sk = unhex(&v["skRm"]);
    let pk = unhex(&v["pkRm"]);
    assert_eq!(pqc::kem_public_key(&sk).unwrap(), pk);
    pqc::check_kem_public_key(&pk).unwrap();
    let (derived, _) = MlKem1024P384::derive_keypair(&unhex(&v["ikmR"]));
    assert_eq!(derived.to_bytes().to_vec(), sk, "DeriveKeyPair(ikmR)");
    let seed: [u8; 32] = sk.try_into().unwrap();
    assert_eq!(
        hpke_oracle::expand_key(&seed).unwrap().ek,
        pk,
        "oracle key expansion"
    );
}

#[test]
fn a6_encapsulation_through_pqc_seal() {
    let v = vector();
    let (pk, sk, info) = (unhex(&v["pkRm"]), unhex(&v["skRm"]), unhex(&v["info"]));
    // The draft's info (40 bytes of ASCII hex digits) is a valid pqc purpose.
    let ikm_e: [u8; 80] = unhex(&v["ikmE"]).try_into().unwrap();
    let aad = b"pqc aad";
    let pt = b"suite 0x0002 against HPKE-PQ A.6";
    let sealed = pqc::hazmat::seal_with_encap_seed(&pk, &info, aad, pt, &ikm_e).unwrap();
    assert_eq!(&sealed[..2], &[0x00, 0x02]);
    assert_eq!(&sealed[2..1667], unhex(&v["enc"]).as_slice(), "enc");

    let key: [u8; 32] = unhex(&v["key"]).try_into().unwrap();
    let nonce: [u8; 12] = unhex(&v["base_nonce"]).try_into().unwrap();
    let hpke_aad = [&[0x00, 0x02, info.len() as u8][..], &info, aad].concat();
    assert_eq!(
        hpke_oracle::aead_open(&key, &nonce, &hpke_aad, &sealed[1667..]).as_deref(),
        Some(&pt[..]),
        "pqc's ciphertext under the draft's key and base_nonce"
    );
    assert_eq!(&pqc::open(&sk, &info, aad, &sealed).unwrap()[..], pt);
}

#[test]
fn a6_combiner_oracle() {
    let v = vector();
    let seed: [u8; 32] = unhex(&v["skRm"]).try_into().unwrap();
    let enc = unhex(&v["enc"]);
    let ss = unhex(&v["shared_secret"]);
    assert_eq!(hpke_oracle::decapsulate(&seed, &enc).unwrap().to_vec(), ss);

    // Binding: every input of the combiner changes the shared secret. Recompute the
    // components and drop or alter one at a time.
    use ml_kem::Decapsulate as _;
    let key = hpke_oracle::expand_key(&seed).unwrap();
    let (ct_pq, ct_t) = enc.split_at(1568);
    let ss_pq = key.dk_pq.decapsulate(&ct_pq.try_into().unwrap());
    let point = p384::PublicKey::from_sec1_bytes(ct_t).unwrap();
    let ss_t = p384::ecdh::diffie_hellman(key.dk_t.to_nonzero_scalar(), point.as_affine());
    let ss_t = ss_t.raw_secret_bytes().to_vec();
    let ek_t = &key.ek[1568..];
    assert_eq!(hpke_oracle::combine(&ss_pq, &ss_t, ct_t, ek_t).to_vec(), ss);
    let zero32 = [0u8; 32];
    let zero48 = [0u8; 48];
    let zero97 = [0u8; 97];
    for (name, out) in [
        ("ss_PQ", hpke_oracle::combine(&zero32, &ss_t, ct_t, ek_t)),
        ("ss_T", hpke_oracle::combine(&ss_pq, &zero48, ct_t, ek_t)),
        ("ct_T", hpke_oracle::combine(&ss_pq, &ss_t, &zero97, ek_t)),
        ("ek_T", hpke_oracle::combine(&ss_pq, &ss_t, ct_t, &zero97)),
    ] {
        assert_ne!(out.to_vec(), ss, "{name} is bound");
    }
}

#[test]
fn a6_encryptions_and_exports_through_hpke() {
    let v = vector();
    let sk = <MlKem1024P384 as Kem>::PrivateKey::from_bytes(&unhex(&v["skRm"])).unwrap();
    let enc = <MlKem1024P384 as Kem>::EncappedKey::from_bytes(&unhex(&v["enc"])).unwrap();
    let mut ctx = hpke::setup_receiver::<AesGcm256, HkdfSha384, MlKem1024P384>(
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
    let pt = hpke::single_shot_open::<AesGcm256, HkdfSha384, MlKem1024P384>(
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
fn a6_checks_the_key_schedule_oracle() {
    let v = vector();
    let (ss, info) = (unhex(&v["shared_secret"]), unhex(&v["info"]));
    let (key, nonce) = hpke_oracle::rfc9180_key_schedule(&ss, &info);
    assert_eq!(key.to_vec(), unhex(&v["key"]));
    assert_eq!(nonce.to_vec(), unhex(&v["base_nonce"]));
    // And the oracle decrypts the draft's sequence-0 ciphertext with them.
    let e0 = &v["encryptions"][0];
    assert_eq!(
        hpke_oracle::aead_open(&key, &nonce, &unhex(&e0["aad"]), &unhex(&e0["ct"])),
        Some(unhex(&e0["pt"]))
    );
    for x in v["exports"].as_array().unwrap() {
        let out = hpke_oracle::rfc9180_export(
            &ss,
            &info,
            hpke_oracle::AEAD_ID,
            &unhex(&x["exporter_context"]),
            x["L"].as_u64().unwrap() as usize,
        );
        assert_eq!(out, unhex(&x["exported_value"]));
    }
}
