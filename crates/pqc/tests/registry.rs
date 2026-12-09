//! `registry/suites.json` agrees with the Rust constants and with the real output sizes.

#[path = "support/common.rs"]
mod common;

use pqc::suites::*;
use serde_json::Value;

fn registry() -> Value {
    common::read_json("registry/suites.json")
}

fn suite(reg: &Value, id: &str) -> Value {
    reg["suites"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .cloned()
        .unwrap()
}

fn id(v: u16) -> String {
    format!("{v:#06x}")
}

fn size(s: &Value, k: &str) -> usize {
    s["sizes"][k].as_u64().unwrap_or_else(|| panic!("size {k}")) as usize
}

#[test]
fn suite_list_matches_design() {
    let reg = registry();
    assert_eq!(reg["suite_id_length"], SUITE_ID_LEN);
    let list: Vec<(String, String)> = reg["suites"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["id"].as_str().unwrap().into(),
                s["status"].as_str().unwrap().into(),
            )
        })
        .collect();
    let expected = [
        ("0x0001", "built"),
        ("0x0002", "reserved"),
        ("0x0003", "built"),
        ("0x0101", "built"),
        ("0x0102", "reserved"),
        ("0x0103", "reserved"),
    ];
    assert_eq!(list, expected.map(|(a, b)| (a.to_string(), b.to_string())));
    assert_eq!(id(SEAL_SUITE_ID), "0x0001");
    assert_eq!(id(SIG_SUITE_ID), "0x0101");
}

#[test]
fn seal_suite_constants() {
    let s = suite(&registry(), &id(SEAL_SUITE_ID));
    let c = &s["components"];
    assert_eq!(c["hpke_kem"]["id"], id(HPKE_KEM_ID));
    assert_eq!(c["hpke_kdf"]["id"], id(HPKE_KDF_ID));
    assert_eq!(c["hpke_aead"]["id"], id(HPKE_AEAD_ID));
    assert_eq!(size(&s, "private_key"), SEAL_PRIVATE_KEY_LEN);
    assert_eq!(size(&s, "public_key"), SEAL_PUBLIC_KEY_LEN);
    assert_eq!(
        size(&s, "public_key_mlkem768") + size(&s, "public_key_x25519"),
        SEAL_PUBLIC_KEY_LEN
    );
    assert_eq!(size(&s, "enc"), SEAL_ENC_LEN);
    assert_eq!(size(&s, "tag"), SEAL_TAG_LEN);
    assert_eq!(size(&s, "overhead"), SEAL_OVERHEAD);
    assert_eq!(SEAL_OVERHEAD, SUITE_ID_LEN + SEAL_ENC_LEN + SEAL_TAG_LEN);

    // Real outputs have these sizes.
    let pk = pqc::kem_public_key(&[1; 32]).unwrap();
    assert_eq!(pk.len(), SEAL_PUBLIC_KEY_LEN);
    let sealed = pqc::seal(&pk, b"pqc/registry/v1", b"", b"abc").unwrap();
    assert_eq!(sealed.len(), 3 + SEAL_OVERHEAD);
}

#[test]
fn export_suite_constants() {
    let s = suite(&registry(), &id(EXPORT_SUITE_ID));
    assert_eq!(s["operation"], "export");
    let c = &s["components"];
    assert_eq!(c["hpke_kem"]["id"], id(HPKE_KEM_ID));
    assert_eq!(c["hpke_kdf"]["id"], id(HPKE_KDF_ID));
    assert_eq!(c["hpke_aead"]["id"], id(HPKE_EXPORT_ONLY_AEAD_ID));
    assert_eq!(size(&s, "encapsulation"), EXPORT_ENCAPSULATION_LEN);
    assert_eq!(size(&s, "enc"), SEAL_ENC_LEN);
    assert_eq!(size(&s, "secret_min"), EXPORT_MIN_LEN);
    assert_eq!(size(&s, "secret_max"), EXPORT_MAX_LEN);
    let pk = pqc::kem_public_key(&[1; 32]).unwrap();
    let (frame, secret) = pqc::kem_encapsulate_export(&pk, b"pqc/registry/v1", 32).unwrap();
    assert_eq!(frame.len(), EXPORT_ENCAPSULATION_LEN);
    assert_eq!(secret.len(), 32);
}

#[test]
fn reserved_level5_suites_are_documented() {
    let reg = registry();
    let s2 = suite(&reg, "0x0002");
    assert_eq!(s2["components"]["hpke_kem"]["id"], "0x0051");
    let s3 = suite(&reg, "0x0103");
    assert_eq!(s3["components"]["oid"], "1.3.6.1.5.5.7.6.49");
    assert_eq!(
        s3["components"]["algorithm"],
        "id-MLDSA87-ECDSA-P384-SHA512"
    );
}

#[test]
fn signature_suite_constants() {
    let s = suite(&registry(), &id(SIG_SUITE_ID));
    let c = &s["components"];
    assert_eq!(c["prefix"].as_str().unwrap().as_bytes(), COMPOSITE_PREFIX);
    assert_eq!(c["label"].as_str().unwrap().as_bytes(), COMPOSITE_LABEL);
    assert_eq!(c["oid"], "1.3.6.1.5.5.7.6.48");
    assert_eq!(c["prehash"], "SHA-512");
    assert_eq!(size(&s, "private_key"), SIG_PRIVATE_KEY_LEN);
    assert_eq!(size(&s, "public_key"), SIG_PUBLIC_KEY_LEN);
    assert_eq!(
        size(&s, "public_key_mldsa65") + size(&s, "public_key_ed25519"),
        SIG_PUBLIC_KEY_LEN
    );
    assert_eq!(size(&s, "signature"), SIG_SIGNATURE_LEN);
    assert_eq!(size(&s, "signature_mldsa65"), MLDSA65_SIGNATURE_LEN);
    assert_eq!(size(&s, "signature_ed25519"), ED25519_SIGNATURE_LEN);
    assert_eq!(
        SIG_SIGNATURE_LEN,
        SUITE_ID_LEN + MLDSA65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN
    );

    let pk = pqc::sig_public_key(&[1; 64]).unwrap();
    assert_eq!(pk.len(), SIG_PUBLIC_KEY_LEN);
    let sig = pqc::sign(&[1; 64], b"pqc/registry/v1", b"abc").unwrap();
    assert_eq!(sig.len(), SIG_SIGNATURE_LEN);
}

#[test]
fn reserved_suites_are_refused() {
    let reg = registry();
    let sealed = pqc::seal(
        &pqc::kem_public_key(&[1; 32]).unwrap(),
        b"pqc/r/v1",
        b"",
        b"",
    )
    .unwrap();
    let sig = pqc::sign(&[1; 64], b"pqc/r/v1", b"").unwrap();
    let pk = pqc::sig_public_key(&[1; 64]).unwrap();
    for s in reg["suites"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["status"] == "reserved")
    {
        let v =
            u16::from_str_radix(s["id"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let mut bad = sealed.clone();
        bad[..2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            pqc::open(&[1; 32], b"pqc/r/v1", b"", &bad).unwrap_err(),
            pqc::Error::UnsupportedSuite
        );
        let mut bad = sig.clone();
        bad[..2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            pqc::verify(&pk, b"pqc/r/v1", b"", &bad),
            Err(pqc::Error::UnsupportedSuite)
        );
    }
}

#[test]
fn key_id_is_sha256_of_raw_key() {
    use sha2::Digest;
    let reg = registry();
    assert_eq!(reg["key_id"]["hash"], "SHA-256");
    let pk = pqc::kem_public_key(&[1; 32]).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(&pk).into();
    assert_eq!(pqc::key_id(&pk).unwrap(), digest);
}
