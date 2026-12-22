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
    assert_eq!(reg["schema"], "pqc-suites-v2");
    let expected = [
        ("0x0001", "retired"),
        ("0x0002", "built"),
        ("0x0003", "retired"),
        ("0x0004", "built"),
        ("0x0101", "retired"),
        ("0x0102", "reserved"),
        ("0x0103", "retired"),
        ("0x0104", "built"),
    ];
    assert_eq!(list, expected.map(|(a, b)| (a.to_string(), b.to_string())));
    assert_eq!(id(SEAL_SUITE_ID), "0x0002");
    assert_eq!(id(EXPORT_SUITE_ID), "0x0004");
    assert_eq!(id(SIG_SUITE_ID), "0x0104");
    let retired: Vec<String> = RETIRED_SUITE_IDS.iter().map(|&v| id(v)).collect();
    assert_eq!(retired, ["0x0001", "0x0003", "0x0101", "0x0103"]);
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
        size(&s, "public_key_mlkem1024") + size(&s, "public_key_p384"),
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
fn signature_suite_constants() {
    let s = suite(&registry(), &id(SIG_SUITE_ID));
    let c = &s["components"];
    assert_eq!(c["prefix"].as_str().unwrap().as_bytes(), COMPOSITE_PREFIX);
    assert_eq!(c["label"].as_str().unwrap().as_bytes(), COMPOSITE_LABEL);
    assert_eq!(c["oid"], "1.3.6.1.5.5.7.6.54");
    assert_eq!(c["algorithm"], "id-MLDSA87-ECDSA-P521-SHA512");
    assert_eq!(c["prehash"], "SHA-512");
    assert_eq!(size(&s, "private_key"), SIG_PRIVATE_KEY_LEN);
    assert_eq!(
        size(&s, "private_key_mldsa87_seed") + size(&s, "private_key_ecdsa_der"),
        SIG_PRIVATE_KEY_LEN
    );
    assert_eq!(size(&s, "private_key_ecdsa_der"), ECDSA_PRIVATE_KEY_DER_LEN);
    assert_eq!(size(&s, "public_key"), SIG_PUBLIC_KEY_LEN);
    assert_eq!(size(&s, "public_key_mldsa87"), MLDSA87_PUBLIC_KEY_LEN);
    assert_eq!(size(&s, "public_key_p521"), P521_POINT_LEN);
    assert_eq!(
        size(&s, "public_key_mldsa87") + size(&s, "public_key_p521"),
        SIG_PUBLIC_KEY_LEN
    );
    assert_eq!(size(&s, "signature_min"), SIG_SIGNATURE_MIN_LEN);
    assert_eq!(size(&s, "signature_max"), SIG_SIGNATURE_MAX_LEN);
    assert_eq!(size(&s, "signature_mldsa87"), MLDSA87_SIGNATURE_LEN);
    assert_eq!(size(&s, "signature_ecdsa_min"), ECDSA_SIGNATURE_MIN_LEN);
    assert_eq!(size(&s, "signature_ecdsa_max"), ECDSA_SIGNATURE_MAX_LEN);
    assert_eq!(
        SIG_SIGNATURE_MAX_LEN,
        SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + ECDSA_SIGNATURE_MAX_LEN
    );
    // RFC 10073 Appendix A, Table 6, `id-MLDSA87-ECDSA-P521-SHA512`: public key 2725, private
    // key 114, signature 4766 (a maximum; the suite id adds two bytes on the wire).
    assert_eq!(SIG_PUBLIC_KEY_LEN, 2725);
    assert_eq!(SIG_PRIVATE_KEY_LEN, 114);
    assert_eq!(SIG_SIGNATURE_MAX_LEN - SUITE_ID_LEN, 4766);

    let (sk, pk) = pqc::sig_generate().unwrap();
    assert_eq!(pk.len(), SIG_PUBLIC_KEY_LEN);
    assert_eq!(sk.as_bytes().len(), SIG_PRIVATE_KEY_LEN);
    let sig = pqc::sign(sk.as_bytes(), b"pqc/registry/v1", b"abc").unwrap();
    assert!((SIG_SIGNATURE_MIN_LEN..=SIG_SIGNATURE_MAX_LEN).contains(&sig.len()));
}

#[test]
fn reserved_and_retired_suites_are_refused() {
    let reg = registry();
    let sealed = pqc::seal(
        &pqc::kem_public_key(&[1; 32]).unwrap(),
        b"pqc/r/v1",
        b"",
        b"",
    )
    .unwrap();
    let (sk, pk) = pqc::sig_generate().unwrap();
    let sig = pqc::sign(sk.as_bytes(), b"pqc/r/v1", b"").unwrap();
    let (kem_pk, (frame, _)) = {
        let pk = pqc::kem_public_key(&[1; 32]).unwrap();
        let out = pqc::kem_encapsulate_export(&pk, b"pqc/r/v1", 32).unwrap();
        (pk, out)
    };
    assert_eq!(kem_pk.len(), SEAL_PUBLIC_KEY_LEN);
    let mut refused = 0;
    for s in reg["suites"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|s| s["status"] != "built")
    {
        refused += 1;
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
        let mut bad = frame.clone();
        bad[..2].copy_from_slice(&v.to_be_bytes());
        assert_eq!(
            pqc::kem_decapsulate_export(&[1; 32], b"pqc/r/v1", &bad, 32),
            Err(pqc::Error::UnsupportedSuite)
        );
    }
    assert_eq!(refused, 5);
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
