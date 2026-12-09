//! The committed own vectors `vectors/pqc-v2.json`: regenerating them reproduces the file,
//! and every case gives its expected result through the public API.

#[path = "support/common.rs"]
mod common;
#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;
#[path = "support/vectors_gen.rs"]
mod vectors_gen;

use common::unhex;
use serde_json::Value;

fn committed() -> (String, Value) {
    let text = std::fs::read_to_string(vectors_gen::path()).expect("vectors/pqc-v2.json");
    let value = serde_json::from_str(&text).expect("json");
    (text, value)
}

#[test]
fn regeneration_reproduces_committed_file() {
    let (text, value) = committed();
    let regenerated = vectors_gen::render(&vectors_gen::build(Some(&value)));
    assert!(
        regenerated == text,
        "vectors/pqc-v2.json is stale: run `cargo run -p pqc --example gen-vectors`"
    );
}

/// The output of an operation as the vector file encodes it.
fn run(op: &str, i: &Value) -> Result<Value, pqc::Error> {
    let b = |k: &str| unhex(&i[k]);
    let hex = |v: &[u8]| Value::String(hex::encode(v));
    Ok(match op {
        "kem_public_key" => hex(&pqc::kem_public_key(&b("seed"))?),
        "sig_public_key" => hex(&pqc::sig_public_key(&b("private_key"))?),
        "key_id" => hex(&pqc::key_id(&b("public_key"))?),
        "seal" => {
            let (pk, p, aad, m) = (b("public_key"), b("purpose"), b("aad"), b("plaintext"));
            match i.get("encap_seed") {
                Some(s) => {
                    let seed: [u8; 80] = unhex(s).try_into().expect("80-byte encap_seed");
                    hex(&pqc::hazmat::seal_with_encap_seed(
                        &pk, &p, &aad, &m, &seed,
                    )?)
                }
                None => hex(&pqc::seal(&pk, &p, &aad, &m)?),
            }
        }
        "open" => hex(&pqc::open(
            &b("seed"),
            &b("purpose"),
            &b("aad"),
            &b("sealed"),
        )?),
        "check_kem_public_key" => {
            pqc::check_kem_public_key(&b("public_key"))?;
            Value::Bool(true)
        }
        "check_sig_public_key" => {
            pqc::check_sig_public_key(&b("public_key"))?;
            Value::Bool(true)
        }
        "kem_encapsulate_export" => {
            let len = i["length"].as_u64().expect("length") as usize;
            let seed: [u8; 80] = unhex(&i["encap_seed"])
                .try_into()
                .expect("80-byte encap_seed");
            let (frame, secret) = pqc::hazmat::kem_encapsulate_export_with_encap_seed(
                &b("public_key"),
                &b("purpose"),
                len,
                &seed,
            )?;
            serde_json::json!({ "encapsulation": hex::encode(frame), "secret": hex::encode(&secret[..]) })
        }
        "kem_decapsulate_export" => {
            let len = i["length"].as_u64().expect("length") as usize;
            hex(&pqc::kem_decapsulate_export(
                &b("seed"),
                &b("purpose"),
                &b("encapsulation"),
                len,
            )?)
        }
        "sign" => hex(&pqc::sign(&b("private_key"), &b("purpose"), &b("message"))?),
        "verify" => {
            pqc::verify(
                &b("public_key"),
                &b("purpose"),
                &b("message"),
                &b("signature"),
            )?;
            Value::Bool(true)
        }
        other => panic!("unknown op {other}"),
    })
}

#[test]
fn every_case_gives_its_expected_result() {
    let (_, value) = committed();
    let cases = value["cases"].as_array().unwrap();
    let mut ok = 0;
    let mut err = 0;
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let got = run(c["op"].as_str().unwrap(), &c["inputs"]);
        let exp = &c["expected"];
        if let Some(name) = exp.get("error") {
            assert_eq!(
                got.map_err(|e| e.name()),
                Err(name.as_str().unwrap()),
                "{id}"
            );
            err += 1;
        } else if exp.get("valid").is_some() {
            assert_eq!(got, Ok(Value::Bool(true)), "{id}");
            ok += 1;
        } else {
            assert_eq!(got.as_ref(), Ok(&exp["output"]), "{id}");
            ok += 1;
        }
    }
    println!("pqc-v2.json: {ok} success cases, {err} error cases");
    assert_eq!(ok + err, cases.len());
    assert!(err > 0 && ok > 0);
}

#[test]
fn listed_keys_and_signatures_are_consistent() {
    let (_, value) = committed();
    for k in value["kem_keys"].as_array().unwrap() {
        let pk = pqc::kem_public_key(&unhex(&k["seed"])).unwrap();
        assert_eq!(pk, unhex(&k["public_key"]));
        assert_eq!(pqc::key_id(&pk).unwrap().to_vec(), unhex(&k["key_id"]));
    }
    for k in value["sig_keys"].as_array().unwrap() {
        let pk = pqc::sig_public_key(&unhex(&k["private_key"])).unwrap();
        assert_eq!(pk, unhex(&k["public_key"]));
        assert_eq!(pqc::key_id(&pk).unwrap().to_vec(), unhex(&k["key_id"]));
    }
    let sigs = value["signatures"].as_array().unwrap();
    assert!(!sigs.is_empty());
    for s in sigs {
        let pk = unhex(&s["public_key"]);
        assert_eq!(pqc::sig_public_key(&unhex(&s["private_key"])).unwrap(), pk);
        let (p, m, sig) = (
            unhex(&s["purpose"]),
            unhex(&s["message"]),
            unhex(&s["signature"]),
        );
        assert_eq!(pqc::verify(&pk, &p, &m, &sig), Ok(()), "{}", s["id"]);
    }
}
