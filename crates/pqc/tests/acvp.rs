//! NIST ACVP vectors for ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204), from
//! usnistgov/ACVP-Server (`vectors/third-party/acvp/README.md`), including the negative cases.
//!
//! As in `tests/wycheproof.rs`, the pqc API exposes only the hybrids, so the vectors run against
//! the dependency crates' public APIs (`ml-kem` 0.3.7, `ml-dsa` 0.1.3), exactly the code pqc
//! uses. The encapsulation-key checks additionally run through `pqc::check_kem_public_key` and
//! `pqc::seal`, and the ML-DSA key generation through `pqc::sig_mldsa_public_key`.

#[path = "support/common.rs"]
mod common;

use std::collections::BTreeMap;

use common::{read_json, unhex};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87, Signature, VerifyingKey,
};
#[allow(deprecated)]
// `to_expanded_bytes`/`from_expanded` are needed for the expanded-key vectors.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};
use serde_json::Value;

/// Runs `check` on every test and compares the number of tests per kind with `expected`, so
/// that no group can silently drop out. `check` returns the kind it ran.
fn run(name: &str, expected: &[(&str, usize)], check: impl Fn(&Value, &Value) -> String) {
    let file = read_json(&format!("vectors/third-party/acvp/{name}"));
    let mut counts = BTreeMap::<String, usize>::new();
    for group in file["testGroups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            *counts.entry(check(group, test)).or_default() += 1;
        }
    }
    let expected: BTreeMap<String, usize> =
        expected.iter().map(|(k, n)| (k.to_string(), *n)).collect();
    assert_eq!(counts, expected, "{name}");
    let total = file["numberOfTests"].as_u64().unwrap() as usize;
    assert_eq!(counts.values().sum::<usize>(), total, "{name}");
    println!("{name}: {counts:?}, all as expected");
}

fn seed64(test: &Value) -> [u8; 64] {
    [unhex(&test["d"]), unhex(&test["z"])]
        .concat()
        .try_into()
        .unwrap()
}

fn encapsulation_key(bytes: &[u8]) -> Option<EncapsulationKey1024> {
    let key = ml_kem::kem::Key::<EncapsulationKey1024>::try_from(bytes).ok()?;
    EncapsulationKey1024::new(&key).ok()
}

#[allow(deprecated)]
fn expanded_key(bytes: &[u8]) -> Option<DecapsulationKey1024> {
    let enc = ml_kem::ml_kem_1024::ExpandedDecapsulationKey::try_from(bytes).ok()?;
    DecapsulationKey1024::from_expanded(&enc).ok()
}

/// The key pair of `d || z` equals the vector's `ek` and `dk`.
#[allow(deprecated)]
fn key_from_seed(test: &Value) -> DecapsulationKey1024 {
    let id = &test["tcId"];
    let dk = DecapsulationKey1024::from_seed(seed64(test).into());
    let ek = dk.encapsulation_key().to_bytes();
    assert_eq!(ek.as_slice(), unhex(&test["ek"]), "tcId {id}: ek");
    let expanded = dk.to_expanded_bytes();
    assert_eq!(expanded.as_slice(), unhex(&test["dk"]), "tcId {id}: dk");
    dk
}

#[test]
fn ml_kem_1024_keygen() {
    run("ml-kem-1024-keygen.json", &[("keyGen", 25)], |_, t| {
        key_from_seed(t);
        "keyGen".into()
    });
}

fn encap_decap(group: &Value, t: &Value) -> String {
    let id = &t["tcId"];
    let function = group["function"].as_str().unwrap();
    match function {
        "encapsulation" => {
            let ek = encapsulation_key(&unhex(&t["ek"])).expect("valid ek");
            let m: [u8; 32] = unhex(&t["m"]).try_into().unwrap();
            let (c, k) = ek.encapsulate_deterministic(&m.into());
            assert_eq!(c.as_slice(), unhex(&t["c"]), "tcId {id}: c");
            assert_eq!(k.as_slice(), unhex(&t["k"]), "tcId {id}: k");
            function.into()
        }
        // Includes modified ciphertexts: `k` is then the implicit-rejection secret.
        "decapsulation" => {
            let c = ml_kem::ml_kem_1024::Ciphertext::try_from(unhex(&t["c"]).as_slice()).unwrap();
            let k = unhex(&t["k"]);
            let expanded = expanded_key(&unhex(&t["dk"])).expect("valid dk");
            assert_eq!(expanded.decapsulate(&c).as_slice(), k, "tcId {id}: dk");
            if group["keyFormat"] == "seed" {
                let from_seed = key_from_seed(t);
                assert_eq!(from_seed.decapsulate(&c).as_slice(), k, "tcId {id}: seed");
                return format!("{function} seed");
            }
            function.into()
        }
        "encapsulationKeyCheck" => {
            let valid = t["testPassed"].as_bool().unwrap();
            let ek = unhex(&t["ek"]);
            assert_eq!(encapsulation_key(&ek).is_some(), valid, "tcId {id}");
            // The same key inside an MLKEM1024-P384 public key with a valid P-384 part.
            let p384_part = &pqc::kem_public_key(&[7u8; 32]).unwrap()[1568..];
            let hybrid = [ek.as_slice(), p384_part].concat();
            let expected = if valid {
                Ok(())
            } else {
                Err(pqc::Error::InvalidKey)
            };
            assert_eq!(pqc::check_kem_public_key(&hybrid), expected, "tcId {id}");
            let sealed = pqc::seal(&hybrid, b"pqc/acvp/v1", b"", b"m").map(|_| ());
            assert_eq!(sealed, expected, "tcId {id}");
            format!("{function} {valid}")
        }
        "decapsulationKeyCheck" => {
            let valid = t["testPassed"].as_bool().unwrap();
            let accepted = expanded_key(&unhex(&t["dk"])).is_some();
            assert_eq!(accepted, valid, "tcId {id}");
            format!("{function} {valid}")
        }
        other => panic!("unexpected function {other}"),
    }
}

#[test]
fn ml_kem_1024_encap_decap() {
    run(
        "ml-kem-1024-encapdecap.json",
        &[
            ("encapsulation", 25),
            ("decapsulation", 10),
            ("encapsulationKeyCheck true", 5),
            ("encapsulationKeyCheck false", 5),
            ("decapsulationKeyCheck true", 5),
            ("decapsulationKeyCheck false", 5),
        ],
        encap_decap,
    );
}

#[test]
fn ml_kem_1024_encap_decap_tr1() {
    run(
        "ml-kem-1024-encapdecap-tr1.json",
        &[
            ("encapsulation", 25),
            ("decapsulation", 27),
            ("decapsulation seed", 15),
            ("encapsulationKeyCheck true", 5),
            ("encapsulationKeyCheck false", 5),
            ("decapsulationKeyCheck true", 5),
            ("decapsulationKeyCheck false", 5),
        ],
        encap_decap,
    );
}

fn signing_key(t: &Value) -> ExpandedSigningKey<MlDsa87> {
    let seed: [u8; 32] = unhex(&t["seed"]).try_into().unwrap();
    let key = ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into());
    let pk = unhex(&t["pk"]);
    let id = &t["tcId"];
    assert_eq!(key.verifying_key().encode().as_slice(), pk, "tcId {id}: pk");
    assert_eq!(pqc::sig_mldsa_public_key(&seed).unwrap(), pk, "tcId {id}");
    key
}

#[test]
fn ml_dsa_87_keygen() {
    run("ml-dsa-87-keygen.json", &[("keyGen", 25)], |_, t| {
        #[allow(deprecated)]
        let sk = signing_key(t).to_expanded();
        assert_eq!(sk.as_slice(), unhex(&t["sk"]), "tcId {}: sk", t["tcId"]);
        "keyGen".into()
    });
}

/// The three interfaces of the vectors: `external` is ML-DSA with a context (FIPS 204
/// Algorithms 2 and 3, what pqc uses), `internal` takes `M'` itself (Algorithms 7 and 8) and
/// `mu` takes the message representative.
fn interface(group: &Value) -> &'static str {
    match (
        group["signatureInterface"].as_str().unwrap(),
        group["preHash"].as_str().unwrap(),
        group["externalMu"].as_bool().unwrap(),
    ) {
        ("external", "pure", false) => "external",
        ("internal", "none", false) => "internal",
        ("internal", "none", true) => "mu",
        other => panic!("unexpected group {other:?}"),
    }
}

/// Byte-for-byte signatures, deterministic (`rnd` = 32 zero bytes) and hedged with the
/// vector's `rnd`.
#[test]
fn ml_dsa_87_sig_gen() {
    run(
        "ml-dsa-87-siggen-tr1.json",
        &[
            ("external deterministic", 15),
            ("external hedged", 15),
            ("internal deterministic", 15),
            ("internal hedged", 15),
            ("mu deterministic", 15),
            ("mu hedged", 15),
        ],
        |group, t| {
            let key = signing_key(t);
            let deterministic = group["deterministic"].as_bool().unwrap();
            let rnd: [u8; 32] = if deterministic {
                assert!(t.get("rnd").is_none());
                [0; 32]
            } else {
                unhex(&t["rnd"]).try_into().unwrap()
            };
            let interface = interface(group);
            let sig = match interface {
                "external" => {
                    let (m, ctx) = (unhex(&t["message"]), unhex(&t["context"]));
                    if deterministic {
                        key.sign_deterministic(&m, &ctx).unwrap()
                    } else {
                        key.sign_randomized(&m, &ctx, &mut FixedRng(rnd)).unwrap()
                    }
                }
                "internal" => key.sign_internal(&[&unhex(&t["message"])], &rnd.into()),
                _ => {
                    let mu: [u8; 64] = unhex(&t["mu"]).try_into().unwrap();
                    if deterministic {
                        key.sign_mu_deterministic(&mu.into())
                    } else {
                        key.sign_mu_randomized(&mu.into(), &mut FixedRng(rnd))
                            .unwrap()
                    }
                }
            };
            let id = &t["tcId"];
            assert_eq!(
                sig.encode().as_slice(),
                unhex(&t["signature"]),
                "tcId {id}: signature"
            );
            let mode = if deterministic {
                "deterministic"
            } else {
                "hedged"
            };
            format!("{interface} {mode}")
        },
    );
}

#[test]
fn ml_dsa_87_sig_ver() {
    run(
        "ml-dsa-87-sigver.json",
        &[
            ("external true", 3),
            ("external false", 12),
            ("internal true", 3),
            ("internal false", 12),
            ("mu true", 3),
            ("mu false", 12),
        ],
        |group, t| {
            let valid = t["testPassed"].as_bool().unwrap();
            let pk = EncodedVerifyingKey::<MlDsa87>::try_from(unhex(&t["pk"]).as_slice()).unwrap();
            let vk = VerifyingKey::<MlDsa87>::decode(&pk);
            let enc =
                EncodedSignature::<MlDsa87>::try_from(unhex(&t["signature"]).as_slice()).unwrap();
            let interface = interface(group);
            let accepted = Signature::<MlDsa87>::decode(&enc).is_some_and(|sig| match interface {
                "external" => {
                    vk.verify_with_context(&unhex(&t["message"]), &unhex(&t["context"]), &sig)
                }
                "internal" => vk.verify_internal(&unhex(&t["message"]), &sig),
                _ => {
                    let mu: [u8; 64] = unhex(&t["mu"]).try_into().unwrap();
                    vk.verify_mu(&mu.into(), &sig)
                }
            });
            assert_eq!(accepted, valid, "tcId {}: {}", t["tcId"], t["reason"]);
            format!("{interface} {valid}")
        },
    );
}

/// Supplies the vector's `rnd` as the signing randomness.
struct FixedRng([u8; 32]);

impl rand_core::TryRng for FixedRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        unimplemented!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        unimplemented!()
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        dest.copy_from_slice(&self.0);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FixedRng {}
