//! Wycheproof ML-KEM-768 and ML-DSA-65 vectors (C2SP/wycheproof `testvectors_v1/`),
//! including the negative cases.
//!
//! The pqc API exposes only the hybrids, so these run against the dependency crates'
//! public APIs (`ml-kem` 0.3.7, `ml-dsa` 0.1.2), exactly the code pqc uses. The ML-KEM
//! encapsulation-key cases are additionally run through `pqc::seal` with the ML-KEM key
//! embedded in an X-Wing public key, where every invalid key must give `InvalidKey`.

#[path = "support/common.rs"]
mod common;

use common::{read_json, unhex};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
#[allow(deprecated)]
// `to_expanded_bytes`/`from_expanded` are needed for the expanded-key vectors.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use serde_json::Value;

/// Every test of every group, with its group.
fn tests(file: &Value) -> Vec<(&Value, &Value)> {
    file["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
        .collect()
}

fn is_valid(t: &Value) -> bool {
    match t["result"].as_str().unwrap() {
        "valid" => true,
        "invalid" => false,
        other => panic!("unexpected result {other} in {}", t["tcId"]),
    }
}

struct Count {
    valid: usize,
    invalid: usize,
}

impl Count {
    fn new() -> Self {
        Count {
            valid: 0,
            invalid: 0,
        }
    }
    fn add(&mut self, valid: bool) {
        if valid {
            self.valid += 1
        } else {
            self.invalid += 1
        }
    }
    fn check(&self, file: &Value, name: &str) {
        let total = file["numberOfTests"].as_u64().unwrap() as usize;
        assert_eq!(self.valid + self.invalid, total, "{name}: every test ran");
        println!(
            "{name}: {} valid, {} invalid, all as expected",
            self.valid, self.invalid
        );
    }
}

#[test]
fn mlkem_768_keygen_seed() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_768_keygen_seed_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        assert!(is_valid(t));
        let seed: [u8; 64] = unhex(&t["seed"]).try_into().unwrap();
        let dk = DecapsulationKey768::from_seed(seed.into());
        assert_eq!(
            dk.encapsulation_key().to_bytes().as_slice(),
            unhex(&t["ek"]),
            "{}",
            t["tcId"]
        );
        #[allow(deprecated)]
        let expanded = dk.to_expanded_bytes();
        assert_eq!(expanded.as_slice(), unhex(&t["dk"]), "{}", t["tcId"]);
        count.add(true);
    }
    count.check(&file, "mlkem_768_keygen_seed_test");
}

#[test]
fn mlkem_768_decaps_from_seed() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_768_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let seed: Result<[u8; 64], _> = unhex(&t["seed"]).try_into();
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(unhex(&t["c"]).as_slice());
        let outcome = match (seed, ct) {
            (Ok(seed), Ok(ct)) => {
                let dk = DecapsulationKey768::from_seed(seed.into());
                assert_eq!(
                    dk.encapsulation_key().to_bytes().as_slice(),
                    unhex(&t["ek"]),
                    "{}",
                    t["tcId"]
                );
                Some(dk.decapsulate(&ct))
            }
            // Wrong seed or ciphertext length: rejected by the type check.
            _ => None,
        };
        match (valid, outcome) {
            (true, Some(k)) => assert_eq!(k.as_slice(), unhex(&t["K"]), "{}", t["tcId"]),
            (false, None) => {}
            (v, o) => panic!("{}: expected valid={v}, got {:?}", t["tcId"], o.is_some()),
        }
        count.add(valid);
    }
    count.check(&file, "mlkem_768_test");
}

#[test]
fn mlkem_768_encaps() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_768_encaps_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let ek_bytes = unhex(&t["ek"]);
        let ek = ml_kem::kem::Key::<EncapsulationKey768>::try_from(ek_bytes.as_slice())
            .ok()
            .and_then(|k| EncapsulationKey768::new(&k).ok());
        match (valid, ek) {
            (true, Some(ek)) => {
                let m: [u8; 32] = unhex(&t["m"]).try_into().unwrap();
                let (c, k) = ek.encapsulate_deterministic(&m.into());
                assert_eq!(c.as_slice(), unhex(&t["c"]), "{}", t["tcId"]);
                assert_eq!(k.as_slice(), unhex(&t["K"]), "{}", t["tcId"]);
            }
            (false, None) => {}
            (v, _) => panic!("{}: expected valid={v}", t["tcId"]),
        }
        count.add(valid);
    }
    count.check(&file, "mlkem_768_encaps_test");
}

/// The same encapsulation keys through `pqc::seal` (and `pqc::check_kem_public_key`), inside an X-Wing public key whose
/// X25519 part is a valid point: invalid ML-KEM keys must be refused with `InvalidKey`.
#[test]
fn mlkem_768_encaps_keys_through_pqc_seal() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_768_encaps_test.json");
    let x25519_part = &pqc::kem_public_key(&[7u8; 32]).unwrap()[1184..];
    let (mut accepted, mut refused, mut refused_full_length) = (0, 0, 0);
    for (_, t) in tests(&file) {
        let ek = unhex(&t["ek"]);
        let xwing_pk = [ek.as_slice(), x25519_part].concat();
        let result = pqc::seal(&xwing_pk, b"pqc/wycheproof/v1", b"", b"m");
        // The validation-only check gives exactly seal's answer (FD §3, G4).
        assert_eq!(
            pqc::check_kem_public_key(&xwing_pk),
            result.as_ref().map(|_| ()).map_err(|e| *e),
            "{}",
            t["tcId"]
        );
        if is_valid(t) {
            assert!(result.is_ok(), "{}", t["tcId"]);
            accepted += 1;
        } else {
            assert_eq!(result, Err(pqc::Error::InvalidKey), "{}", t["tcId"]);
            refused += 1;
            if ek.len() == 1184 {
                refused_full_length += 1;
            }
        }
    }
    println!(
        "mlkem_768_encaps_test via pqc::seal: {accepted} accepted, {refused} refused \
         ({refused_full_length} of them 1184 bytes long)"
    );
    // The file's 132 invalid keys: 20 have a wrong length (refused by the length check of
    // the X-Wing key) and 112 have the right length (1184 bytes) and can only fail the
    // FIPS 203 §7.2 modulus check (12 of these are flagged `ModulusOverflow` in the file).
    assert_eq!((accepted, refused, refused_full_length), (133, 132, 112));
}

#[test]
#[allow(deprecated)]
fn mlkem_768_semi_expanded_decaps() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_768_semi_expanded_decaps_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let dk = ml_kem::ml_kem_768::ExpandedDecapsulationKey::try_from(unhex(&t["dk"]).as_slice())
            .ok()
            .and_then(|enc| DecapsulationKey768::from_expanded(&enc).ok());
        let ct = ml_kem::ml_kem_768::Ciphertext::try_from(unhex(&t["c"]).as_slice()).ok();
        match (valid, dk, ct) {
            (true, Some(dk), Some(ct)) => {
                assert_eq!(
                    dk.decapsulate(&ct).as_slice(),
                    unhex(&t["K"]),
                    "{}",
                    t["tcId"]
                )
            }
            (false, None, _) | (false, _, None) => {}
            (v, ..) => panic!("{}: expected valid={v}", t["tcId"]),
        }
        count.add(valid);
    }
    count.check(&file, "mlkem_768_semi_expanded_decaps_test");
}

#[test]
fn mldsa_65_sign_seed() {
    let file = read_json("vectors/third-party/wycheproof/mldsa_65_sign_seed_test.json");
    let mut count = Count::new();
    for (g, t) in tests(&file) {
        let valid = is_valid(t);
        let seed: Option<[u8; 32]> = g["privateSeed"]
            .as_str()
            .and_then(|s| hex::decode(s).unwrap().try_into().ok());
        let Some(seed) = seed else {
            assert!(
                !valid,
                "{}: seed of the wrong length must be invalid",
                t["tcId"]
            );
            count.add(valid);
            continue;
        };
        let key = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&seed.into());
        if let Some(pk) = g["publicKey"].as_str() {
            assert_eq!(
                key.verifying_key().encode().as_slice(),
                hex::decode(pk).unwrap(),
                "{}",
                t["tcId"]
            );
        }
        let ctx = t.get("ctx").map(unhex).unwrap_or_default();
        let sig = if let Some(rnd) = t.get("rnd") {
            // Hedged signing with the given randomness: reached through a one-shot RNG.
            let rnd: [u8; 32] = unhex(rnd).try_into().unwrap();
            key.sign_randomized(&unhex(&t["msg"]), &ctx, &mut FixedRng(rnd))
                .ok()
        } else if let Some(msg) = t.get("msg") {
            key.sign_deterministic(&unhex(msg), &ctx).ok()
        } else {
            let mu: [u8; 64] = unhex(&t["mu"]).try_into().unwrap();
            Some(key.sign_mu_deterministic(&mu.into()))
        };
        match (valid, sig) {
            (true, Some(sig)) => {
                assert_eq!(sig.encode().as_slice(), unhex(&t["sig"]), "{}", t["tcId"])
            }
            (false, None) => {}
            (v, s) => panic!(
                "{}: expected valid={v}, got signature={}",
                t["tcId"],
                s.is_some()
            ),
        }
        count.add(valid);
    }
    count.check(&file, "mldsa_65_sign_seed_test");
}

#[test]
fn mldsa_65_verify() {
    let file = read_json("vectors/third-party/wycheproof/mldsa_65_verify_test.json");
    let mut count = Count::new();
    for (g, t) in tests(&file) {
        let valid = is_valid(t);
        let pk = unhex(&g["publicKey"]);
        let ctx = t.get("ctx").map(unhex).unwrap_or_default();
        let accepted = EncodedVerifyingKey::<MlDsa65>::try_from(pk.as_slice())
            .ok()
            .map(|enc| VerifyingKey::<MlDsa65>::decode(&enc))
            .zip(
                EncodedSignature::<MlDsa65>::try_from(unhex(&t["sig"]).as_slice())
                    .ok()
                    .and_then(|enc| Signature::<MlDsa65>::decode(&enc)),
            )
            .is_some_and(|(vk, sig)| vk.verify_with_context(&unhex(&t["msg"]), &ctx, &sig));
        assert_eq!(accepted, valid, "{}: {}", t["tcId"], t["comment"]);
        count.add(valid);
    }
    count.check(&file, "mldsa_65_verify_test");
}

/// Supplies the Wycheproof `rnd` value to `sign_randomized`.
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
