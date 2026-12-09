//! Wycheproof ML-KEM-1024, ML-DSA-87, ECDSA P-384 and P-384 ECDH vectors
//! (C2SP/wycheproof `testvectors_v1/`), including the negative cases.
//!
//! The pqc API exposes only the hybrids, so the ML-KEM and ML-DSA files run against the
//! dependency crates' public APIs (`ml-kem` 0.3.7, `ml-dsa` 0.1.2), exactly the code pqc
//! uses. The ML-KEM encapsulation-key cases are additionally run through `pqc::seal` with the
//! ML-KEM key embedded in an MLKEM1024-P384 public key, where every invalid key must give
//! `InvalidKey`. The ECDSA file runs through pqc's strict DER parser and the `p384` verifier
//! via a composite signature (`ecdsa_secp384r1_sha384_strict_der`), and the ECDH file checks
//! the `p384` ECDH that hpke uses (the point-validation side is in `tests/checks.rs`).

#[path = "support/common.rs"]
mod common;

use common::{read_json, unhex};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
#[allow(deprecated)]
// `to_expanded_bytes`/`from_expanded` are needed for the expanded-key vectors.
use ml_kem::ExpandedKeyEncoding;
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024};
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
fn mlkem_1024_keygen_seed() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_1024_keygen_seed_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        assert!(is_valid(t));
        let seed: [u8; 64] = unhex(&t["seed"]).try_into().unwrap();
        let dk = DecapsulationKey1024::from_seed(seed.into());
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
    count.check(&file, "mlkem_1024_keygen_seed_test");
}

#[test]
fn mlkem_1024_decaps_from_seed() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_1024_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let seed: Result<[u8; 64], _> = unhex(&t["seed"]).try_into();
        let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(unhex(&t["c"]).as_slice());
        let outcome = match (seed, ct) {
            (Ok(seed), Ok(ct)) => {
                let dk = DecapsulationKey1024::from_seed(seed.into());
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
    count.check(&file, "mlkem_1024_test");
}

#[test]
fn mlkem_1024_encaps() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_1024_encaps_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let ek_bytes = unhex(&t["ek"]);
        let ek = ml_kem::kem::Key::<EncapsulationKey1024>::try_from(ek_bytes.as_slice())
            .ok()
            .and_then(|k| EncapsulationKey1024::new(&k).ok());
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
    count.check(&file, "mlkem_1024_encaps_test");
}

/// The same encapsulation keys through `pqc::seal` (and `pqc::check_kem_public_key`), inside an
/// MLKEM1024-P384 public key whose P-384 part is a valid point: invalid ML-KEM keys must be
/// refused with `InvalidKey`.
#[test]
fn mlkem_1024_encaps_keys_through_pqc_seal() {
    let file = read_json("vectors/third-party/wycheproof/mlkem_1024_encaps_test.json");
    let p384_part = &pqc::kem_public_key(&[7u8; 32]).unwrap()[1568..];
    let (mut accepted, mut refused, mut refused_full_length) = (0, 0, 0);
    for (_, t) in tests(&file) {
        let ek = unhex(&t["ek"]);
        let hybrid_pk = [ek.as_slice(), p384_part].concat();
        let result = pqc::seal(&hybrid_pk, b"pqc/wycheproof/v1", b"", b"m");
        // The validation-only check gives exactly seal's answer (FD §3, G4).
        assert_eq!(
            pqc::check_kem_public_key(&hybrid_pk),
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
            if ek.len() == 1568 {
                refused_full_length += 1;
            }
        }
    }
    println!(
        "mlkem_1024_encaps_test via pqc::seal: {accepted} accepted, {refused} refused \
         ({refused_full_length} of them 1568 bytes long)"
    );
    // The file's 136 invalid keys: those of a wrong length are refused by the length check
    // of the hybrid key, those of the right length (1568 bytes) can only fail the FIPS 203
    // §7.2 modulus check.
    assert_eq!((accepted, refused, refused_full_length), (133, 136, 116));
}

#[test]
#[allow(deprecated)]
fn mlkem_1024_semi_expanded_decaps() {
    let file =
        read_json("vectors/third-party/wycheproof/mlkem_1024_semi_expanded_decaps_test.json");
    let mut count = Count::new();
    for (_, t) in tests(&file) {
        let valid = is_valid(t);
        let dk =
            ml_kem::ml_kem_1024::ExpandedDecapsulationKey::try_from(unhex(&t["dk"]).as_slice())
                .ok()
                .and_then(|enc| DecapsulationKey1024::from_expanded(&enc).ok());
        let ct = ml_kem::ml_kem_1024::Ciphertext::try_from(unhex(&t["c"]).as_slice()).ok();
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
    count.check(&file, "mlkem_1024_semi_expanded_decaps_test");
}

#[test]
fn mldsa_87_sign_seed() {
    let file = read_json("vectors/third-party/wycheproof/mldsa_87_sign_seed_test.json");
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
        let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&seed.into());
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
    count.check(&file, "mldsa_87_sign_seed_test");
}

#[test]
fn mldsa_87_verify() {
    let file = read_json("vectors/third-party/wycheproof/mldsa_87_verify_test.json");
    let mut count = Count::new();
    for (g, t) in tests(&file) {
        let valid = is_valid(t);
        let pk = unhex(&g["publicKey"]);
        let ctx = t.get("ctx").map(unhex).unwrap_or_default();
        let accepted = EncodedVerifyingKey::<MlDsa87>::try_from(pk.as_slice())
            .ok()
            .map(|enc| VerifyingKey::<MlDsa87>::decode(&enc))
            .zip(
                EncodedSignature::<MlDsa87>::try_from(unhex(&t["sig"]).as_slice())
                    .ok()
                    .and_then(|enc| Signature::<MlDsa87>::decode(&enc)),
            )
            .is_some_and(|(vk, sig)| vk.verify_with_context(&unhex(&t["msg"]), &ctx, &sig));
        assert_eq!(accepted, valid, "{}: {}", t["tcId"], t["comment"]);
        count.add(valid);
    }
    count.check(&file, "mldsa_87_verify_test");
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

/// ECDSA P-384 with SHA-384 through the ECDSA component of `pqc::verify` (strict DER, high S
/// accepted, `r` and `s` in `[1, n-1]`): the accepted set must equal the file's valid set
/// exactly, so every BER, overflow, zero, out-of-range and modified signature is refused.
#[test]
fn ecdsa_secp384r1_sha384_strict_der() {
    let file = read_json("vectors/third-party/wycheproof/ecdsa_secp384r1_sha384_test.json");
    let mut count = Count::new();
    for (g, t) in tests(&file) {
        let valid = is_valid(t);
        let pk = unhex(&g["publicKey"]["uncompressed"]);
        let accepted =
            pqc::hazmat::ecdsa_p384_sha384_verify(&pk, &unhex(&t["msg"]), &unhex(&t["sig"]));
        match accepted {
            Ok(()) => assert!(valid, "{} accepted: {}", t["tcId"], t["comment"]),
            Err(e) => {
                assert!(!valid, "{} refused: {}", t["tcId"], t["comment"]);
                assert_eq!(e, pqc::Error::VerifyFailed);
            }
        }
        count.add(valid);
    }
    assert_eq!((count.valid, count.invalid), (194, 310));
    count.check(&file, "ecdsa_secp384r1_sha384_test");
}

/// P-384 ECDH (`p384`, the arithmetic hpke uses) on the Wycheproof uncompressed-point file.
/// A public key is taken only in the form pqc accepts (97 bytes, tag `0x04`, on the curve);
/// for those, the shared secret must match. The file's one `acceptable` case (a compressed
/// point) is refused, as pqc refuses every non-uncompressed encoding.
#[test]
fn ecdh_secp384r1_ecpoint() {
    let file = read_json("vectors/third-party/wycheproof/ecdh_secp384r1_ecpoint_test.json");
    let (mut valid_n, mut invalid_n, mut acceptable_n) = (0usize, 0usize, 0usize);
    for (_, t) in tests(&file) {
        let public = unhex(&t["public"]);
        let point = (public.len() == 97 && public[0] == 0x04)
            .then(|| p384::PublicKey::from_sec1_bytes(&public).ok())
            .flatten();
        match t["result"].as_str().unwrap() {
            "valid" => {
                let pk = point.unwrap_or_else(|| panic!("{} refused", t["tcId"]));
                let mut d = unhex(&t["private"]);
                while d.len() > 48 {
                    assert_eq!(d.remove(0), 0);
                }
                let mut padded = [0u8; 48];
                padded[48 - d.len()..].copy_from_slice(&d);
                let sk = p384::SecretKey::from_slice(&padded).unwrap();
                let shared = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
                assert_eq!(
                    shared.raw_secret_bytes().as_slice(),
                    unhex(&t["shared"]).as_slice(),
                    "{}",
                    t["tcId"]
                );
                valid_n += 1;
            }
            "invalid" => {
                assert!(point.is_none(), "{} accepted: {}", t["tcId"], t["comment"]);
                invalid_n += 1;
            }
            "acceptable" => {
                assert!(point.is_none(), "{} accepted", t["tcId"]);
                acceptable_n += 1;
            }
            other => panic!("unexpected result {other}"),
        }
    }
    assert_eq!((valid_n, invalid_n, acceptable_n), (771, 18, 1));
    let total = file["numberOfTests"].as_u64().unwrap() as usize;
    assert_eq!(valid_n + invalid_n + acceptable_n, total);
}
