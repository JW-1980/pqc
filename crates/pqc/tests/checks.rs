//! Public-key validation without use (FD §3, gap G4), P-384 (seal, export) and P-521
//! (signature) point validation in every operation that takes a point, and the SHA-512 pre-hash of signing (FD §4.2, gap G8).

#[path = "support/common.rs"]
mod common;

use common::read_json;
use pqc::Error;
use sha2::{Digest, Sha512};

const PRIVATE_PREFIX: [u8; 7] = [0x30, 0x50, 0x02, 0x01, 0x01, 0x04, 0x42];
const PRIVATE_SUFFIX: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];

fn sig_private() -> Vec<u8> {
    // The scalar 0x0103..03 (66 bytes) is below the P-521 order n = 0x01ff..
    let mut scalar = vec![3u8; 66];
    scalar[0] = 0x01;
    [&[3u8; 32][..], &PRIVATE_PREFIX, &scalar, &PRIVATE_SUFFIX].concat()
}

fn sig_pk() -> Vec<u8> {
    pqc::sig_public_key(&sig_private()).unwrap()
}

fn with_kem_point(pk: &[u8], point: &[u8]) -> Vec<u8> {
    [&pk[..1568], point].concat()
}

fn with_sig_point(pk: &[u8], point: &[u8]) -> Vec<u8> {
    [&pk[..2592], point].concat()
}

/// The raw points of a Wycheproof `ecdh_secp*r1_ecpoint_test.json` with their result.
fn wycheproof_points(name: &str) -> Vec<(u64, String, Vec<u8>, String)> {
    let file = read_json(&format!("vectors/third-party/wycheproof/{name}"));
    let mut out = Vec::new();
    for g in file["testGroups"].as_array().unwrap() {
        for t in g["tests"].as_array().unwrap() {
            out.push((
                t["tcId"].as_u64().unwrap(),
                t["flags"].to_string(),
                hex::decode(t["public"].as_str().unwrap()).unwrap(),
                t["result"].as_str().unwrap().to_string(),
            ));
        }
    }
    out
}

#[test]
fn generated_keys_pass() {
    for _ in 0..8 {
        let (_, kem) = pqc::kem_generate().unwrap();
        assert_eq!(pqc::check_kem_public_key(&kem), Ok(()));
        let (_, sig) = pqc::sig_generate().unwrap();
        assert_eq!(pqc::check_sig_public_key(&sig), Ok(()));
    }
}

#[test]
fn lengths_and_kinds() {
    let kem = pqc::kem_public_key(&[3u8; 32]).unwrap();
    let sig = sig_pk();
    for bad in [
        &kem[..1664],
        &[kem.as_slice(), &[0]].concat()[..],
        &[],
        &sig[..],
    ] {
        assert_eq!(pqc::check_kem_public_key(bad), Err(Error::InvalidKey));
    }
    for bad in [
        &sig[..2724],
        &[sig.as_slice(), &[0]].concat()[..],
        &[],
        &kem[..],
    ] {
        assert_eq!(pqc::check_sig_public_key(bad), Err(Error::InvalidKey));
    }
}

/// G12: a key in the swapped layout (P-384 || ML-KEM, same 1665 bytes) is refused.
#[test]
fn swapped_kem_layout_is_refused() {
    for seed in 0u8..16 {
        let pk = pqc::kem_public_key(&[seed; 32]).unwrap();
        let swapped = [&pk[1568..], &pk[..1568]].concat();
        assert_eq!(pqc::check_kem_public_key(&swapped), Err(Error::InvalidKey));
        assert_eq!(
            pqc::seal(&swapped, b"p/q/v1", b"", b""),
            Err(Error::InvalidKey)
        );
    }
}

/// Every Wycheproof P-384 point: a 97-byte uncompressed curve point is accepted in a seal key;
/// everything else (invalid-curve points, compressed points, the empty encoding) is refused by
/// `check_kem_public_key`, by `seal` and as `ct_T` by `open`.
#[test]
fn wycheproof_p384_points_in_every_kem_operation() {
    let kem_seed = [5u8; 32];
    let kem = pqc::kem_public_key(&kem_seed).unwrap();
    let sealed = pqc::seal(&kem, b"pqc/points/v1", b"", b"m").unwrap();
    let (mut accepted, mut refused) = (0, 0);
    for (id, flags, point, result) in wycheproof_points("ecdh_secp384r1_ecpoint_test.json") {
        let usable = point.len() == 97 && point[0] == 0x04 && result == "valid";
        // The file's valid points are all uncompressed; its only "acceptable" case is a
        // compressed point, which this library refuses (HPKE-PQ uses the uncompressed form).
        if result != "valid" && point.len() == 97 {
            assert_eq!(result, "invalid", "tc {id}");
        }
        let kem_key = with_kem_point(&kem, &point);
        if point.len() == 97 {
            let check = if usable {
                Ok(())
            } else {
                Err(Error::InvalidKey)
            };
            assert_eq!(
                pqc::check_kem_public_key(&kem_key),
                check,
                "tc {id} {flags}"
            );
            assert_eq!(
                pqc::seal(&kem_key, b"pqc/points/v1", b"", b"").map(|_| ()),
                check,
                "tc {id}"
            );
            if !usable {
                let bad = [&sealed[..2 + 1568], &point[..], &sealed[2 + 1665..]].concat();
                assert_eq!(
                    pqc::open(&kem_seed, b"pqc/points/v1", b"", &bad).map(|_| ()),
                    Err(Error::OpenFailed),
                    "tc {id}"
                );
            }
        } else {
            // A point of another length makes the whole key the wrong length.
            assert_eq!(pqc::check_kem_public_key(&kem_key), Err(Error::InvalidKey));
        }
        if usable {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (771, 19));
}

/// Every Wycheproof P-521 point: a 133-byte uncompressed curve point is accepted in a signature
/// key; everything else (invalid-curve points, compressed points, the empty encoding) is
/// refused by `check_sig_public_key` and by `verify` (`VerifyFailed`, RFC 10073 §3.3 step 2).
#[test]
fn wycheproof_p521_points_in_every_sig_operation() {
    let sig = sig_pk();
    let signature = pqc::sign(&sig_private(), b"pqc/points/v1", b"m").unwrap();
    let (mut accepted, mut refused) = (0, 0);
    for (id, flags, point, result) in wycheproof_points("ecdh_secp521r1_ecpoint_test.json") {
        let usable = point.len() == 133 && point[0] == 0x04 && result == "valid";
        if result != "valid" && point.len() == 133 {
            assert_eq!(result, "invalid", "tc {id}");
        }
        let sig_key = with_sig_point(&sig, &point);
        if point.len() == 133 {
            let check = if usable {
                Ok(())
            } else {
                Err(Error::InvalidKey)
            };
            assert_eq!(
                pqc::check_sig_public_key(&sig_key),
                check,
                "tc {id} {flags}"
            );
            if !usable {
                assert_eq!(
                    pqc::verify(&sig_key, b"pqc/points/v1", b"m", &signature),
                    Err(Error::VerifyFailed),
                    "tc {id}"
                );
            }
        } else {
            // A point of another length makes the whole key the wrong length.
            assert_eq!(pqc::check_sig_public_key(&sig_key), Err(Error::InvalidKey));
        }
        if usable {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    assert_eq!((accepted, refused), (632, 29));
}

/// The P-384 rules of the checks (seal key), case by case.
#[test]
fn p384_part_rules() {
    let kem = pqc::kem_public_key(&[3u8; 32]).unwrap();
    let point = kem[1568..].to_vec();
    let p = hex::decode(
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
    )
    .unwrap();
    let mut off = point.clone();
    off[96] ^= 1;
    let mut hybrid = point.clone();
    hybrid[0] = 0x06 | (point[96] & 1);
    let mut compressed_tag = point.clone();
    compressed_tag[0] = 0x02 | (point[96] & 1);
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("valid", point.clone(), true),
        ("off-curve", off, false),
        ("x = p", [&[4u8][..], &p, &point[49..]].concat(), false),
        ("y = p", [&[4u8][..], &point[1..49], &p].concat(), false),
        ("(0, 0)", [&[4u8][..], &[0u8; 96]].concat(), false),
        ("all zero", vec![0u8; 97], false),
        ("hybrid tag", hybrid, false),
        ("compressed tag with 96 bytes", compressed_tag, false),
    ];
    for (name, pt, ok) in cases {
        let expected = if ok { Ok(()) } else { Err(Error::InvalidKey) };
        assert_eq!(
            pqc::check_kem_public_key(&with_kem_point(&kem, &pt)),
            expected,
            "kem: {name}"
        );
    }
}

/// The P-521 rules of the checks (signature key), case by case.
#[test]
fn p521_part_rules() {
    let sig = sig_pk();
    let point = sig[2592..].to_vec();
    assert_eq!(point.len(), 133);
    // p = 2^521 - 1: 0x01 followed by 65 bytes of 0xff.
    let mut p = vec![0xffu8; 66];
    p[0] = 0x01;
    let mut off = point.clone();
    off[132] ^= 1;
    let mut hybrid = point.clone();
    hybrid[0] = 0x06 | (point[132] & 1);
    let mut compressed_tag = point.clone();
    compressed_tag[0] = 0x02 | (point[132] & 1);
    // x just above p: the 66-byte field is 0x01ff..ff, so x = 0x0200..00 is outside it.
    let mut x_big = vec![0u8; 66];
    x_big[0] = 0x02;
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        ("valid", point.clone(), true),
        ("off-curve", off, false),
        ("x = p", [&[4u8][..], &p, &point[67..]].concat(), false),
        ("y = p", [&[4u8][..], &point[1..67], &p].concat(), false),
        ("x > p", [&[4u8][..], &x_big, &point[67..]].concat(), false),
        ("(0, 0)", [&[4u8][..], &[0u8; 132]].concat(), false),
        ("all zero", vec![0u8; 133], false),
        ("hybrid tag", hybrid, false),
        ("compressed tag with 132 bytes", compressed_tag, false),
        ("P-384 point (97 bytes)", vec![4u8; 97], false),
    ];
    for (name, pt, ok) in cases {
        let expected = if ok { Ok(()) } else { Err(Error::InvalidKey) };
        assert_eq!(
            pqc::check_sig_public_key(&with_sig_point(&sig, &pt)),
            expected,
            "sig: {name}"
        );
    }
}

/// G8: the message enters the composite signature only as SHA-512(M) (RFC 10073 §3.2), so
/// signing cost beyond one hash pass does not grow with the message, and `M'` has a fixed
/// length for a given purpose.
#[test]
fn message_is_prehashed_with_sha512() {
    let purpose = b"pqc/prehash/v1";
    for len in [0usize, 1, 1000, 1 << 20] {
        let message = vec![0x5au8; len];
        let m_prime = pqc::hazmat::message_representative(purpose, &message).unwrap();
        assert_eq!(m_prime.len(), 32 + 33 + 1 + purpose.len() + 64, "{len}");
        assert_eq!(
            &m_prime[m_prime.len() - 64..],
            Sha512::digest(&message).as_slice()
        );
    }
}
