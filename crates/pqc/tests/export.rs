//! Suite 0x0004, shared-secret export (FD §4.4): the HPKE exporter of RFC 9180 §5.3 in base
//! mode with MLKEM1024-P384, HKDF-SHA384 and the export-only AEAD id 0xffff.
//!
//! * the independent key-schedule oracle (`support/hpke_oracle.rs`) reproduces all five
//!   exports of draft-ietf-hpke-pq-05 Appendix A.6 (AEAD 0x0002), which checks its exporter;
//! * with the draft's `skRm`, `enc` and `info` (as purpose), `pqc::kem_decapsulate_export`
//!   equals the oracle's exporter with AEAD 0xffff and pqc's exporter context, and
//!   `hazmat::kem_encapsulate_export_with_encap_seed(pkRm, .., ikmE)` gives the draft's `enc`
//!   and the same secret;
//! * round trips, lengths, frames, implicit rejection and every error.

#[path = "support/common.rs"]
mod common;
#[path = "support/hpke_oracle.rs"]
mod hpke_oracle;

use common::{read_json, unhex};
use pqc::Error;
use pqc::suites::{EXPORT_ENCAPSULATION_LEN, EXPORT_SUITE_ID, HPKE_EXPORT_ONLY_AEAD_ID};

const P: &[u8] = b"pqc/export-test/v1";

fn a6() -> serde_json::Value {
    read_json("vectors/third-party/hpke-pq/hpke-pq-05-a6.json")
}

fn exporter_context(purpose: &[u8]) -> Vec<u8> {
    [&[0x00, 0x04, purpose.len() as u8][..], purpose].concat()
}

#[test]
fn oracle_exporter_reproduces_a6_exports() {
    let v = a6();
    let ss = unhex(&v["shared_secret"]);
    let info = unhex(&v["info"]);
    let exports = v["exports"].as_array().unwrap();
    assert_eq!(exports.len(), 5);
    for x in exports {
        let len = x["L"].as_u64().unwrap() as usize;
        let out =
            hpke_oracle::rfc9180_export(&ss, &info, 0x0002, &unhex(&x["exporter_context"]), len);
        assert_eq!(out, unhex(&x["exported_value"]));
    }
}

#[test]
fn a6_keys_through_the_export_suite() {
    let v = a6();
    let (sk, pk, enc, info, ss) = (
        unhex(&v["skRm"]),
        unhex(&v["pkRm"]),
        unhex(&v["enc"]),
        unhex(&v["info"]),
        unhex(&v["shared_secret"]),
    );
    assert!(
        info.iter().all(|b| (0x20..=0x7e).contains(b)),
        "info is a valid purpose"
    );
    assert_eq!(HPKE_EXPORT_ONLY_AEAD_ID, 0xffff);
    let expected = hpke_oracle::rfc9180_export(&ss, &info, 0xffff, &exporter_context(&info), 32);
    let encapsulation = [&EXPORT_SUITE_ID.to_be_bytes()[..], &enc].concat();
    let got = pqc::kem_decapsulate_export(&sk, &info, &encapsulation, 32).unwrap();
    assert_eq!(&got[..], &expected[..]);

    let ikm_e: [u8; 80] = unhex(&v["ikmE"]).try_into().unwrap();
    let (frame, secret) =
        pqc::hazmat::kem_encapsulate_export_with_encap_seed(&pk, &info, 32, &ikm_e).unwrap();
    assert_eq!(frame, encapsulation);
    assert_eq!(&secret[..], &expected[..]);
    // Different from what the AES-256-GCM context of the same encapsulation exports
    // with the same exporter context (domain separation through the AEAD id).
    let seal_ctx = hpke_oracle::rfc9180_export(&ss, &info, 0x0002, &exporter_context(&info), 32);
    assert_ne!(seal_ctx, expected);
}

#[test]
fn round_trip_every_length() {
    let (seed, pk) = pqc::kem_generate().unwrap();
    for len in [16, 17, 32, 63, 64] {
        let (frame, secret) = pqc::kem_encapsulate_export(&pk, P, len).unwrap();
        assert_eq!(frame.len(), EXPORT_ENCAPSULATION_LEN);
        assert_eq!(&frame[..2], &[0x00, 0x04]);
        assert_eq!(secret.len(), len);
        let got = pqc::kem_decapsulate_export(seed.as_bytes(), P, &frame, len).unwrap();
        assert_eq!(got, secret);
        // Fresh randomness: a second encapsulation gives another secret.
        let (frame2, secret2) = pqc::kem_encapsulate_export(&pk, P, len).unwrap();
        assert_ne!((frame2, secret2), (frame.clone(), secret));
    }
}

#[test]
fn implicit_rejection_and_binding() {
    let (seed, pk) = pqc::kem_generate().unwrap();
    let (frame, secret) = pqc::kem_encapsulate_export(&pk, P, 32).unwrap();
    let s = seed.as_bytes();
    // Another purpose, another length or a tampered enc give an unrelated secret, no error.
    let other = pqc::kem_decapsulate_export(s, b"pqc/export-test/v2", &frame, 32).unwrap();
    assert_ne!(other, secret);
    let longer = pqc::kem_decapsulate_export(s, P, &frame, 33).unwrap();
    assert_ne!(
        &longer[..32],
        &secret[..],
        "the length is bound by the exporter"
    );
    for i in [2, 2 + 1567] {
        let mut bad = frame.clone();
        bad[i] ^= 1;
        let got = pqc::kem_decapsulate_export(s, P, &bad, 32).unwrap();
        assert_ne!(got, secret, "flipped ML-KEM byte {i}");
    }
    let (other_seed, _) = pqc::kem_generate().unwrap();
    let got = pqc::kem_decapsulate_export(other_seed.as_bytes(), P, &frame, 32).unwrap();
    assert_ne!(got, secret);
}

#[test]
fn frames_are_not_interchangeable_with_seal() {
    let (seed, pk) = pqc::kem_generate().unwrap();
    let s = seed.as_bytes();
    let (frame, _) = pqc::kem_encapsulate_export(&pk, P, 32).unwrap();
    let mut as_sealed = frame.clone();
    as_sealed.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        pqc::open(s, P, b"", &as_sealed),
        Err(Error::UnsupportedSuite)
    );
    let sealed = pqc::seal(&pk, P, b"", b"").unwrap();
    assert_eq!(
        pqc::kem_decapsulate_export(s, P, &sealed[..EXPORT_ENCAPSULATION_LEN], 32),
        Err(Error::UnsupportedSuite)
    );
}

#[test]
fn errors_and_precedence() {
    let (seed, pk) = pqc::kem_generate().unwrap();
    let s = seed.as_bytes();
    let (frame, _) = pqc::kem_encapsulate_export(&pk, P, 32).unwrap();
    let enc_err = |pk: &[u8], p: &[u8], len| pqc::kem_encapsulate_export(pk, p, len).unwrap_err();
    assert_eq!(enc_err(&pk, b"", 32), Error::InvalidPurpose);
    for len in [0, 15, 65, 8160] {
        assert_eq!(enc_err(&pk, P, len), Error::InvalidLength, "{len}");
    }
    assert_eq!(enc_err(&pk[..1664], P, 32), Error::InvalidKey);
    let mut low = pk.clone();
    low[1568 + 1..].fill(0);
    assert_eq!(enc_err(&low, P, 32), Error::InvalidKey);
    assert_eq!(enc_err(b"", b"", 0), Error::InvalidPurpose);
    assert_eq!(enc_err(b"", P, 0), Error::InvalidLength);

    let dec = |s: &[u8], p: &[u8], f: &[u8], len| pqc::kem_decapsulate_export(s, p, f, len);
    assert_eq!(dec(s, b"", &frame, 32), Err(Error::InvalidPurpose));
    assert_eq!(dec(s, P, &frame, 15), Err(Error::InvalidLength));
    assert_eq!(dec(&s[..31], P, &frame, 32), Err(Error::InvalidKey));
    assert_eq!(dec(&s[..31], P, &frame, 65), Err(Error::InvalidLength));
    assert_eq!(dec(s, P, b"", 32), Err(Error::Malformed));
    assert_eq!(dec(s, P, &frame[..1], 32), Err(Error::Malformed));
    assert_eq!(dec(s, P, &[0x00, 0x03], 32), Err(Error::UnsupportedSuite));
    assert_eq!(dec(s, P, &[0x00, 0x05], 32), Err(Error::UnsupportedSuite));
    assert_eq!(dec(s, P, &frame[..1666], 32), Err(Error::Malformed));
    let long = [frame.as_slice(), &[0]].concat();
    assert_eq!(dec(s, P, &long, 32), Err(Error::Malformed));
    // A P-384 part of enc that is not a curve point: refused, as in open.
    let mut off_curve = frame.clone();
    off_curve[2 + 1665 - 1] ^= 1;
    assert_eq!(dec(s, P, &off_curve, 32), Err(Error::OpenFailed));
    let mut zero = frame.clone();
    zero[2 + 1568 + 1..].fill(0);
    assert_eq!(dec(s, P, &zero, 32), Err(Error::OpenFailed));
}
