//! Suite ids and sizes of the built suites (FD §4). `registry/suites.json` is the
//! machine-readable source; a test checks these constants against it.
//!
//! All built suites are security level 5 (decision D12): ML-KEM-1024 / ML-DSA-87 combined with
//! NIST P-384 (seal, export) or NIST P-521 (signatures, decision PQC-AF-31). The suites `0x0001`,
//! `0x0003`, `0x0101` (level 3) and `0x0103` (ML-DSA-87 + ECDSA P-384, replaced by `0x0104`) are
//! retired: their ids stay reserved forever and every operation on them returns
//! [`crate::Error::UnsupportedSuite`].

/// Suite `0x0002`: HPKE base, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM.
pub const SEAL_SUITE_ID: u16 = 0x0002;
/// Suite `0x0104`: composite ML-DSA-87 + ECDSA P-521, SHA-512 (RFC 10073,
/// `id-MLDSA87-ECDSA-P521-SHA512`).
pub const SIG_SUITE_ID: u16 = 0x0104;
/// Suite `0x0004`: shared-secret export, HPKE base, MLKEM1024-P384 / HKDF-SHA384 / export-only.
pub const EXPORT_SUITE_ID: u16 = 0x0004;

/// Retired suite ids (level 3, and the P-384 signature suite). Reserved; never reassigned;
/// refused with `UnsupportedSuite`.
pub const RETIRED_SUITE_IDS: [u16; 4] = [0x0001, 0x0003, 0x0101, 0x0103];

/// HPKE KEM id of MLKEM1024-P384 (draft-ietf-hpke-pq).
pub const HPKE_KEM_ID: u16 = 0x0051;
/// HPKE KDF id of HKDF-SHA384.
pub const HPKE_KDF_ID: u16 = 0x0002;
/// HPKE AEAD id of AES-256-GCM.
pub const HPKE_AEAD_ID: u16 = 0x0002;

/// HPKE AEAD id "export-only" (RFC 9180 §7.3), used by suite `0x0004`.
pub const HPKE_EXPORT_ONLY_AEAD_ID: u16 = 0xffff;

/// Length of the suite id prefix.
pub const SUITE_ID_LEN: usize = 2;

/// Seal private seed length.
pub const SEAL_PRIVATE_KEY_LEN: usize = 32;
/// Seal public key length (ML-KEM-1024 encapsulation key 1568 || P-384 uncompressed point 97).
pub const SEAL_PUBLIC_KEY_LEN: usize = 1665;
/// MLKEM1024-P384 ciphertext (`enc`) length (ML-KEM-1024 ciphertext 1568 || P-384 point 97).
pub const SEAL_ENC_LEN: usize = 1665;
/// AES-256-GCM tag length.
pub const SEAL_TAG_LEN: usize = 16;
/// Bytes a sealed message adds to its plaintext: suite id + enc + tag.
pub const SEAL_OVERHEAD: usize = SUITE_ID_LEN + SEAL_ENC_LEN + SEAL_TAG_LEN;

/// Length of an export encapsulation: suite id + MLKEM1024-P384 `enc`.
pub const EXPORT_ENCAPSULATION_LEN: usize = SUITE_ID_LEN + SEAL_ENC_LEN;
/// Shortest secret the export operations derive.
pub const EXPORT_MIN_LEN: usize = 16;
/// Longest secret the export operations derive.
pub const EXPORT_MAX_LEN: usize = 64;

/// Length of an uncompressed SEC1 P-521 point (`0x04 || x (66) || y (66)`).
pub const P521_POINT_LEN: usize = 133;
/// Length of a P-521 scalar or field element.
pub const P521_SCALAR_LEN: usize = 66;

/// Length of the RFC 5915 `ECPrivateKey` DER of the composite private key (RFC 10073 §4.1:
/// version 1, 66-byte privateKey, `namedCurve secp521r1` parameters, no publicKey).
pub const ECDSA_PRIVATE_KEY_DER_LEN: usize = 82;
/// Signature private key length (ML-DSA-87 seed 32 || ECPrivateKey DER 82).
pub const SIG_PRIVATE_KEY_LEN: usize = 32 + ECDSA_PRIVATE_KEY_DER_LEN;
/// ML-DSA-87 public key length.
pub const MLDSA87_PUBLIC_KEY_LEN: usize = 2592;
/// Signature public key length (ML-DSA-87 public key 2592 || P-521 uncompressed point 133).
pub const SIG_PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_KEY_LEN + P521_POINT_LEN;
/// ML-DSA-87 signature length.
pub const MLDSA87_SIGNATURE_LEN: usize = 4627;
/// Shortest DER `Ecdsa-Sig-Value` (`r` and `s` one byte each).
pub const ECDSA_SIGNATURE_MIN_LEN: usize = 8;
/// Longest DER `Ecdsa-Sig-Value` for P-521: `r` and `s` at most 66 bytes each (the top byte
/// of a 521-bit value is 0 or 1, so no leading zero is ever needed), 2 + 66 per INTEGER, and a
/// SEQUENCE header of three bytes (`30 81 88`, the length is above 127).
pub const ECDSA_SIGNATURE_MAX_LEN: usize = 139;
/// Shortest composite signature on the wire, including the suite id.
pub const SIG_SIGNATURE_MIN_LEN: usize =
    SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + ECDSA_SIGNATURE_MIN_LEN;
/// Longest composite signature on the wire, including the suite id.
pub const SIG_SIGNATURE_MAX_LEN: usize =
    SUITE_ID_LEN + MLDSA87_SIGNATURE_LEN + ECDSA_SIGNATURE_MAX_LEN;

/// RFC 10073 §3.2 prefix.
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 §6 label of `id-MLDSA87-ECDSA-P521-SHA512`; also the ML-DSA context.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P521-SHA512";
