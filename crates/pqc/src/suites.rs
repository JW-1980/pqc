//! Suite ids and sizes of the built suites (FD §4). `registry/suites.json` is the
//! machine-readable source; a test checks these constants against it.

/// Suite `0x0001`: HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305.
pub const SEAL_SUITE_ID: u16 = 0x0001;
/// Suite `0x0101`: composite ML-DSA-65 + Ed25519, SHA-512 (RFC 10073).
pub const SIG_SUITE_ID: u16 = 0x0101;

/// Suite `0x0003`: shared-secret export, HPKE base, X-Wing / HKDF-SHA256 / export-only.
pub const EXPORT_SUITE_ID: u16 = 0x0003;

/// HPKE KEM id of X-Wing (MLKEM768-X25519).
pub const HPKE_KEM_ID: u16 = 0x647a;
/// HPKE KDF id of HKDF-SHA256.
pub const HPKE_KDF_ID: u16 = 0x0001;
/// HPKE AEAD id of ChaCha20-Poly1305.
pub const HPKE_AEAD_ID: u16 = 0x0003;

/// HPKE AEAD id "export-only" (RFC 9180 §7.3), used by suite `0x0003`.
pub const HPKE_EXPORT_ONLY_AEAD_ID: u16 = 0xffff;

/// Length of the suite id prefix.
pub const SUITE_ID_LEN: usize = 2;

/// Seal private seed length.
pub const SEAL_PRIVATE_KEY_LEN: usize = 32;
/// Seal public key length (ML-KEM-768 encapsulation key 1184 || X25519 public key 32).
pub const SEAL_PUBLIC_KEY_LEN: usize = 1216;
/// X-Wing ciphertext (`enc`) length.
pub const SEAL_ENC_LEN: usize = 1120;
/// ChaCha20-Poly1305 tag length.
pub const SEAL_TAG_LEN: usize = 16;
/// Bytes a sealed message adds to its plaintext: suite id + enc + tag.
pub const SEAL_OVERHEAD: usize = SUITE_ID_LEN + SEAL_ENC_LEN + SEAL_TAG_LEN;

/// Length of an export encapsulation: suite id + X-Wing `enc`.
pub const EXPORT_ENCAPSULATION_LEN: usize = SUITE_ID_LEN + SEAL_ENC_LEN;
/// Shortest secret the export operations derive.
pub const EXPORT_MIN_LEN: usize = 16;
/// Longest secret the export operations derive.
pub const EXPORT_MAX_LEN: usize = 64;

/// Signature private key length (ML-DSA-65 seed 32 || Ed25519 seed 32).
pub const SIG_PRIVATE_KEY_LEN: usize = 64;
/// Signature public key length (ML-DSA-65 public key 1952 || Ed25519 public key 32).
pub const SIG_PUBLIC_KEY_LEN: usize = 1984;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Ed25519 signature length.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Composite signature length on the wire, including the suite id.
pub const SIG_SIGNATURE_LEN: usize = SUITE_ID_LEN + MLDSA65_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

/// RFC 10073 §2.2 prefix.
pub const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 §6 label of `id-MLDSA65-Ed25519-SHA512`; also the ML-DSA context.
pub const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
