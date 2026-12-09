/**
 * Suite ids and sizes of the built suites (docs/functional-design.md §4).
 *
 * `registry/suites.json` at the repository root is the machine-readable source; the test
 * `test/constants.test.ts` checks every value here against it.
 */

/** Length of the big-endian suite id that starts every sealed message and signature. */
export const SUITE_ID_LENGTH = 2;

/** Suite `0x0001`: HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305. */
export const SEAL_SUITE_ID = 0x0001;
/** Suite `0x0101`: composite ML-DSA-65 + Ed25519, SHA-512 (RFC 10073). */
export const SIG_SUITE_ID = 0x0101;

/** Suite `0x0003`: shared-secret export, HPKE base, X-Wing / HKDF-SHA256 / export-only AEAD. */
export const EXPORT_SUITE_ID = 0x0003;

/** HPKE KEM id of X-Wing (ML-KEM-768 + X25519). */
export const HPKE_KEM_ID = 0x647a;
/** HPKE KDF id of HKDF-SHA256. */
export const HPKE_KDF_ID = 0x0001;
/** HPKE AEAD id of ChaCha20-Poly1305. */
export const HPKE_AEAD_ID = 0x0003;

/** Seal private seed length. */
export const SEAL_PRIVATE_KEY_LENGTH = 32;
/** Seal public key length (ML-KEM-768 1184 || X25519 32). */
export const SEAL_PUBLIC_KEY_LENGTH = 1216;
/** X-Wing ciphertext (`enc`) length. */
export const SEAL_ENC_LENGTH = 1120;
/** ChaCha20-Poly1305 tag length. */
export const SEAL_TAG_LENGTH = 16;
/** Bytes a sealed message adds to its plaintext (suite id + enc + tag). */
export const SEAL_OVERHEAD = 1138;

/** HPKE AEAD id "export-only" (RFC 9180 §7.3), used by suite `0x0003`. */
export const HPKE_EXPORT_ONLY_AEAD_ID = 0xffff;
/** Length of an export encapsulation: suite id (2) + X-Wing enc (1120). */
export const EXPORT_ENCAPSULATION_LENGTH = 1122;
/** Shortest secret the export operations derive. */
export const EXPORT_MIN_LENGTH = 16;
/** Longest secret the export operations derive. */
export const EXPORT_MAX_LENGTH = 64;

/** Signature private key length (ML-DSA-65 seed 32 || Ed25519 seed 32). */
export const SIG_PRIVATE_KEY_LENGTH = 64;
/** Signature public key length (ML-DSA-65 1952 || Ed25519 32). */
export const SIG_PUBLIC_KEY_LENGTH = 1984;
/** ML-DSA-65 signature length. */
export const MLDSA65_SIGNATURE_LENGTH = 3309;
/** Ed25519 signature length. */
export const ED25519_SIGNATURE_LENGTH = 64;
/** Composite signature length on the wire, including the suite id. */
export const SIG_SIGNATURE_LENGTH = 3375;

/** Key id length (SHA-256 of the raw public key). */
export const KEY_ID_LENGTH = 32;

/** Maximum purpose length in bytes (FD §5); the minimum is 1. */
export const PURPOSE_MAX_LENGTH = 255;
