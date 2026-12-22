/**
 * Suite ids and sizes of the built suites (docs/functional-design.md §4). Security level 5
 * by default (decision D12): MLKEM1024-P384 for seal and export, ML-DSA-87 + ECDSA P-521 for
 * signatures (decision PQC-AF-31).
 *
 * `registry/suites.json` at the repository root is the machine-readable source; the test
 * `test/constants.test.ts` checks every value here against it.
 */

/** Length of the big-endian suite id that starts every sealed message and signature. */
export const SUITE_ID_LENGTH = 2;

/** Suite `0x0002`: HPKE base, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM. */
export const SEAL_SUITE_ID = 0x0002;
/** Suite `0x0104`: composite ML-DSA-87 + ECDSA P-521, SHA-512 (RFC 10073, `id-MLDSA87-ECDSA-P521-SHA512`). */
export const SIG_SUITE_ID = 0x0104;

/** Suite `0x0004`: shared-secret export, HPKE base, MLKEM1024-P384 / HKDF-SHA384 / export-only AEAD. */
export const EXPORT_SUITE_ID = 0x0004;

/** Retired suite ids (the level-3 suites and the P-384 signature suite `0x0103`): refused with `UnsupportedSuite`. */
export const RETIRED_SUITE_IDS: readonly number[] = Object.freeze([0x0001, 0x0003, 0x0101, 0x0103]);

/** HPKE KEM id of MLKEM1024-P384 (ML-KEM-1024 + P-384). */
export const HPKE_KEM_ID = 0x0051;
/** HPKE KDF id of HKDF-SHA384. */
export const HPKE_KDF_ID = 0x0002;
/** HPKE AEAD id of AES-256-GCM. */
export const HPKE_AEAD_ID = 0x0002;

/** Seal private seed length. */
export const SEAL_PRIVATE_KEY_LENGTH = 32;
/** Seal public key length (ML-KEM-1024 1568 || uncompressed P-384 point 97). */
export const SEAL_PUBLIC_KEY_LENGTH = 1665;
/** MLKEM1024-P384 ciphertext (`enc`) length (ML-KEM-1024 1568 || P-384 point 97). */
export const SEAL_ENC_LENGTH = 1665;
/** AES-256-GCM tag length. */
export const SEAL_TAG_LENGTH = 16;
/** Bytes a sealed message adds to its plaintext (suite id + enc + tag). */
export const SEAL_OVERHEAD = 1683;

/** HPKE AEAD id "export-only" (RFC 9180 §7.3), used by suite `0x0004`. */
export const HPKE_EXPORT_ONLY_AEAD_ID = 0xffff;
/** Length of an export encapsulation: suite id (2) + MLKEM1024-P384 enc (1665). */
export const EXPORT_ENCAPSULATION_LENGTH = 1667;
/** Shortest secret the export operations derive. */
export const EXPORT_MIN_LENGTH = 16;
/** Longest secret the export operations derive. */
export const EXPORT_MAX_LENGTH = 64;

/** Signature private key length (ML-DSA-87 seed 32 || ECPrivateKey DER 82). */
export const SIG_PRIVATE_KEY_LENGTH = 114;
/** Signature public key length (ML-DSA-87 2592 || uncompressed P-521 point 133). */
export const SIG_PUBLIC_KEY_LENGTH = 2725;
/** ML-DSA-87 signature length. */
export const MLDSA87_SIGNATURE_LENGTH = 4627;
/** Shortest DER ECDSA P-521 signature the parser accepts. */
export const ECDSA_SIGNATURE_MIN_LENGTH = 8;
/** Longest DER ECDSA P-521 signature (two 66-byte integers, SEQUENCE length in long form). */
export const ECDSA_SIGNATURE_MAX_LENGTH = 139;
/** Shortest composite signature on the wire, including the suite id. */
export const SIG_SIGNATURE_MIN_LENGTH = 4637;
/** Longest composite signature on the wire, including the suite id. */
export const SIG_SIGNATURE_MAX_LENGTH = 4768;

/** Key id length (SHA-256 of the raw public key). */
export const KEY_ID_LENGTH = 32;

/** Maximum purpose length in bytes (FD §5); the minimum is 1. */
export const PURPOSE_MAX_LENGTH = 255;
