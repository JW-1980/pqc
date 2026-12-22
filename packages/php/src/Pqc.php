<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

use Jw1980\Pqc\Internal\EcdsaP521;
use Jw1980\Pqc\Internal\Environment;
use Jw1980\Pqc\Internal\PublicKeyCheck;
use Jw1980\Pqc\Internal\Purpose;
use Jw1980\Pqc\Internal\Sealer;
use ParagonIE\PQCrypto\Compat;

/**
 * Public operations of the pqc library (functional design §3, D6): seal to a recipient's
 * public key, verify a composite signature, establish an exported shared secret, compute a
 * key id and check public keys. Security level 5 (decision D12).
 *
 * There is deliberately no open, no sign and no key generation: long-term post-quantum
 * private keys are never used in PHP. Every method throws {@see PqcException} on failure;
 * there is no boolean result that a caller could forget to check.
 *
 * Limitation: the post-quantum halves (ML-KEM-1024 encapsulation, ML-DSA-87 verification)
 * run in paragonie/pqcrypto_compat 0.4.0, pure PHP that has not been audited and is not
 * claimed to be constant time. The classical halves (P-384 ECDH, P-521 ECDSA, AES-256-GCM,
 * SHA-2/SHA-3) run in OpenSSL and PHP's hash extension. See README.md and docs/security.md.
 */
final class Pqc
{
    /** Suite id of sealed messages: HPKE base, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM. */
    public const SEAL_SUITE_ID = 0x0002;
    /** Suite id of signatures: composite ML-DSA-87 + ECDSA P-521, SHA-512 (RFC 10073). */
    public const SIG_SUITE_ID = 0x0104;
    /** Suite id of export encapsulations: HPKE base exporter, MLKEM1024-P384 / HKDF-SHA384 / export-only. */
    public const EXPORT_SUITE_ID = 0x0004;
    /** Retired suite ids (the former level-3 suites): refused with UnsupportedSuite. */
    public const RETIRED_SUITE_IDS = [0x0001, 0x0003, 0x0101, 0x0103];
    public const SEAL_PUBLIC_KEY_LENGTH = 1665;
    /** Bytes a sealed message adds to its plaintext: suite id (2) + enc (1665) + tag (16). */
    public const SEAL_OVERHEAD = 1683;
    public const SIG_PUBLIC_KEY_LENGTH = 2725;
    public const SIG_SIGNATURE_MIN_LENGTH = 4637;
    public const SIG_SIGNATURE_MAX_LENGTH = 4768;
    public const KEY_ID_LENGTH = 32;
    public const EXPORT_ENCAPSULATION_LENGTH = 1667;
    public const EXPORT_MIN_LENGTH = 16;
    public const EXPORT_MAX_LENGTH = 64;

    private const SIG_SUITE_BYTES = "\x01\x04";
    private const MLDSA87_PUBLIC_KEY_LENGTH = 2592;
    private const MLDSA87_SIGNATURE_LENGTH = 4627;
    /** RFC 10073 §2.2 prefix. */
    private const COMPOSITE_PREFIX = 'CompositeAlgorithmSignatures2025';
    /** RFC 10073 label of id-MLDSA87-ECDSA-P521-SHA512; also the ML-DSA (FIPS 204) context. */
    private const COMPOSITE_LABEL = 'COMPSIG-MLDSA87-ECDSA-P521-SHA512';

    private function __construct() {}

    /**
     * Seals `$plaintext` to `$publicKey` (1665 bytes) for `$purpose`, authenticating `$aad`.
     *
     * Output: 00 02 || enc (1665) || ciphertext (strlen($plaintext) + 16). Randomised: two
     * seals of the same input differ. Only the holder of the matching private seed can open
     * it, with the same purpose and aad (Rust core or WebAssembly package).
     *
     * @throws PqcException InvalidPurpose, InvalidKey or RandomnessUnavailable
     */
    public static function seal(
        string $publicKey,
        string $purpose,
        #[\SensitiveParameter]
        string $aad,
        #[\SensitiveParameter]
        string $plaintext,
    ): string {
        return Sealer::seal($publicKey, $purpose, $aad, $plaintext);
    }

    /**
     * Verifies a composite ML-DSA-87 + ECDSA P-521 signature (RFC 10073, ctx = purpose).
     * Returns only if both halves verify; otherwise throws. The ECDSA half must be strict DER
     * (high S is accepted); the P-521 public key must be an uncompressed point on the curve.
     *
     * @throws PqcException InvalidPurpose, InvalidKey, Malformed, UnsupportedSuite or VerifyFailed
     */
    public static function verify(
        string $publicKey,
        string $purpose,
        #[\SensitiveParameter]
        string $message,
        string $signature,
    ): void {
        Environment::require();
        // Check order as in the Rust core (crates/pqc/src/sig.rs).
        $ctxLength = Purpose::check($purpose);
        if (\strlen($publicKey) !== self::SIG_PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }
        $length = \strlen($signature);
        if ($length < 2) {
            throw new PqcException(PqcError::Malformed);
        }
        if (\substr($signature, 0, 2) !== self::SIG_SUITE_BYTES) {
            throw new PqcException(PqcError::UnsupportedSuite);
        }
        if ($length < self::SIG_SIGNATURE_MIN_LENGTH || $length > self::SIG_SIGNATURE_MAX_LENGTH) {
            throw new PqcException(PqcError::Malformed);
        }

        // M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)    (RFC 10073 §3.2)
        $mPrime = self::COMPOSITE_PREFIX . self::COMPOSITE_LABEL . $ctxLength . $purpose
            . \hash('sha512', $message, true);
        $mldsaPublicKey = \substr($publicKey, 0, self::MLDSA87_PUBLIC_KEY_LENGTH);
        $ecPublicKey = \substr($publicKey, self::MLDSA87_PUBLIC_KEY_LENGTH);
        $mldsaSignature = \substr($signature, 2, self::MLDSA87_SIGNATURE_LENGTH);
        $ecSignature = \substr($signature, 2 + self::MLDSA87_SIGNATURE_LENGTH);

        // Both halves must verify. The cheap ECDSA check runs first so that a forged signature
        // costs little; the outcome is the same as the core's order, because any failing half
        // gives VerifyFailed.
        if (!EcdsaP521::verify($ecPublicKey, $mPrime, $ecSignature)
            || !self::mldsa87Verify($mldsaPublicKey, $mPrime, $mldsaSignature)) {
            throw new PqcException(PqcError::VerifyFailed);
        }
    }

    /**
     * Key id: SHA-256 of the raw public key bytes (32 bytes, binary). Accepts a seal public
     * key (1665 bytes) or a signature public key (2725 bytes); the content is not checked.
     *
     * @throws PqcException InvalidKey for any other length
     */
    public static function keyId(string $publicKey): string
    {
        $length = \strlen($publicKey);
        if ($length !== self::SEAL_PUBLIC_KEY_LENGTH && $length !== self::SIG_PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }

        return \hash('sha256', $publicKey, true);
    }

    /**
     * Checks a seal public key (1665 bytes: ML-KEM-1024 encapsulation key || uncompressed P-384
     * point) without using it: exactly the checks `seal` runs. Returns only if it is valid.
     *
     * @throws PqcException InvalidKey
     */
    public static function checkKemPublicKey(string $publicKey): void
    {
        Environment::require();
        PublicKeyCheck::kem($publicKey);
    }

    /**
     * Checks a signature public key (2725 bytes: ML-DSA-87 || uncompressed P-521 point)
     * without using it: its length, and a P-521 part that is a point on the curve.
     *
     * @throws PqcException InvalidKey
     */
    public static function checkSigPublicKey(string $publicKey): void
    {
        Environment::require();
        PublicKeyCheck::sig($publicKey);
    }

    /**
     * Establishes a fresh shared secret of `$length` bytes (16 to 64) with the holder of
     * `$publicKey`, for `$purpose` (suite 0x0004, the RFC 9180 exporter). Send
     * `encapsulation` (1667 bytes) to the recipient; keep `secret`. No sender authentication.
     *
     * @return array{encapsulation: string, secret: string}
     *
     * @throws PqcException InvalidPurpose, InvalidLength, InvalidKey or RandomnessUnavailable
     */
    public static function kemEncapsulateExport(string $publicKey, string $purpose, int $length): array
    {
        return Sealer::encapsulateExport($publicKey, $purpose, $length);
    }

    /** Pure ML-DSA-87 (FIPS 204 Algorithm 3) with the composite label as context. */
    private static function mldsa87Verify(string $publicKey, string $message, string $signature): bool
    {
        try {
            return Compat::mldsa87_verify($publicKey, $signature, $message, self::COMPOSITE_LABEL);
        } catch (\Throwable) {
            // A signature that does not decode (for example malformed hints) is invalid
            // (RFC 10073 §3.3 step 2), as in the core. \Throwable, not Exception: an \Error
            // from the pure-PHP verifier on hostile input must not escape as anything but
            // VerifyFailed (review L5-12).
            return false;
        }
    }
}
