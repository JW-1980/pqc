<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

use Exception;
use Jw1980\Pqc\Internal\PublicKeyCheck;
use Jw1980\Pqc\Internal\Purpose;
use Jw1980\Pqc\Internal\Sealer;
use Jw1980\Pqc\Internal\XWing\CompatKem;
use Jw1980\Pqc\Internal\XWing\Kem;
use Jw1980\Pqc\Internal\XWing\NativeKem;
use ParagonIE\PQCrypto\Compat;

/**
 * Public operations of the pqc library (functional design §3, D6): seal to a recipient's
 * public key, verify a composite signature, and compute a key id.
 *
 * There is deliberately no open, no sign and no key generation: long-term post-quantum
 * private keys are never used in PHP. Every method throws {@see PqcException} on failure;
 * there is no boolean result that a caller could forget to check.
 */
final class Pqc
{
    /** Suite id of sealed messages: HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305. */
    public const SEAL_SUITE_ID = 0x0001;
    /** Suite id of signatures: composite ML-DSA-65 + Ed25519, SHA-512 (RFC 10073). */
    public const SIG_SUITE_ID = 0x0101;
    public const SEAL_PUBLIC_KEY_LENGTH = 1216;
    /** Bytes a sealed message adds to its plaintext: suite id (2) + enc (1120) + tag (16). */
    public const SEAL_OVERHEAD = 1138;
    public const SIG_PUBLIC_KEY_LENGTH = 1984;
    public const SIG_SIGNATURE_LENGTH = 3375;
    public const KEY_ID_LENGTH = 32;
    /** Suite id of export encapsulations: HPKE base exporter, X-Wing / HKDF-SHA256 / export-only. */
    public const EXPORT_SUITE_ID = 0x0003;
    public const EXPORT_ENCAPSULATION_LENGTH = 1122;
    public const EXPORT_MIN_LENGTH = 16;
    public const EXPORT_MAX_LENGTH = 64;

    private const SIG_SUITE_BYTES = "\x01\x01";
    private const MLDSA65_PUBLIC_KEY_LENGTH = 1952;
    private const MLDSA65_SIGNATURE_LENGTH = 3309;
    /** RFC 10073 §2.2 prefix. */
    private const COMPOSITE_PREFIX = 'CompositeAlgorithmSignatures2025';
    /** RFC 10073 label of id-MLDSA65-Ed25519-SHA512; also the ML-DSA (FIPS 204) context. */
    private const COMPOSITE_LABEL = 'COMPSIG-MLDSA65-Ed25519-SHA512';

    private static ?Kem $kem = null;

    private function __construct() {}

    /**
     * Seals `$plaintext` to `$publicKey` (1216 bytes) for `$purpose`, authenticating `$aad`.
     *
     * Output: 00 01 || enc (1120) || ciphertext (strlen($plaintext) + 16). Randomised: two
     * seals of the same input differ. Only the holder of the matching private seed can open
     * it, with the same purpose and aad (Rust core or WebAssembly package).
     *
     * @throws PqcException InvalidPurpose, InvalidKey or RandomnessUnavailable
     */
    public static function seal(string $publicKey, string $purpose, string $aad, string $plaintext): string
    {
        return Sealer::seal(self::kem(), $publicKey, $purpose, $aad, $plaintext);
    }

    /**
     * Verifies a composite ML-DSA-65 + Ed25519 signature (RFC 10073, ctx = purpose).
     * Returns only if both halves verify; otherwise throws.
     *
     * @throws PqcException InvalidPurpose, InvalidKey, Malformed, UnsupportedSuite or VerifyFailed
     */
    public static function verify(string $publicKey, string $purpose, string $message, string $signature): void
    {
        // Check order as in the Rust core (crates/pqc/src/sig.rs).
        $ctxLength = Purpose::check($purpose);
        if (\strlen($publicKey) !== self::SIG_PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }
        if (\strlen($signature) < 2) {
            throw new PqcException(PqcError::Malformed);
        }
        if (\substr($signature, 0, 2) !== self::SIG_SUITE_BYTES) {
            throw new PqcException(PqcError::UnsupportedSuite);
        }
        if (\strlen($signature) !== self::SIG_SIGNATURE_LENGTH) {
            throw new PqcException(PqcError::Malformed);
        }

        // M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)    (RFC 10073 §3.2)
        $mPrime = self::COMPOSITE_PREFIX . self::COMPOSITE_LABEL . $ctxLength . $purpose
            . \hash('sha512', $message, true);
        $mldsaPublicKey = \substr($publicKey, 0, self::MLDSA65_PUBLIC_KEY_LENGTH);
        $edPublicKey = \substr($publicKey, self::MLDSA65_PUBLIC_KEY_LENGTH);
        $mldsaSignature = \substr($signature, 2, self::MLDSA65_SIGNATURE_LENGTH);
        $edSignature = \substr($signature, 2 + self::MLDSA65_SIGNATURE_LENGTH);

        // Both halves must verify. The cheap Ed25519 check runs first so that a forged
        // signature costs little; the outcome is the same as the core's order, because any
        // failing half gives VerifyFailed.
        if (!self::ed25519Verify($edPublicKey, $mPrime, $edSignature)
            || !self::mldsa65Verify($mldsaPublicKey, $mPrime, $mldsaSignature)) {
            throw new PqcException(PqcError::VerifyFailed);
        }
    }

    /**
     * Key id: SHA-256 of the raw public key bytes (32 bytes, binary). Accepts a seal public
     * key (1216 bytes) or a signature public key (1984 bytes); the content is not checked.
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
     * Checks a seal public key (1216 bytes: ML-KEM-768 encapsulation key || X25519) without
     * using it: exactly the checks `seal` runs. Returns only if the key is valid.
     *
     * @throws PqcException InvalidKey
     */
    public static function checkKemPublicKey(string $publicKey): void
    {
        PublicKeyCheck::kem($publicKey);
    }

    /**
     * Checks a signature public key (1984 bytes: ML-DSA-65 || Ed25519) without using it: its
     * length, and an Ed25519 part that is a point of the prime-order subgroup.
     *
     * @throws PqcException InvalidKey
     */
    public static function checkSigPublicKey(string $publicKey): void
    {
        PublicKeyCheck::sig($publicKey);
    }

    /**
     * Establishes a fresh shared secret of `$length` bytes (16 to 64) with the holder of
     * `$publicKey`, for `$purpose` (suite 0x0003, the RFC 9180 exporter). Send
     * `encapsulation` (1122 bytes) to the recipient; keep `secret`. No sender authentication.
     *
     * @return array{encapsulation: string, secret: string}
     *
     * @throws PqcException InvalidPurpose, InvalidLength, InvalidKey or RandomnessUnavailable
     */
    public static function kemEncapsulateExport(string $publicKey, string $purpose, int $length): array
    {
        return Sealer::encapsulateExport(self::kem(), $publicKey, $purpose, $length);
    }

    /**
     * Name of the X-Wing backend in use: `native` (ext-sodium `sodium_crypto_kem_enc`) or
     * `pqcrypto_compat`. For diagnostics; the bytes on the wire are the same.
     */
    public static function sealBackend(): string
    {
        return self::kem() instanceof NativeKem ? 'native' : 'pqcrypto_compat';
    }

    private static function kem(): Kem
    {
        return self::$kem ??= NativeKem::available() ? new NativeKem() : new CompatKem();
    }

    /**
     * Strict Ed25519 (libsodium): rejects small-order or non-canonical public keys and R, and
     * a non-canonical S. A key that is not a point gives false, not an exception.
     */
    private static function ed25519Verify(string $publicKey, string $message, string $signature): bool
    {
        try {
            return \sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (\SodiumException) {
            return false;
        }
    }

    /** Pure ML-DSA-65 (FIPS 204 Algorithm 3) with the composite label as context. */
    private static function mldsa65Verify(string $publicKey, string $message, string $signature): bool
    {
        try {
            return Compat::mldsa65_verify($publicKey, $signature, $message, self::COMPOSITE_LABEL);
        } catch (Exception) {
            // A signature that does not decode (for example malformed hints) is invalid
            // (RFC 10073 §3.3 step 2), as in the core.
            return false;
        }
    }
}
