<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use SodiumException;

/**
 * Public-key validation without use (functional design §3, §6), the same rules as the Rust
 * core's `check_kem_public_key` and `check_sig_public_key`. Everything here is public data,
 * so the checks may branch.
 *
 * @internal
 */
final class PublicKeyCheck
{
    public const KEM_PUBLIC_KEY_LENGTH = 1216;
    public const SIG_PUBLIC_KEY_LENGTH = 1984;
    private const MLKEM_EK_LENGTH = 1184;
    /** 3 x 384 bytes of 12-bit coefficients of t-hat (FIPS 203 §7.2); the last 32 are rho. */
    private const MLKEM_T_LENGTH = 1152;
    private const Q = 3329;
    private const MLDSA65_PUBLIC_KEY_LENGTH = 1952;
    /** Fixed public probe scalar for the X25519 low-order test, as in the Rust core. */
    private const PROBE_SCALAR = "\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a"
        . "\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a\x5a";

    private function __construct() {}

    /**
     * Length 1216, the FIPS 203 §7.2 modulus check on the ML-KEM-768 part (every 12-bit
     * coefficient of t-hat below q = 3329), and an X25519 part that is not a low-order point.
     *
     * @throws PqcException InvalidKey
     */
    public static function kem(string $publicKey): void
    {
        if (\strlen($publicKey) !== self::KEM_PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }
        $t = \unpack('C*', \substr($publicKey, 0, self::MLKEM_T_LENGTH));
        \assert(\is_array($t));
        for ($i = 1; $i <= self::MLKEM_T_LENGTH; $i += 3) {
            $b0 = $t[$i];
            $b1 = $t[$i + 1];
            $b2 = $t[$i + 2];
            if (($b0 | (($b1 & 0x0F) << 8)) >= self::Q || (($b1 >> 4) | ($b2 << 4)) >= self::Q) {
                throw new PqcException(PqcError::InvalidKey);
            }
        }
        try {
            // libsodium throws on an all-zero result, i.e. for a low-order point.
            \sodium_crypto_scalarmult(self::PROBE_SCALAR, \substr($publicKey, self::MLKEM_EK_LENGTH));
        } catch (SodiumException $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        }
    }

    /**
     * Length 1984 (every 1952-byte string decodes as an ML-DSA-65 public key) and an Ed25519
     * part that decodes to a point that is not of small order and lies in the prime-order
     * subgroup. libsodium's `crypto_sign_ed25519_pk_to_curve25519` performs exactly these
     * three checks (`ge25519_has_small_order`, `ge25519_frombytes_negate_vartime`,
     * `ge25519_is_on_main_subgroup`). Non-canonical encodings (y >= p) decode to points with
     * y < 19, none of which is both of large order and in the subgroup, so they fail too.
     *
     * @throws PqcException InvalidKey
     */
    public static function sig(string $publicKey): void
    {
        if (\strlen($publicKey) !== self::SIG_PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }
        try {
            \sodium_crypto_sign_ed25519_pk_to_curve25519(\substr($publicKey, self::MLDSA65_PUBLIC_KEY_LENGTH));
        } catch (SodiumException $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        }
    }
}
