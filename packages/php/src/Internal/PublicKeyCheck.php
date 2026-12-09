<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;

/**
 * Public-key validation without use (functional design §3, §6), the same rules as the Rust
 * core's `check_kem_public_key` and `check_sig_public_key`. Everything here is public data,
 * so the checks may branch.
 *
 * @internal
 */
final class PublicKeyCheck
{
    public const KEM_PUBLIC_KEY_LENGTH = 1665;
    public const SIG_PUBLIC_KEY_LENGTH = 2689;
    /** 4 x 384 bytes of 12-bit coefficients of t-hat (FIPS 203 §7.2); then 32 bytes of rho. */
    private const MLKEM_T_LENGTH = 1536;
    private const Q = 3329;
    private const MLDSA87_PUBLIC_KEY_LENGTH = 2592;

    private function __construct() {}

    /**
     * Length 1665, the FIPS 203 §7.2 modulus check on the ML-KEM-1024 part (every 12-bit
     * coefficient of t-hat below q = 3329), and a P-384 part that is an uncompressed point on
     * the curve (tag 0x04, coordinates below p; see {@see P384::publicKey()}).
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
        if (P384::publicKey(\substr($publicKey, MlKem1024P384::MLKEM_EK_LENGTH)) === null) {
            throw new PqcException(PqcError::InvalidKey);
        }
    }

    /**
     * Length 2689 (every 2592-byte string decodes as an ML-DSA-87 public key) and a P-384 part
     * that is an uncompressed point on the curve.
     *
     * @throws PqcException InvalidKey
     */
    public static function sig(string $publicKey): void
    {
        if (\strlen($publicKey) !== self::SIG_PUBLIC_KEY_LENGTH
            || P384::publicKey(\substr($publicKey, self::MLDSA87_PUBLIC_KEY_LENGTH)) === null) {
            throw new PqcException(PqcError::InvalidKey);
        }
    }
}
