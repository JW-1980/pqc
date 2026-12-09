<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use Random\RandomException;

/**
 * Suites 0x0002 and 0x0004 (functional design §4.1, §4.4) with a given source of the 80
 * bytes of encapsulation randomness:
 *
 *     sealed    = 00 02 || enc (1665) || ciphertext (len(plaintext) + 16)
 *     HPKE info = purpose
 *     HPKE aad  = 00 02 || len(purpose) (1) || purpose || aad
 *
 * Check order as in the Rust core (`crates/pqc/src/kem.rs`): purpose, public key (length,
 * ML-KEM encapsulation-key check, P-384 point), then randomness.
 *
 * @internal
 */
final class Sealer
{
    public const SUITE_ID = "\x00\x02";
    public const EXPORT_SUITE_ID = "\x00\x04";
    public const EXPORT_MIN_LENGTH = 16;
    public const EXPORT_MAX_LENGTH = 64;

    private function __construct() {}

    /** The production source: 80 bytes from the operating system's generator. */
    public static function osRandomness(): callable
    {
        return static function (): string {
            try {
                return \random_bytes(MlKem1024P384::RANDOMNESS_LENGTH);
            } catch (RandomException $e) {
                throw new PqcException(PqcError::RandomnessUnavailable, $e);
            }
        };
    }

    /**
     * @param callable(): string $randomness
     *
     * @throws PqcException
     */
    public static function seal(callable $randomness, string $publicKey, string $purpose, string $aad, string $plaintext): string
    {
        $purposeLength = Purpose::check($purpose);
        PublicKeyCheck::kem($publicKey);
        [$enc, $sharedSecret] = MlKem1024P384::encapsulate($publicKey, $randomness);
        $hpkeAad = self::SUITE_ID . $purposeLength . $purpose . $aad;
        try {
            $ciphertext = Hpke::sealWithSharedSecret($sharedSecret, $purpose, $hpkeAad, $plaintext);
        } finally {
            Wipe::all($sharedSecret);
        }

        return self::SUITE_ID . $enc . $ciphertext;
    }

    /**
     * Suite 0x0004: encapsulation = 00 04 || enc, secret = Export(00 04 || len(purpose) ||
     * purpose, length). Check order as in the Rust core: purpose, length (16..64), public key.
     *
     * @param callable(): string $randomness
     *
     * @return array{encapsulation: string, secret: string}
     *
     * @throws PqcException
     */
    public static function encapsulateExport(callable $randomness, string $publicKey, string $purpose, int $length): array
    {
        $purposeLength = Purpose::check($purpose);
        if ($length < self::EXPORT_MIN_LENGTH || $length > self::EXPORT_MAX_LENGTH) {
            throw new PqcException(PqcError::InvalidLength);
        }
        PublicKeyCheck::kem($publicKey);
        [$enc, $sharedSecret] = MlKem1024P384::encapsulate($publicKey, $randomness);
        try {
            $secret = Hpke::exportWithSharedSecret($sharedSecret, $purpose, self::EXPORT_SUITE_ID . $purposeLength . $purpose, $length);
        } finally {
            Wipe::all($sharedSecret);
        }

        return ['encapsulation' => self::EXPORT_SUITE_ID . $enc, 'secret' => $secret];
    }
}
