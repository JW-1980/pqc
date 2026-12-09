<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;

/**
 * Suites 0x0002 and 0x0004 (functional design §4.1, §4.4); the 80 bytes of encapsulation
 * randomness come from the operating system ({@see MlKem1024P384::encapsulate}):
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

    /** @throws PqcException */
    public static function seal(
        string $publicKey,
        string $purpose,
        #[\SensitiveParameter]
        string $aad,
        #[\SensitiveParameter]
        string $plaintext,
    ): string {
        Environment::require();
        $purposeLength = Purpose::check($purpose);
        PublicKeyCheck::kem($publicKey);
        [$enc, $sharedSecret] = MlKem1024P384::encapsulate($publicKey);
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
     * @return array{encapsulation: string, secret: string}
     *
     * @throws PqcException
     */
    public static function encapsulateExport(string $publicKey, string $purpose, int $length): array
    {
        Environment::require();
        $purposeLength = Purpose::check($purpose);
        if ($length < self::EXPORT_MIN_LENGTH || $length > self::EXPORT_MAX_LENGTH) {
            throw new PqcException(PqcError::InvalidLength);
        }
        PublicKeyCheck::kem($publicKey);
        [$enc, $sharedSecret] = MlKem1024P384::encapsulate($publicKey);
        try {
            $secret = Hpke::exportWithSharedSecret($sharedSecret, $purpose, self::EXPORT_SUITE_ID . $purposeLength . $purpose, $length);
        } finally {
            Wipe::all($sharedSecret);
        }

        return ['encapsulation' => self::EXPORT_SUITE_ID . $enc, 'secret' => $secret];
    }
}
