<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\Internal\XWing\Kem;
use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use SodiumException;

/**
 * Suite 0x0001 (functional design §4.1) with a given X-Wing backend:
 *
 *     sealed    = 00 01 || enc (1120) || ciphertext (len(plaintext) + 16)
 *     HPKE info = purpose
 *     HPKE aad  = 00 01 || len(purpose) (1) || purpose || aad
 *
 * Check order as in the Rust core (`crates/pqc/src/kem.rs`): purpose, public key length,
 * then the encapsulation-key check inside the encapsulation.
 *
 * @internal
 */
final class Sealer
{
    public const SUITE_ID = "\x00\x01";
    public const PUBLIC_KEY_LENGTH = 1216;
    public const ENC_LENGTH = 1120;
    public const SHARED_SECRET_LENGTH = 32;

    private function __construct()
    {
    }

    /** @throws PqcException */
    public static function seal(Kem $kem, string $publicKey, string $purpose, string $aad, string $plaintext): string
    {
        $purposeLength = Purpose::check($purpose);
        if (\strlen($publicKey) !== self::PUBLIC_KEY_LENGTH) {
            throw new PqcException(PqcError::InvalidKey);
        }
        [$enc, $sharedSecret] = $kem->encapsulate($publicKey);
        if (\strlen($enc) !== self::ENC_LENGTH || \strlen($sharedSecret) !== self::SHARED_SECRET_LENGTH) {
            // A backend broke its contract; never emit a message built from it.
            throw new \LogicException('X-Wing backend returned outputs of the wrong length');
        }
        $hpkeAad = self::SUITE_ID . $purposeLength . $purpose . $aad;
        try {
            $ciphertext = Hpke::sealWithSharedSecret($sharedSecret, $purpose, $hpkeAad, $plaintext);
        } catch (SodiumException $e) {
            // Unreachable for valid key and nonce lengths; mirrors the core's Malformed for an
            // AEAD failure (plaintext beyond the AEAD limit).
            throw new PqcException(PqcError::Malformed, $e);
        } finally {
            \sodium_memzero($sharedSecret);
        }

        return self::SUITE_ID . $enc . $ciphertext;
    }
}
