<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal\XWing;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use SodiumException;

/**
 * X-Wing through ext-sodium's native `sodium_crypto_kem_enc` (PHP 8.6 built against
 * libsodium >= 1.0.22, where `crypto_kem` is X-Wing).
 *
 * Signature as in php-src `ext/sodium/libsodium.stub.php` (branch PHP-8.6, commit
 * e3b38192f97c): `sodium_crypto_kem_enc(string $public_key): array`, returning
 * `[ciphertext, shared_secret]`. libsodium 1.0.22 (`crypto_kem_xwing_enc_deterministic`)
 * returns -1 for an ML-KEM key that is not canonical (`polyvec_is_canonical`) and for an
 * all-zero X25519 result; PHP turns that into a SodiumException, reported as InvalidKey.
 *
 * Only selected when the function is an internal (extension) function: sodium_compat 2.x
 * defines a userland polyfill of the same name on older PHP versions.
 *
 * @internal
 */
final class NativeKem implements Kem
{
    private const FUNCTION = 'sodium_crypto_kem_enc';

    public static function available(): bool
    {
        return \function_exists(self::FUNCTION)
            && (new \ReflectionFunction(self::FUNCTION))->isInternal();
    }

    public function encapsulate(string $publicKey): array
    {
        try {
            /** @var array{0: string, 1: string} $result */
            $result = (self::FUNCTION)($publicKey);
        } catch (SodiumException $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        }

        return [$result[0], $result[1]];
    }
}
