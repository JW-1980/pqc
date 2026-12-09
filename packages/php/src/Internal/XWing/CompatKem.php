<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal\XWing;

use Exception;
use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use ParagonIE\PQCrypto\Compat;
use Random\RandomException;

/**
 * X-Wing through `paragonie/pqcrypto_compat` (`Compat::xwing_encaps`): pure PHP ML-KEM-768
 * (or ext-pqcrypto when that extension is loaded) and X25519 from ext-sodium.
 *
 * The library rejects an encapsulation key with a coefficient >= q (FIPS 203 §7.2) while
 * parsing it, and ext-sodium's `sodium_crypto_scalarmult` throws on an all-zero X25519
 * result. Both are reported as InvalidKey: the length is checked before this point, so a
 * failure of the encapsulation can only come from the key.
 *
 * @internal
 */
final class CompatKem implements Kem
{
    public function encapsulate(string $publicKey): array
    {
        try {
            $result = Compat::xwing_encaps($publicKey);
        } catch (RandomException $e) {
            throw new PqcException(PqcError::RandomnessUnavailable, $e);
        } catch (Exception $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        }

        return [$result['ciphertext'], $result['sharedKey']];
    }
}
