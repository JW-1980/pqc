<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests\Support;

use Exception;
use Jw1980\Pqc\Internal\XWing\Kem;
use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use ParagonIE\PQCrypto\XWing;

/**
 * TEST ONLY: X-Wing encapsulation with the 64-byte `encap_seed` of a vector, through
 * pqcrypto_compat's derandomised `XWing::encapsulateDerandomized` (the function its own
 * `encapsulate` calls with 64 fresh random bytes). Lets the tests reproduce the exact
 * `sealed` bytes of the Rust core's seal vectors through the shipped `Sealer`.
 */
final class FixedSeedKem implements Kem
{
    public function __construct(private readonly string $encapSeed)
    {
        if (\strlen($encapSeed) !== 64) {
            throw new \InvalidArgumentException('encap_seed must be 64 bytes');
        }
    }

    public function encapsulate(string $publicKey): array
    {
        try {
            $result = XWing::encapsulateDerandomized($publicKey, $this->encapSeed);
        } catch (Exception $e) {
            throw new PqcException(PqcError::InvalidKey, $e);
        }

        return [$result['ciphertext'], $result['sharedKey']];
    }
}
