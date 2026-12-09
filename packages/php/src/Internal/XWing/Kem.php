<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal\XWing;

use Jw1980\Pqc\PqcException;

/**
 * One X-Wing encapsulation (draft-connolly-cfrg-xwing-kem-11, HPKE KEM 0x647a) to a
 * 1216-byte public key whose length the caller has already checked.
 *
 * @internal
 */
interface Kem
{
    /**
     * @return array{0: string, 1: string} enc (1120 bytes), shared secret (32 bytes)
     *
     * @throws PqcException InvalidKey (the key fails the ML-KEM encapsulation-key check, or the
     *                      X25519 part gives an all-zero shared secret) or RandomnessUnavailable
     */
    public function encapsulate(string $publicKey): array;
}
