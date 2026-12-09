<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;

/**
 * Purpose label check (functional design §5, §6): 1 to 255 bytes, each 0x20..0x7e.
 *
 * @internal
 */
final class Purpose
{
    private const PRINTABLE = " !\"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_`abcdefghijklmnopqrstuvwxyz{|}~";

    private function __construct()
    {
    }

    /**
     * Returns the length byte used in the HPKE aad.
     *
     * @throws PqcException InvalidPurpose
     */
    public static function check(string $purpose): string
    {
        $length = \strlen($purpose);
        if ($length < 1 || $length > 255 || \strspn($purpose, self::PRINTABLE) !== $length) {
            throw new PqcException(PqcError::InvalidPurpose);
        }

        return \chr($length);
    }
}
