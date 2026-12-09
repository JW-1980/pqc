<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

/**
 * Best-effort wiping of secret strings: `sodium_memzero` when ext-sodium is loaded, otherwise
 * the string is overwritten in place. PHP may already have copied a string elsewhere (for
 * example inside a library or by copy-on-write), which no PHP code can wipe.
 *
 * @internal
 */
final class Wipe
{
    private function __construct() {}

    public static function all(string &...$secrets): void
    {
        foreach ($secrets as &$secret) {
            if (\function_exists('sodium_memzero')) {
                \sodium_memzero($secret);
            } else {
                $length = \strlen($secret);
                for ($i = 0; $i < $length; ++$i) {
                    $secret[$i] = "\x00";
                }
                $secret = '';
            }
        }
    }
}
