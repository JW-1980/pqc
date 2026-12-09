<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

/**
 * Best-effort wiping of secret strings: the native `sodium_memzero` of ext-sodium when that
 * extension is loaded, otherwise the string is overwritten in place. PHP may already have
 * copied a string elsewhere (for example inside a library or by copy-on-write), which no PHP
 * code can wipe. After the call every argument is the empty string.
 *
 * Without ext-sodium, `paragonie/sodium_compat` (a dependency of pqcrypto_compat, loaded by
 * Composer's autoloader) defines a user-land `sodium_memzero` that always throws
 * `SodiumException`. Testing `function_exists('sodium_memzero')` therefore is not enough
 * (review L5-1): the native function is used only if ext-sodium is loaded and the function
 * is internal (defined by the extension, not by PHP code).
 *
 * @internal
 */
final class Wipe
{
    private static ?bool $native = null;

    private function __construct() {}

    /** True if the native `sodium_memzero` of ext-sodium is used. */
    public static function usesNativeMemzero(): bool
    {
        return self::$native ??= \extension_loaded('sodium')
            && \function_exists('sodium_memzero')
            && (new \ReflectionFunction('sodium_memzero'))->isInternal();
    }

    public static function all(#[\SensitiveParameter] string &...$secrets): void
    {
        $native = self::usesNativeMemzero();
        foreach ($secrets as &$secret) {
            if ($native) {
                \sodium_memzero($secret);
            } else {
                $length = \strlen($secret);
                for ($i = 0; $i < $length; ++$i) {
                    $secret[$i] = "\x00";
                }
            }
            $secret = '';
        }
    }
}
