<?php

declare(strict_types=1);

/*
 * TEST ONLY (WipeTest): seal and export while `sodium_memzero` is the throwing user-land
 * polyfill of paragonie/sodium_compat, as on a host without ext-sodium (review L5-1).
 *
 * Run as `php -d disable_functions=sodium_memzero sodium-polyfill-seal.php`. With ext-sodium
 * loaded, the native function is then removed and the polyfill file defines it, exactly as
 * sodium_compat's autoloader does when the extension is absent. Without ext-sodium the
 * autoloader has already loaded the polyfill. sodium_compat is told not to use the extension
 * (its own unit-test switch), as it would not without ext-sodium. Prints "ok" or exits
 * non-zero.
 */

use Jw1980\Pqc\Internal\Wipe;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;

$root = \dirname(__DIR__, 2);
require $root . '/vendor/autoload.php';
require_once $root . '/vendor/paragonie/sodium_compat/lib/php72compat.php';
if (\extension_loaded('sodium')) {
    // The extension cannot be unloaded here; make sodium_compat behave as without it
    // (otherwise its polyfill would call the disabled native function, i.e. itself).
    \ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = true;
}

if (!\function_exists('sodium_memzero') || (new \ReflectionFunction('sodium_memzero'))->isInternal()) {
    \fwrite(\STDERR, "sodium_memzero is not the sodium_compat polyfill; the test would prove nothing\n");
    exit(3);
}
$probe = 'x';
try {
    \sodium_memzero($probe);
    \fwrite(\STDERR, "the polyfill did not throw; the test would prove nothing\n");
    exit(3);
} catch (\SodiumException) {
}
if (Wipe::usesNativeMemzero()) {
    \fwrite(\STDERR, "Wipe chose the polyfill as native\n");
    exit(4);
}

$publicKey = Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
$sealed = Pqc::seal($publicKey, 'pqc/test/v1', 'aad', 'plaintext');
$export = Pqc::kemEncapsulateExport($publicKey, 'pqc/test/v1', 32);
if (\strlen($sealed) !== Pqc::SEAL_OVERHEAD + 9 || \strlen($export['secret']) !== 32) {
    exit(5);
}
echo 'ok';
