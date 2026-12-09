<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\Sealer;
use Jw1980\Pqc\Internal\XWing\CompatKem;
use Jw1980\Pqc\Internal\XWing\NativeKem;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Interop;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\TestCase;

/** Selection of the X-Wing backend and the native backend of PHP >= 8.6. */
final class BackendTest extends TestCase
{
    /**
     * sodium_compat 2.x defines a userland `sodium_crypto_kem_enc` on PHP < 8.6, so a plain
     * function_exists() would select a polyfill as "native". The selection must not.
     */
    public function testPolyfillIsNotTakenForNative(): void
    {
        if (\function_exists('sodium_crypto_kem_enc')
            && (new \ReflectionFunction('sodium_crypto_kem_enc'))->isInternal()) {
            self::assertTrue(NativeKem::available());
            self::assertSame('native', Pqc::sealBackend());

            return;
        }
        self::assertFalse(NativeKem::available());
        self::assertSame('pqcrypto_compat', Pqc::sealBackend());
        if (\function_exists('sodium_crypto_kem_enc')) {
            self::assertFalse((new \ReflectionFunction('sodium_crypto_kem_enc'))->isInternal(), 'userland polyfill present');
        }
    }

    public function testCompatBackendOutputSizes(): void
    {
        $publicKey = Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
        [$enc, $sharedSecret] = (new CompatKem())->encapsulate($publicKey);
        self::assertSame(1120, \strlen($enc));
        self::assertSame(32, \strlen($sharedSecret));
    }

    /**
     * Native backend (ext-sodium with libsodium >= 1.0.22, PHP >= 8.6): its seals open in
     * the Rust core and it refuses the modulus-check key and the low-order X25519 keys.
     * Skipped where it does not exist.
     */
    public function testNativeBackendAgainstRust(): void
    {
        if (!NativeKem::available()) {
            self::markTestSkipped(
                'native sodium_crypto_kem_enc not available: PHP ' . \PHP_VERSION . ', libsodium '
                . \SODIUM_LIBRARY_VERSION . ' (needs PHP >= 8.6 built against libsodium >= 1.0.22)',
            );
        }
        $vectors = Repo::vectors();
        $key = $vectors['kem_keys'][0];
        $sealed = Sealer::seal(new NativeKem(), Repo::unhex($key['public_key']), 'pqc/native/v1', 'aad', 'native seal');
        self::assertSame([['ok', 'native seal']], Interop::run([['open', Repo::unhex($key['seed']), 'pqc/native/v1', 'aad', $sealed]]));
        foreach ($vectors['cases'] as $case) {
            if ($case['id'] === 'seal/pk-modulus' || \str_starts_with($case['id'], 'seal/pk-x25519-')) {
                VectorsTest::assertErrorName('InvalidKey', static fn() => Sealer::seal(new NativeKem(), Repo::unhex($case['inputs']['public_key']), 'pqc/native/v1', '', 'x'));
            }
        }
    }
}
