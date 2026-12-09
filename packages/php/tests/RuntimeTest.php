<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\Environment;
use Jw1980\Pqc\Internal\Wipe;
use PHPUnit\Framework\TestCase;

/**
 * The PHP runtime the package runs on: wiping without ext-sodium (review L5-1) and the
 * fail-closed self-test of the OpenSSL and hash capabilities (review L5-2). The subprocess
 * tests start the same PHP binary with a function disabled.
 */
final class RuntimeTest extends TestCase
{
    /** @return array{int, string, string} exit code, stdout, stderr */
    private static function php(string $disable, string $script): array
    {
        $command = [\PHP_BINARY, '-d', 'disable_functions=' . $disable, __DIR__ . '/Support/' . $script];
        $process = \proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::assertIsResource($process);
        $stdout = (string) \stream_get_contents($pipes[1]);
        $stderr = (string) \stream_get_contents($pipes[2]);
        \fclose($pipes[1]);
        \fclose($pipes[2]);

        return [\proc_close($process), $stdout, $stderr];
    }

    public function testWipeEmptiesEveryArgument(): void
    {
        $a = 'secret one';
        $b = \str_repeat("\xff", 48);
        $c = '';
        Wipe::all($a, $b, $c);
        self::assertSame(['', '', ''], [$a, $b, $c]);
    }

    /** The native function is used exactly when ext-sodium is loaded (CI runs both cases). */
    public function testNativeMemzeroOnlyWithTheExtension(): void
    {
        self::assertSame(\extension_loaded('sodium'), Wipe::usesNativeMemzero());
    }

    /**
     * Review L5-1: with sodium_compat's throwing `sodium_memzero` polyfill in place, seal and
     * export still work. Fails on the old `Wipe`, which called any `sodium_memzero`.
     */
    public function testSealAndExportWorkWithTheSodiumCompatPolyfill(): void
    {
        [$code, $stdout, $stderr] = self::php('sodium_memzero', 'sodium-polyfill-seal.php');
        self::assertSame(0, $code, $stdout . $stderr);
        self::assertSame('ok', $stdout);
    }

    public function testThisEnvironmentIsSupported(): void
    {
        self::assertNull(Environment::problem());
        Environment::require();
        $this->addToAssertionCount(1);
    }

    /**
     * Review L5-2: without a capability (here P-384 ECDH), every operation that needs OpenSSL
     * fails closed with EnvironmentUnsupported before looking at its input; keyId (hash only)
     * still works.
     */
    public function testMissingCapabilityFailsClosed(): void
    {
        [$code, $stdout, $stderr] = self::php('openssl_pkey_derive', 'environment-probe.php');
        self::assertSame(0, $code, $stdout . $stderr);
        $result = \json_decode($stdout, true, flags: \JSON_THROW_ON_ERROR);
        self::assertSame([
            'seal' => 'EnvironmentUnsupported',
            'kemEncapsulateExport' => 'EnvironmentUnsupported',
            'verify' => 'EnvironmentUnsupported',
            'checkKemPublicKey' => 'EnvironmentUnsupported',
            'checkSigPublicKey' => 'EnvironmentUnsupported',
            'keyId' => 'ok',
            'problem' => 'function openssl_pkey_derive is not available',
        ], $result);
    }

    /** Without a disabled function the probe sees every operation succeed. */
    public function testProbeSucceedsWhenNothingIsDisabled(): void
    {
        [$code, $stdout, $stderr] = self::php('', 'environment-probe.php');
        self::assertSame(0, $code, $stdout . $stderr);
        self::assertSame(
            ['seal' => 'ok', 'kemEncapsulateExport' => 'ok', 'verify' => 'ok', 'checkKemPublicKey' => 'ok', 'checkSigPublicKey' => 'ok', 'keyId' => 'ok', 'problem' => null],
            \json_decode($stdout, true, flags: \JSON_THROW_ON_ERROR),
        );
    }
}
