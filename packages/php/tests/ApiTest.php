<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Public surface, input checks, error precedence and randomness. */
final class ApiTest extends TestCase
{
    private static function kemPublicKey(): string
    {
        return Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
    }

    /** @return array{string, string, string, string} public key, purpose, message, signature */
    private static function signature(): array
    {
        $s = Repo::vectors()['signatures'][1];

        return [Repo::unhex($s['public_key']), Repo::unhex($s['purpose']), Repo::unhex($s['message']), Repo::unhex($s['signature'])];
    }

    public function testPublicSurfaceHasNoPrivateKeyOperation(): void
    {
        $class = new \ReflectionClass(Pqc::class);
        self::assertTrue($class->isFinal());
        $methods = \array_map(
            static fn(\ReflectionMethod $m) => $m->getName(),
            $class->getMethods(\ReflectionMethod::IS_PUBLIC),
        );
        \sort($methods);
        self::assertSame(['checkKemPublicKey', 'checkSigPublicKey', 'kemEncapsulateExport', 'keyId', 'seal', 'sealBackend', 'verify'], $methods);
        self::assertSame('void', (string) $class->getMethod('verify')->getReturnType());
        self::assertTrue((new \ReflectionClass(PqcException::class))->isFinal());
        foreach (\glob(\dirname(__DIR__) . '/src/{,Internal/,Internal/XWing/}*.php', \GLOB_BRACE) ?: [] as $file) {
            $source = (string) \file_get_contents($file);
            foreach (['xwing_decaps', 'mldsa65_sign', 'xwing_keygen', 'seed_keypair', 'encapsulateDerandomized', 'sodium_crypto_sign_detached'] as $forbidden) {
                self::assertStringNotContainsString($forbidden, $source, \basename($file));
            }
        }
    }

    public function testErrorNamesAreStable(): void
    {
        self::assertSame(
            ['InvalidPurpose', 'InvalidKey', 'UnsupportedSuite', 'Malformed', 'VerifyFailed', 'RandomnessUnavailable', 'InvalidLength'],
            \array_map(static fn(PqcError $e) => $e->value, PqcError::cases()),
        );
        $e = new PqcException(PqcError::VerifyFailed);
        self::assertSame('VerifyFailed', $e->errorName());
        self::assertSame('signature verification failed', $e->getMessage());
    }

    /** @return iterable<string, array{string, bool}> */
    public static function purposes(): iterable
    {
        yield 'one byte' => ['a', true];
        yield 'lowest and highest byte' => [' ~', true];
        yield '255 bytes' => [\str_repeat('x', 255), true];
        yield 'empty' => ['', false];
        yield '256 bytes' => [\str_repeat('x', 256), false];
        foreach ([0x00, 0x09, 0x0a, 0x1f, 0x7f, 0x80, 0xff] as $byte) {
            yield \sprintf('byte 0x%02x', $byte) => ['a' . \chr($byte), false];
        }
    }

    #[DataProvider('purposes')]
    public function testPurposeRule(string $purpose, bool $valid): void
    {
        [$pk, , $message, $signature] = self::signature();
        $calls = [
            static fn() => Pqc::seal(self::kemPublicKey(), $purpose, '', 'x'),
            static fn() => Pqc::verify($pk, $purpose, $message, $signature),
        ];
        foreach ($calls as $i => $call) {
            try {
                $call();
                self::assertTrue($valid, "call $i accepted an invalid purpose");
            } catch (PqcException $e) {
                // A valid purpose may still fail verification (the signature was made for
                // another purpose), but never with InvalidPurpose.
                self::assertSame($valid ? 'VerifyFailed' : 'InvalidPurpose', $e->errorName(), "call $i");
            }
        }
    }

    public function testSealKeyLengths(): void
    {
        $pk = self::kemPublicKey();
        foreach (['', \substr($pk, 0, 1215), $pk . "\x00", \substr($pk, 0, 1184), \str_repeat("\x00", 1984)] as $key) {
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($key, 'pqc/api/v1', '', 'x'));
        }
    }

    /**
     * An X25519 half that is a low-order point makes the shared X25519 secret all-zero.
     * ext-sodium (and libsodium 1.0.22's own X-Wing) refuse that, so PHP reports InvalidKey,
     * as the Rust core does (FD §7 "non-contributory share"; vectors `seal/pk-x25519-*`).
     */
    public function testLowOrderX25519HalfIsRefused(): void
    {
        $mlkem = \substr(self::kemPublicKey(), 0, 1184);
        $lowOrder = [
            \str_repeat("\x00", 32),                       // u = 0
            "\x01" . \str_repeat("\x00", 31),              // u = 1
            Repo::unhex('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'), // u = p - 1
        ];
        foreach ($lowOrder as $x25519) {
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($mlkem . $x25519, 'pqc/api/v1', '', 'x'));
        }
    }

    public function testSealPrecedence(): void
    {
        // purpose before key length before key content
        VectorsTest::assertErrorName('InvalidPurpose', static fn() => Pqc::seal('', '', '', 'x'));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal(\str_repeat("\xff", 1215), 'p', '', 'x'));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal(\str_repeat("\xff", 1216), 'p', '', 'x'));
    }

    public function testVerifyPrecedence(): void
    {
        [$pk, $purpose, $message, $signature] = self::signature();
        $badSuite = "\x00\x01" . \substr($signature, 2);
        VectorsTest::assertErrorName('InvalidPurpose', static fn() => Pqc::verify(\substr($pk, 1), '', $message, ''));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::verify(\substr($pk, 1), $purpose, $message, ''));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::verify($pk . 'x', $purpose, $message, $signature));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, "\x01"));
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($pk, $purpose, $message, "\x00\x01"));
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($pk, $purpose, $message, $badSuite . 'x'));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, "\x01\x01"));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, \substr($signature, 0, -1)));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, $signature . "\x00"));
    }

    /** One flipped bit anywhere in the signature, the message or the public key is refused. */
    public function testFlippedBitsAreRefused(): void
    {
        [$pk, $purpose, $message, $signature] = self::signature();
        Pqc::verify($pk, $purpose, $message, $signature);
        $flip = static fn(string $s, int $i) => \substr_replace($s, \chr(\ord($s[$i]) ^ 0x01), $i, 1);
        foreach ([2, 3, 1000, 2 + 3309 - 1, 2 + 3309, 3374] as $i) {
            VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $purpose, $message, $flip($signature, $i)));
        }
        foreach ([0, 1951, 1952, 1983] as $i) {
            VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($flip($pk, $i), $purpose, $message, $signature));
        }
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $purpose, $flip($message, 0), $signature));
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $flip($purpose, 0), $message, $signature));
    }

    public function testErrorMessagesContainNoInputBytes(): void
    {
        [$pk, $purpose, $message, $signature] = self::signature();
        try {
            Pqc::verify($pk, $purpose, 'secret-message', $signature);
            self::fail('verified');
        } catch (PqcException $e) {
            self::assertSame('signature verification failed', $e->getMessage());
            self::assertStringNotContainsString('secret-message', (string) $e);
        }
    }

    /** FD §7: a fresh encapsulation per message; two seals of the same input differ. */
    public function testTwoSealsDiffer(): void
    {
        $pk = self::kemPublicKey();
        $a = Pqc::seal($pk, 'pqc/api/v1', 'aad', 'same plaintext');
        $b = Pqc::seal($pk, 'pqc/api/v1', 'aad', 'same plaintext');
        self::assertSame(\strlen($a), \strlen($b));
        self::assertSame(\substr($a, 0, 2), \substr($b, 0, 2));
        self::assertNotSame(\substr($a, 2, 1088), \substr($b, 2, 1088), 'ML-KEM ciphertexts differ');
        self::assertNotSame(\substr($a, 1090, 32), \substr($b, 1090, 32), 'X25519 ephemeral keys differ');
        self::assertNotSame(\substr($a, 1122), \substr($b, 1122), 'AEAD ciphertexts differ');
    }
}
