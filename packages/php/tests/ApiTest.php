<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\EcdsaP521;
use Jw1980\Pqc\Internal\P521;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;
use Jw1980\Pqc\Tests\Support\Repo;
use Jw1980\Pqc\Tests\Support\Seeded;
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
        self::assertSame(['checkKemPublicKey', 'checkSigPublicKey', 'kemEncapsulateExport', 'keyId', 'seal', 'verify'], $methods);
        self::assertSame('void', (string) $class->getMethod('verify')->getReturnType());
        self::assertTrue((new \ReflectionClass(PqcException::class))->isFinal());
        $files = \glob(\dirname(__DIR__) . '/src/{,Internal/}*.php', \GLOB_BRACE) ?: [];
        self::assertGreaterThan(8, \count($files));
        foreach ($files as $file) {
            $source = (string) \file_get_contents($file);
            foreach (['decaps', 'mldsa87_sign', '_keygen', 'seed_keypair', 'keyGenInternal', 'openssl_sign', 'openssl_pkey_export', 'openssl_decrypt'] as $forbidden) {
                self::assertStringNotContainsString($forbidden, $source, \basename($file));
            }
        }
    }

    public function testErrorNamesAreStable(): void
    {
        self::assertSame(
            ['InvalidPurpose', 'InvalidKey', 'UnsupportedSuite', 'Malformed', 'VerifyFailed', 'RandomnessUnavailable', 'InvalidLength', 'EnvironmentUnsupported'],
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
        foreach (['', \substr($pk, 0, 1664), $pk . "\x00", \substr($pk, 0, 1568), \str_repeat("\x00", 2725), \str_repeat("\x00", 1216)] as $key) {
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($key, 'pqc/api/v1', '', 'x'));
        }
    }

    /**
     * A P-384 part that is not an uncompressed point on the curve is refused with InvalidKey
     * by seal, kemEncapsulateExport and both checks, as in the Rust core: OpenSSL would accept
     * the compressed and hybrid forms, so the tag is checked before OpenSSL sees the point.
     */
    public function testInvalidP384PartsAreRefused(): void
    {
        $kem = self::kemPublicKey();
        [$sig] = self::signature();
        $point = \substr($kem, 1568);
        $p = Repo::unhex('fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff');
        $bad = [
            'zero coordinates' => "\x04" . \str_repeat("\x00", 96),
            'y + 1 (off the curve)' => \substr($point, 0, 96) . \chr(\ord($point[96]) ^ 1),
            'x = p' => "\x04" . $p . \substr($point, 49),
            'compressed tag 0x02' => "\x02" . \substr($point, 1),
            'compressed tag 0x03' => "\x03" . \substr($point, 1),
            'hybrid tag' => \chr(0x06 | (\ord($point[96]) & 1)) . \substr($point, 1),
            'tag 0x00' => "\x00" . \substr($point, 1),
        ];
        foreach ($bad as $name => $part) {
            $key = \substr($kem, 0, 1568) . $part;
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($key, 'pqc/api/v1', '', 'x'));
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::kemEncapsulateExport($key, 'pqc/api/v1', 32));
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::checkKemPublicKey($key));
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::checkSigPublicKey(\substr($sig, 0, 2592) . $part));
            $this->addToAssertionCount(1);
        }
        // Control: the original point passes, also in the hybrid-tag-free signature key.
        Pqc::checkKemPublicKey($kem);
        Pqc::checkSigPublicKey($sig);
    }

    public function testSealPrecedence(): void
    {
        // purpose before key length before key content
        VectorsTest::assertErrorName('InvalidPurpose', static fn() => Pqc::seal('', '', '', 'x'));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal(\str_repeat("\xff", 1664), 'p', '', 'x'));
        VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal(\str_repeat("\xff", 1665), 'p', '', 'x'));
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
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($pk, $purpose, $message, "\x01\x01" . \substr($signature, 2)));
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($pk, $purpose, $message, "\x01\x03" . \substr($signature, 2)));
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($pk, $purpose, $message, $badSuite . \str_repeat('x', 200)));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, "\x01\x04"));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, \substr($signature, 0, Pqc::SIG_SIGNATURE_MIN_LENGTH - 1)));
        VectorsTest::assertErrorName('Malformed', static fn() => Pqc::verify($pk, $purpose, $message, \str_pad($signature, Pqc::SIG_SIGNATURE_MAX_LENGTH + 1, "\x00")));
        // Within the length range, a shorter or longer DER half is a failed verification.
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $purpose, $message, \substr($signature, 0, -1)));
    }

    /** One flipped bit anywhere in the signature, the message or the public key is refused. */
    public function testFlippedBitsAreRefused(): void
    {
        [$pk, $purpose, $message, $signature] = self::signature();
        Pqc::verify($pk, $purpose, $message, $signature);
        $flip = static fn(string $s, int $i) => \substr_replace($s, \chr(\ord($s[$i]) ^ 0x01), $i, 1);
        foreach ([2, 3, 1000, 2 + 4627 - 1, 2 + 4627, 2 + 4627 + 1, 2 + 4627 + 5, \strlen($signature) - 1] as $i) {
            VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $purpose, $message, $flip($signature, $i)));
        }
        foreach ([0, 2591, 2592, 2600, 2724] as $i) {
            VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($flip($pk, $i), $purpose, $message, $signature));
        }
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $purpose, $flip($message, 0), $signature));
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($pk, $flip($purpose, 0), $message, $signature));
    }

    /**
     * Neither the message nor the stack trace of an exception carries the message, plaintext
     * or aad, also with `zend.exception_ignore_args = 0` (PHP's default without a production
     * php.ini, for example in the official Docker images): those parameters are
     * #[\SensitiveParameter] in every frame.
     */
    public function testErrorMessagesAndTracesContainNoInputBytes(): void
    {
        $previous = (string) \ini_get('zend.exception_ignore_args');
        \ini_set('zend.exception_ignore_args', '0');
        try {
            [$pk, $purpose, , $signature] = self::signature();
            try {
                Pqc::verify($pk, $purpose, 'secret-message', $signature);
                self::fail('verified');
            } catch (PqcException $e) {
                self::assertSame('signature verification failed', $e->getMessage());
                self::assertStringContainsString('SensitiveParameterValue', (string) $e, 'arguments are in the trace');
                self::assertStringNotContainsString('secret-message', (string) $e);
            }
            $badKey = \substr_replace(self::kemPublicKey(), "\x02", 1568, 1);
            try {
                Pqc::seal($badKey, 'pqc/api/v1', 'secret-aad', 'secret-plaintext');
                self::fail('sealed');
            } catch (PqcException $e) {
                self::assertSame('InvalidKey', $e->errorName());
                self::assertStringNotContainsString('secret-aad', (string) $e);
                self::assertStringNotContainsString('secret-plaintext', (string) $e);
            }
        } finally {
            \ini_set('zend.exception_ignore_args', $previous);
        }
    }

    /**
     * Review L5-4: no public method of the package accepts a randomness source (or any other
     * callable), so deterministic sealing is not part of any API. Fails on the old
     * `Sealer::seal(callable $randomness, ...)`.
     */
    public function testNoPublicMethodAcceptsARandomnessSource(): void
    {
        $files = \glob(\dirname(__DIR__) . '/src/{,Internal/}*.php', \GLOB_BRACE) ?: [];
        self::assertGreaterThan(8, \count($files));
        foreach ($files as $file) {
            $relative = \substr($file, \strlen(\dirname(__DIR__) . '/src/'), -4);
            $class = 'Jw1980\\Pqc\\' . \str_replace('/', '\\', $relative);
            $reflection = new \ReflectionClass($class);
            foreach ($reflection->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
                foreach ($method->getParameters() as $parameter) {
                    $type = (string) $parameter->getType();
                    self::assertDoesNotMatchRegularExpression('/callable|Closure/i', $type, "$class::{$method->getName()}");
                    self::assertStringNotContainsStringIgnoringCase('random', $parameter->getName(), "$class::{$method->getName()}");
                }
            }
        }
    }

    /**
     * A draw whose P-384 part is not a scalar in [1, n-1] is discarded and the next draw is
     * used (probability below 2^-189 in production, forced here).
     */
    public function testOutOfRangeScalarDrawIsRetried(): void
    {
        $case = null;
        foreach (Repo::vectors()['cases'] as $c) {
            if ($c['op'] === 'seal' && !isset($c['expected']['error'])) {
                $case = $c;
                break;
            }
        }
        self::assertNotNull($case);
        $in = \array_map(Repo::unhex(...), $case['inputs']);
        $draws = [\substr($in['encap_seed'], 0, 32) . \str_repeat("\x00", 48), \substr($in['encap_seed'], 0, 32) . \str_repeat("\xff", 48), $in['encap_seed']];
        $sealed = Seeded::withSource(
            static function () use (&$draws): string {
                return (string) \array_shift($draws);
            },
            static fn() => Pqc::seal($in['public_key'], $in['purpose'], $in['aad'], $in['plaintext']),
        );
        self::assertSame([], $draws, 'three draws used');
        self::assertSame($case['expected']['output'], \bin2hex($sealed));
    }

    /** FD §7: a fresh encapsulation per message; two seals of the same input differ. */
    public function testTwoSealsDiffer(): void
    {
        $pk = self::kemPublicKey();
        $a = Pqc::seal($pk, 'pqc/api/v1', 'aad', 'same plaintext');
        $b = Pqc::seal($pk, 'pqc/api/v1', 'aad', 'same plaintext');
        self::assertSame(\strlen($a), \strlen($b));
        self::assertSame(\substr($a, 0, 2), \substr($b, 0, 2));
        self::assertNotSame(\substr($a, 2, 1568), \substr($b, 2, 1568), 'ML-KEM ciphertexts differ');
        self::assertNotSame(\substr($a, 1570, 97), \substr($b, 1570, 97), 'P-384 ephemeral points differ');
        self::assertNotSame(\substr($a, 1667), \substr($b, 1667), 'AEAD ciphertexts differ');
    }

    public function testEcdsaDerParserIsStrict(): void
    {
        [, , , $signature] = self::signature();
        $der = \substr($signature, 2 + 4627);
        self::assertNotNull(EcdsaP521::parseDer($der));
        self::assertNull(EcdsaP521::parseDer($der . "\x00"), 'trailing byte after the SEQUENCE');
        $inner = $der . "\x00";
        $inner[\ord($der[1]) === 0x81 ? 2 : 1] = \chr(\ord($inner[\ord($der[1]) === 0x81 ? 2 : 1]) + 1);
        self::assertNull(EcdsaP521::parseDer($inner), 'trailing byte inside the SEQUENCE');
        self::assertNull(EcdsaP521::parseDer("\x31" . \substr($der, 1)), 'wrong tag');
        $enc = static function (string $r, string $s): string {
            $content = "\x02" . \chr(\strlen($r)) . $r . "\x02" . \chr(\strlen($s)) . $s;
            $length = \strlen($content);

            return "\x30" . ($length < 0x80 ? \chr($length) : "\x81" . \chr($length)) . $content;
        };
        self::assertNotNull(EcdsaP521::parseDer($enc("\x01", "\x01")));
        self::assertNull(EcdsaP521::parseDer($enc("\x00\x01", "\x01")), 'non-minimal leading zero');
        self::assertNull(EcdsaP521::parseDer($enc("\x81", "\x01")), 'negative');
        self::assertNull(EcdsaP521::parseDer($enc("\x00", "\x01")), 'zero');
        self::assertNull(EcdsaP521::parseDer($enc('', "\x01")), 'empty INTEGER');
        // Length forms: a two-byte long form where one byte suffices, a short form where the
        // long form is required, and a long form of a short length.
        self::assertNull(EcdsaP521::parseDer("\x30\x81\x06\x02\x01\x01\x02\x01\x01"), 'long form of a short length');
        self::assertNull(EcdsaP521::parseDer("\x30\x82\x00\x06\x02\x01\x01\x02\x01\x01"), 'two-byte long form');
        $maximal = \str_repeat("\x01", 66);
        $long = $enc("\x01" . $maximal, "\x01" . $maximal);
        self::assertNull(EcdsaP521::parseDer($long), '67-byte INTEGER (above the order)');
        // r = n - 1 and s = 1 are the largest and smallest valid values; r = n is refused.
        $nMinus1 = \substr(P521::ORDER, 0, 65) . \chr(\ord(P521::ORDER[65]) - 1);
        self::assertNotNull(EcdsaP521::parseDer($enc(\ltrim($nMinus1, "\x00"), "\x01")));
        self::assertNull(EcdsaP521::parseDer($enc(\ltrim(P521::ORDER, "\x00"), "\x01")), 'r = n');
        // 66-byte values above n: 2^520 * 2 (top byte 0x02) and p = 2^521 - 1.
        self::assertNull(EcdsaP521::parseDer($enc("\x02" . \str_repeat("\x00", 65), "\x01")), 'r = 2^521');
        self::assertNull(EcdsaP521::parseDer($enc("\x01" . \str_repeat("\xff", 65), "\x01")), 'r = p');
    }

    /** A P-521 part that is not an uncompressed point on the curve is refused by the signature key check. */
    public function testInvalidP521PartsAreRefused(): void
    {
        [$sig] = self::signature();
        $point = \substr($sig, 2592);
        $p = Repo::unhex('01' . \str_repeat('ff', 65));
        $bad = [
            'zero coordinates' => "\x04" . \str_repeat("\x00", 132),
            'y + 1 (off the curve)' => \substr($point, 0, 132) . \chr(\ord($point[132]) ^ 1),
            'x = p' => "\x04" . $p . \substr($point, 67),
            'compressed tag 0x02' => "\x02" . \substr($point, 1),
            'compressed tag 0x03' => "\x03" . \substr($point, 1),
            'hybrid tag' => \chr(0x06 | (\ord($point[132]) & 1)) . \substr($point, 1),
            'tag 0x00' => "\x00" . \substr($point, 1),
            'a P-384 point (97 bytes)' => \substr($point, 0, 97),
        ];
        foreach ($bad as $part) {
            VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::checkSigPublicKey(\substr($sig, 0, 2592) . $part));
            $this->addToAssertionCount(1);
        }
        Pqc::checkSigPublicKey($sig);
    }
}
