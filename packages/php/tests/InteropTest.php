<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Interop;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\TestCase;

/**
 * Cross-implementation tests (FD §9.3) against the Rust core, really executed through the
 * `interop` example: PHP seals and Rust opens; Rust signs (hedged, fresh) and PHP verifies.
 * Skipped with a reason when the helper binary has not been built.
 */
final class InteropTest extends TestCase
{
    protected function setUp(): void
    {
        Interop::requireBinary();
    }

    public function testPhpSealsRustOpens(): void
    {
        $keys = Repo::vectors()['kem_keys'];
        $cases = [
            ['pqc/interop/v1', '', ''],
            ['pqc/interop/v1', 'aad', 'hello'],
            ['a', '', "\x00"],
            [\str_repeat('~', 255), \random_bytes(100), \random_bytes(1000)],
            ['boekhouder/server-backup/v3', 'header', \random_bytes(100_000)],
            [' ', \random_bytes(3), \random_bytes(31)],
        ];
        $requests = [];
        $expected = [];
        foreach ($cases as $i => [$purpose, $aad, $plaintext]) {
            $key = $keys[$i % \count($keys)];
            $sealed = Pqc::seal(Repo::unhex($key['public_key']), $purpose, $aad, $plaintext);
            self::assertSame(\strlen($plaintext) + Pqc::SEAL_OVERHEAD, \strlen($sealed));
            $seed = Repo::unhex($key['seed']);
            $otherSeed = Repo::unhex($keys[($i + 1) % \count($keys)]['seed']);
            $requests[] = ['open', $seed, $purpose, $aad, $sealed];
            $expected[] = ['ok', $plaintext];
            // The oracle must be able to say no: wrong aad, purpose, recipient, a flipped tag.
            $requests[] = ['open', $seed, $purpose, $aad . 'x', $sealed];
            $expected[] = ['error', 'OpenFailed'];
            $requests[] = ['open', $seed, $purpose === 'a' ? 'b' : 'a', $aad, $sealed];
            $expected[] = ['error', 'OpenFailed'];
            $requests[] = ['open', $otherSeed, $purpose, $aad, $sealed];
            $expected[] = ['error', 'OpenFailed'];
            $requests[] = ['open', $seed, $purpose, $aad, \substr($sealed, 0, -1) . \chr(\ord($sealed[-1]) ^ 1)];
            $expected[] = ['error', 'OpenFailed'];
        }
        self::assertSame($expected, Interop::run($requests));
    }

    /** @return list<array{string, string, string, string}> public key, purpose, message, signature */
    private static function rustSignatures(): array
    {
        $keys = Repo::vectors()['sig_keys'];
        $inputs = [
            ['pqc/interop/v1', ''],
            ['pqc/interop/v1', 'hello'],
            [\str_repeat('x', 255), \random_bytes(1000)],
            ['boekhouder/policy-bundle/v1', \random_bytes(70_000)],
        ];
        $requests = [];
        foreach ($inputs as $i => [$purpose, $message]) {
            $requests[] = ['sign', Repo::unhex($keys[$i % 2]['private_key']), $purpose, $message];
        }
        $out = [];
        foreach (Interop::run($requests) as $i => [$status, $signature]) {
            self::assertSame('ok', $status);
            $out[] = [Repo::unhex($keys[$i % 2]['public_key']), $inputs[$i][0], $inputs[$i][1], $signature];
        }

        return $out;
    }

    public function testRustSignsPhpVerifies(): void
    {
        $signatures = self::rustSignatures();
        foreach ($signatures as [$pk, $purpose, $message, $signature]) {
            Pqc::verify($pk, $purpose, $message, $signature);
            self::assertGreaterThanOrEqual(Pqc::SIG_SIGNATURE_MIN_LENGTH, \strlen($signature));
            self::assertLessThanOrEqual(Pqc::SIG_SIGNATURE_MAX_LENGTH, \strlen($signature));
        }
        // Hedged: signing the same input twice gives different ML-DSA halves and different
        // ECDSA halves (RFC 6979 with random extra input); both verify.
        $key = Repo::vectors()['sig_keys'][0];
        [[, $a], [, $b]] = Interop::run([
            ['sign', Repo::unhex($key['private_key']), 'pqc/interop/v1', 'same'],
            ['sign', Repo::unhex($key['private_key']), 'pqc/interop/v1', 'same'],
        ]);
        self::assertNotSame(\substr($a, 2, 4627), \substr($b, 2, 4627));
        self::assertNotSame(\substr($a, 2 + 4627), \substr($b, 2 + 4627));
        Pqc::verify(Repo::unhex($key['public_key']), 'pqc/interop/v1', 'same', $a);
        Pqc::verify(Repo::unhex($key['public_key']), 'pqc/interop/v1', 'same', $b);
    }

    public function testPhpRejectsTamperedRustSignatures(): void
    {
        [$pk, $purpose, $m1, $s1] = self::rustSignatures()[0];
        $mldsa = static fn(string $s) => \substr($s, 2, 4627);
        $ec = static fn(string $s) => \substr($s, 2 + 4627);
        $flip = static fn(string $s, int $i) => \substr_replace($s, \chr(\ord($s[$i]) ^ 0x80), $i, 1);
        $cases = [
            'ML-DSA half flipped' => [$purpose, $m1, $flip($s1, 500), 'VerifyFailed'],
            'ECDSA half flipped (last byte)' => [$purpose, $m1, $flip($s1, \strlen($s1) - 1), 'VerifyFailed'],
            'ECDSA DER length byte flipped' => [$purpose, $m1, $flip($s1, 2 + 4627 + 1), 'VerifyFailed'],
            'wrong purpose' => ['pqc/interop/v2', $m1, $s1, 'VerifyFailed'],
            'wrong message' => [$purpose, $m1 . "\x00", $s1, 'VerifyFailed'],
            'truncated by one (DER broken)' => [$purpose, $m1, \substr($s1, 0, -1), 'VerifyFailed'],
            'truncated below the minimum' => [$purpose, $m1, \substr($s1, 0, Pqc::SIG_SIGNATURE_MIN_LENGTH - 1), 'Malformed'],
            'extended beyond the maximum' => [$purpose, $m1, \str_pad($s1, Pqc::SIG_SIGNATURE_MAX_LENGTH + 1, "\x00"), 'Malformed'],
            'suite 0x0102' => [$purpose, $m1, "\x01\x02" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0x0001 (retired)' => [$purpose, $m1, "\x00\x01" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0x0101 (retired)' => [$purpose, $m1, "\x01\x01" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0x0103 (retired)' => [$purpose, $m1, "\x01\x03" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0xffff' => [$purpose, $m1, "\xff\xff" . \substr($s1, 2), 'UnsupportedSuite'],
        ];
        // One valid and one invalid half, both orders: halves of two signatures by the same
        // key over different messages.
        $key = Repo::vectors()['sig_keys'][0];
        [[, $x], [, $y]] = Interop::run([
            ['sign', Repo::unhex($key['private_key']), $purpose, $m1],
            ['sign', Repo::unhex($key['private_key']), $purpose, 'another message'],
        ]);
        $cases['valid ML-DSA, invalid ECDSA'] = [$purpose, $m1, "\x01\x04" . $mldsa($x) . $ec($y), 'VerifyFailed'];
        $cases['invalid ML-DSA, valid ECDSA'] = [$purpose, $m1, "\x01\x04" . $mldsa($y) . $ec($x), 'VerifyFailed'];
        $cases['both halves recombined (control)'] = [$purpose, $m1, "\x01\x04" . $mldsa($x) . $ec($x), null];

        $requests = [];
        foreach ($cases as $name => [$p, $m, $s, $error]) {
            if ($error === null) {
                Pqc::verify($pk, $p, $m, $s);
            } else {
                VectorsTest::assertErrorName($error, static fn() => Pqc::verify($pk, $p, $m, $s));
            }
            $requests[] = ['verify', $pk, $p, $m, $s];
        }
        // The Rust core gives the same answer for every case.
        $answers = Interop::run($requests);
        foreach (\array_keys($cases) as $i => $name) {
            $error = $cases[$name][3];
            self::assertSame($error === null ? ['ok', ''] : ['error', $error], $answers[$i], $name);
        }
    }
}
