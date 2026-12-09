<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcException;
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
            self::assertSame(Pqc::SIG_SIGNATURE_LENGTH, \strlen($signature));
        }
        // Hedged: signing the same input twice gives different ML-DSA halves and the same
        // (deterministic) Ed25519 half; both verify.
        $key = Repo::vectors()['sig_keys'][0];
        [[, $a], [, $b]] = Interop::run([
            ['sign', Repo::unhex($key['private_key']), 'pqc/interop/v1', 'same'],
            ['sign', Repo::unhex($key['private_key']), 'pqc/interop/v1', 'same'],
        ]);
        self::assertNotSame(\substr($a, 2, 3309), \substr($b, 2, 3309));
        self::assertSame(\substr($a, -64), \substr($b, -64));
        Pqc::verify(Repo::unhex($key['public_key']), 'pqc/interop/v1', 'same', $a);
        Pqc::verify(Repo::unhex($key['public_key']), 'pqc/interop/v1', 'same', $b);
    }

    public function testPhpRejectsTamperedRustSignatures(): void
    {
        [$pk, $purpose, $m1, $s1] = self::rustSignatures()[0];
        $mldsa = static fn (string $s) => \substr($s, 2, 3309);
        $ed = static fn (string $s) => \substr($s, -64);
        $flip = static fn (string $s, int $i) => \substr_replace($s, \chr(\ord($s[$i]) ^ 0x80), $i, 1);
        $cases = [
            'ML-DSA half flipped' => [$purpose, $m1, $flip($s1, 500), 'VerifyFailed'],
            'Ed25519 half flipped' => [$purpose, $m1, $flip($s1, 3340), 'VerifyFailed'],
            'wrong purpose' => ['pqc/interop/v2', $m1, $s1, 'VerifyFailed'],
            'wrong message' => [$purpose, $m1 . "\x00", $s1, 'VerifyFailed'],
            'truncated' => [$purpose, $m1, \substr($s1, 0, -1), 'Malformed'],
            'extended' => [$purpose, $m1, $s1 . "\x00", 'Malformed'],
            'suite 0x0102' => [$purpose, $m1, "\x01\x02" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0x0001' => [$purpose, $m1, "\x00\x01" . \substr($s1, 2), 'UnsupportedSuite'],
            'suite 0xffff' => [$purpose, $m1, "\xff\xff" . \substr($s1, 2), 'UnsupportedSuite'],
        ];
        // One valid and one invalid half, both orders: halves of two signatures by the same
        // key over different messages.
        $key = Repo::vectors()['sig_keys'][0];
        [[, $x], [, $y]] = Interop::run([
            ['sign', Repo::unhex($key['private_key']), $purpose, $m1],
            ['sign', Repo::unhex($key['private_key']), $purpose, 'another message'],
        ]);
        $cases['valid ML-DSA, invalid Ed25519'] = [$purpose, $m1, "\x01\x01" . $mldsa($x) . $ed($y), 'VerifyFailed'];
        $cases['invalid ML-DSA, valid Ed25519'] = [$purpose, $m1, "\x01\x01" . $mldsa($y) . $ed($x), 'VerifyFailed'];
        $cases['both halves recombined (control)'] = [$purpose, $m1, "\x01\x01" . $mldsa($x) . $ed($x), null];

        $requests = [];
        foreach ($cases as $name => [$p, $m, $s, $error]) {
            if ($error === null) {
                Pqc::verify($pk, $p, $m, $s);
            } else {
                VectorsTest::assertErrorName($error, static fn () => Pqc::verify($pk, $p, $m, $s));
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

    /**
     * Ed25519 strictness: libsodium (Pqc::verify) and ed25519-dalek's verify_strict (core)
     * agree on classic edge cases, each combined with a valid ML-DSA half so that only the
     * Ed25519 check decides. The weak-key case (identity public key, R = identity, S = 0) is
     * accepted by a non-strict cofactorless verifier for every message.
     */
    public function testEd25519EdgeCasesAgreeWithRust(): void
    {
        $key = Repo::vectors()['sig_keys'][0];
        $pk = Repo::unhex($key['public_key']);
        $purpose = 'pqc/interop/v1';
        [[, $signature]] = Interop::run([['sign', Repo::unhex($key['private_key']), $purpose, 'edge']]);
        $mldsaPk = \substr($pk, 0, 1952);
        $body = \substr($signature, 0, 2 + 3309);
        $identity = "\x01" . \str_repeat("\x00", 31);
        $identityNonCanonical = Repo::unhex('eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f'); // y = p + 1
        $zero = \str_repeat("\x00", 32);
        $realEd = \substr($signature, -64);
        $cases = [
            'identity key, R = identity, S = 0' => [$mldsaPk . $identity, $body . $identity . $zero],
            'non-canonical identity key, R = identity, S = 0' => [$mldsaPk . $identityNonCanonical, $body . $identity . $zero],
            'S + L (non-canonical scalar)' => [$pk, $body . \substr($realEd, 0, 32) . self::addL(\substr($realEd, 32))],
            'R replaced by identity' => [$pk, $body . $identity . \substr($realEd, 32)],
            'control: unchanged' => [$pk, $signature],
        ];
        $requests = [];
        $php = [];
        foreach ($cases as [$publicKey, $sig]) {
            try {
                Pqc::verify($publicKey, $purpose, 'edge', $sig);
                $php[] = ['ok', ''];
            } catch (PqcException $e) {
                $php[] = ['error', $e->errorName()];
            }
            $requests[] = ['verify', $publicKey, $purpose, 'edge', $sig];
        }
        $rust = Interop::run($requests);
        foreach (\array_keys($cases) as $i => $name) {
            self::assertSame($rust[$i], $php[$i], $name);
            self::assertSame($name === 'control: unchanged' ? ['ok', ''] : ['error', 'VerifyFailed'], $php[$i], $name);
        }
    }

    /** Little-endian 256-bit S + L, where L = 2^252 + 27742317777372353535851937790883648493. */
    private static function addL(string $s): string
    {
        $l = Repo::unhex('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010');
        $out = '';
        $carry = 0;
        for ($i = 0; $i < 32; ++$i) {
            $sum = \ord($s[$i]) + \ord($l[$i]) + $carry;
            $out .= \chr($sum & 0xff);
            $carry = $sum >> 8;
        }
        self::assertSame(0, $carry);

        return $out;
    }
}
