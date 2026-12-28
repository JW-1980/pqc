<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Exception;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\Internal\MLDSA\InternalVerificationKey;
use ParagonIE\PQCrypto\Internal\MLDSA\Params;
use ParagonIE\PQCrypto\MLDSA87\Signature;
use ParagonIE\PQCrypto\MLKem1024;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * NIST ACVP vectors (usnistgov/ACVP-Server, vendored in vectors/third-party/acvp/) through the
 * public post-quantum operations this package uses: ML-DSA-87 verification, ML-KEM-1024
 * encapsulation and the encapsulation-key check. Key generation, signing and decapsulation do
 * not exist in this package; crates/pqc/tests/acvp.rs runs those files.
 */
final class AcvpTest extends TestCase
{
    /** @return list<array{array<string, mixed>, array<string, mixed>}> group, test */
    private static function tests(string $file): array
    {
        $data = Repo::json("vectors/third-party/acvp/$file");
        $out = [];
        foreach ($data['testGroups'] as $group) {
            foreach ($group['tests'] as $test) {
                $out[] = [$group, $test];
            }
        }
        self::assertCount($data['numberOfTests'], $out, "$file: every test is present");

        return $out;
    }

    /**
     * The `external` group (with context) through `Compat::mldsa87_verify`, the call Pqc::verify
     * makes, and the `internal` group (the vector gives M') through the verification under it.
     * The external-mu group is left out: pqcrypto_compat has no entry point that takes mu.
     */
    public function testMlDsa87SigVer(): void
    {
        $counts = ['external' => [0, 0], 'internal' => [0, 0], 'mu' => 0];
        foreach (self::tests('ml-dsa-87-sigver.json') as [$group, $test]) {
            if ($group['externalMu']) {
                ++$counts['mu'];
                continue;
            }
            $interface = $group['signatureInterface'];
            $pk = Repo::unhex($test['pk']);
            $signature = Repo::unhex($test['signature']);
            $message = Repo::unhex($test['message']);
            try {
                $accepted = $interface === 'external'
                    ? Compat::mldsa87_verify($pk, $signature, $message, Repo::unhex($test['context']))
                    : InternalVerificationKey::fromBytes(Params::MLDSA87, $pk)
                        ->verifyInternal(Signature::fromBytes($signature)->sig, $message);
            } catch (Exception) {
                $accepted = false;
            }
            self::assertSame($test['testPassed'], $accepted, "tcId {$test['tcId']}: {$test['reason']}");
            ++$counts[$interface][(int) $accepted];
        }
        self::assertSame(['external' => [12, 3], 'internal' => [12, 3], 'mu' => 15], $counts);
    }

    /** @return iterable<string, array{string}> */
    public static function encapDecapFiles(): iterable
    {
        yield 'FIPS203' => ['ml-kem-1024-encapdecap.json'];
        yield 'FIPS203-tr1' => ['ml-kem-1024-encapdecap-tr1.json'];
    }

    /**
     * Encapsulation byte for byte with the vector's `m`, and every encapsulation key inside an
     * MLKEM1024-P384 public key (with a valid P-384 half) through the package's own key check
     * and seal.
     */
    #[DataProvider('encapDecapFiles')]
    public function testMlKem1024Encapsulation(string $file): void
    {
        $p384 = \substr(Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']), 1568);
        $counts = ['encapsulation' => 0, 'valid key' => 0, 'invalid key' => 0];
        foreach (self::tests($file) as [$group, $test]) {
            $id = "tcId {$test['tcId']}";
            if ($group['function'] === 'encapsulation') {
                $result = MLKem1024::encapsulateInternal(Repo::unhex($test['ek']), Repo::unhex($test['m']));
                self::assertSame(\strtolower($test['c']), \bin2hex($result['ciphertext']), $id);
                self::assertSame(\strtolower($test['k']), \bin2hex($result['sharedKey']), $id);
                ++$counts['encapsulation'];
            } elseif ($group['function'] === 'encapsulationKeyCheck') {
                $key = Repo::unhex($test['ek']) . $p384;
                if ($test['testPassed']) {
                    Pqc::checkKemPublicKey($key);
                    self::assertSame(1 + Pqc::SEAL_OVERHEAD, \strlen(Pqc::seal($key, 'pqc/acvp/v1', '', 'm')), $id);
                    ++$counts['valid key'];
                } else {
                    VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::checkKemPublicKey($key));
                    VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($key, 'pqc/acvp/v1', '', 'm'));
                    ++$counts['invalid key'];
                }
            }
        }
        self::assertSame(['encapsulation' => 25, 'valid key' => 5, 'invalid key' => 5], $counts);
    }
}
