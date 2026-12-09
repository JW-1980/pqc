<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Exception;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\MLKem768;
use PHPUnit\Framework\TestCase;

/**
 * Wycheproof (C2SP, vendored in vectors/third-party/wycheproof/) through the primitives
 * this package uses, including every negative case.
 */
final class WycheproofTest extends TestCase
{
    /** @return list<array{array<string, mixed>, array<string, mixed>}> group, test */
    private static function tests(string $file): array
    {
        $data = Repo::json("vectors/third-party/wycheproof/$file");
        $out = [];
        foreach ($data['testGroups'] as $group) {
            foreach ($group['tests'] as $test) {
                $out[] = [$group, $test];
            }
        }
        self::assertCount($data['numberOfTests'], $out, "$file: every test is run");

        return $out;
    }

    private static function isValid(array $test): bool
    {
        return match ($test['result']) {
            'valid' => true,
            'invalid' => false,
            default => throw new \UnexpectedValueException("result {$test['result']} in {$test['tcId']}"),
        };
    }

    /**
     * mldsa_65_verify_test.json through `Compat::mldsa65_verify` (the call Pqc::verify makes,
     * with the test's context instead of the composite label): valid accepted, invalid
     * rejected. A decoding exception counts as rejection, as in Pqc::verify.
     */
    public function testMlDsa65Verify(): void
    {
        $counts = [true => 0, false => 0];
        foreach (self::tests('mldsa_65_verify_test.json') as [$group, $test]) {
            $valid = self::isValid($test);
            try {
                $accepted = Compat::mldsa65_verify(
                    Repo::unhex($group['publicKey']),
                    Repo::unhex($test['sig']),
                    Repo::unhex($test['msg']),
                    Repo::unhex($test['ctx'] ?? ''),
                );
            } catch (Exception) {
                $accepted = false;
            }
            self::assertSame($valid, $accepted, "tcId {$test['tcId']}: {$test['comment']}");
            ++$counts[$valid];
        }
        self::assertSame([true => 79, false => 131], $counts);
    }

    /**
     * mlkem_768_encaps_test.json, every encapsulation key inside an X-Wing public key (with a
     * valid X25519 half) through Pqc::seal: valid keys are accepted, every invalid key is
     * refused with InvalidKey (as crates/pqc/tests/wycheproof.rs does for the Rust core).
     */
    public function testMlKem768EncapsKeysThroughSeal(): void
    {
        $x25519 = \substr(Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']), 1184);
        $counts = ['accepted' => 0, 'refused' => 0, 'modulus' => 0];
        foreach (self::tests('mlkem_768_encaps_test.json') as [, $test]) {
            $key = Repo::unhex($test['ek']) . $x25519;
            if (self::isValid($test)) {
                self::assertSame(1 + Pqc::SEAL_OVERHEAD, \strlen(Pqc::seal($key, 'pqc/wycheproof/v1', '', 'm')), "tcId {$test['tcId']}");
                ++$counts['accepted'];
            } else {
                VectorsTest::assertErrorName('InvalidKey', static fn () => Pqc::seal($key, 'pqc/wycheproof/v1', '', 'm'));
                ++$counts['refused'];
                // A refused key of the right length can only have failed the content
                // (modulus) check; the others already fail the length check.
                if (\strlen($key) === Pqc::SEAL_PUBLIC_KEY_LENGTH) {
                    ++$counts['modulus'];
                }
            }
        }
        self::assertSame(133, $counts['accepted']);
        self::assertSame(132, $counts['refused']);
        self::assertSame(112, $counts['modulus'], '112 keys of the right length refused by the encapsulation-key check');
    }

    /**
     * The valid encapsulation cases byte for byte through pqcrypto_compat's ML-KEM-768 with
     * the test's `m` (the ML-KEM half of every X-Wing encapsulation in this package).
     */
    public function testMlKem768EncapsKnownAnswers(): void
    {
        $checked = 0;
        foreach (self::tests('mlkem_768_encaps_test.json') as [, $test]) {
            if (!self::isValid($test)) {
                continue;
            }
            $result = MLKem768::encapsulateInternal(Repo::unhex($test['ek']), Repo::unhex($test['m']));
            self::assertSame($test['c'], \bin2hex($result['ciphertext']), "tcId {$test['tcId']}");
            self::assertSame($test['K'], \bin2hex($result['sharedKey']), "tcId {$test['tcId']}");
            ++$checked;
        }
        self::assertSame(133, $checked);
    }
}
