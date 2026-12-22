<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Exception;
use Jw1980\Pqc\Internal\EcdsaP521;
use Jw1980\Pqc\Internal\P384;
use Jw1980\Pqc\Internal\P521;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;
use ParagonIE\PQCrypto\Compat;
use ParagonIE\PQCrypto\MLKem1024;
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

    /** @param array<string, mixed> $test */
    private static function isValid(array $test): bool
    {
        return match ($test['result']) {
            'valid' => true,
            'invalid' => false,
            default => throw new \UnexpectedValueException("result {$test['result']} in {$test['tcId']}"),
        };
    }

    /**
     * mldsa_87_verify_test.json through `Compat::mldsa87_verify` (the call Pqc::verify makes,
     * with the test's context instead of the composite label): valid accepted, invalid
     * rejected. A decoding exception counts as rejection, as in Pqc::verify.
     */
    public function testMlDsa87Verify(): void
    {
        $counts = [true => 0, false => 0];
        foreach (self::tests('mldsa_87_verify_test.json') as [$group, $test]) {
            $valid = self::isValid($test);
            try {
                $accepted = Compat::mldsa87_verify(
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
        self::assertSame([true => 71, false => 170], $counts);
    }

    /**
     * mlkem_1024_encaps_test.json, every encapsulation key inside an MLKEM1024-P384 public key
     * (with a valid P-384 half) through Pqc::seal: valid keys are accepted, every invalid key is
     * refused with InvalidKey (as crates/pqc/tests/wycheproof.rs does for the Rust core).
     */
    public function testMlKem1024EncapsKeysThroughSeal(): void
    {
        $p384 = \substr(Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']), 1568);
        $counts = ['accepted' => 0, 'refused' => 0, 'modulus' => 0];
        foreach (self::tests('mlkem_1024_encaps_test.json') as [, $test]) {
            $key = Repo::unhex($test['ek']) . $p384;
            if (self::isValid($test)) {
                self::assertSame(1 + Pqc::SEAL_OVERHEAD, \strlen(Pqc::seal($key, 'pqc/wycheproof/v1', '', 'm')), "tcId {$test['tcId']}");
                ++$counts['accepted'];
            } else {
                VectorsTest::assertErrorName('InvalidKey', static fn() => Pqc::seal($key, 'pqc/wycheproof/v1', '', 'm'));
                ++$counts['refused'];
                // A refused key of the right length can only have failed the content
                // (modulus) check; the others already fail the length check.
                if (\strlen($key) === Pqc::SEAL_PUBLIC_KEY_LENGTH) {
                    ++$counts['modulus'];
                }
            }
        }
        self::assertSame(133, $counts['accepted']);
        self::assertSame(136, $counts['refused']);
        self::assertSame(116, $counts['modulus'], '116 keys of the right length refused by the encapsulation-key check');
    }

    /**
     * The valid encapsulation cases byte for byte through pqcrypto_compat's ML-KEM-1024 with
     * the test's `m` (the ML-KEM half of every MLKEM1024-P384 encapsulation in this package).
     */
    public function testMlKem1024EncapsKnownAnswers(): void
    {
        $checked = 0;
        foreach (self::tests('mlkem_1024_encaps_test.json') as [, $test]) {
            if (!self::isValid($test)) {
                continue;
            }
            $result = MLKem1024::encapsulateInternal(Repo::unhex($test['ek']), Repo::unhex($test['m']));
            self::assertSame($test['c'], \bin2hex($result['ciphertext']), "tcId {$test['tcId']}");
            self::assertSame($test['K'], \bin2hex($result['sharedKey']), "tcId {$test['tcId']}");
            ++$checked;
        }
        self::assertSame(133, $checked);
    }

    /**
     * ecdsa_secp521r1_sha512_test.json through the ECDSA half of Pqc::verify (the package's
     * strict DER parser, then OpenSSL): the accepted set equals the file's valid set exactly.
     */
    public function testEcdsaP521StrictDer(): void
    {
        $counts = [true => 0, false => 0];
        foreach (self::tests('ecdsa_secp521r1_sha512_test.json') as [$group, $test]) {
            $valid = self::isValid($test);
            $accepted = EcdsaP521::verify(
                Repo::unhex($group['publicKey']['uncompressed']),
                Repo::unhex($test['msg']),
                Repo::unhex($test['sig']),
            );
            self::assertSame($valid, $accepted, "tcId {$test['tcId']}: {$test['comment']}");
            ++$counts[$valid];
        }
        self::assertSame([true => 232, false => 310], $counts);
    }

    /**
     * ecdh_secp384r1_ecpoint_test.json through the P-384 code of the seal path: a public key
     * is taken only in the form the package accepts (97 bytes, tag 0x04, on the curve); for
     * those the OpenSSL ECDH secret must match. The one `acceptable` case (a compressed point)
     * is refused, as the Rust core refuses every non-uncompressed encoding.
     */
    public function testEcdhP384EcPoint(): void
    {
        $counts = ['valid' => 0, 'invalid' => 0, 'acceptable' => 0];
        foreach (self::tests('ecdh_secp384r1_ecpoint_test.json') as [, $test]) {
            $peer = P384::publicKey(Repo::unhex($test['public']));
            $id = "tcId {$test['tcId']}: {$test['comment']}";
            switch ($test['result']) {
                case 'valid':
                    self::assertNotNull($peer, $id);
                    $scalar = \str_pad(\ltrim(Repo::unhex($test['private']), "\x00"), 48, "\x00", \STR_PAD_LEFT);
                    [$private] = P384::keyPair($scalar);
                    self::assertSame($test['shared'], \bin2hex(P384::ecdh($private, $peer)), $id);
                    break;
                case 'invalid':
                case 'acceptable':
                    self::assertNull($peer, $id);
                    break;
                default:
                    self::fail("unexpected result {$test['result']}");
            }
            ++$counts[$test['result']];
        }
        self::assertSame(['valid' => 771, 'invalid' => 18, 'acceptable' => 1], $counts);
    }

    /**
     * ecdh_secp521r1_ecpoint_test.json through the P-521 point check of the signature key: a
     * public key is taken only as 133 bytes with tag 0x04 on the curve; every other case,
     * including the one `acceptable` compressed point, is refused, as in the Rust core.
     */
    public function testEcdhP521EcPointIsAcceptedOnlyUncompressedOnCurve(): void
    {
        $counts = ['valid' => 0, 'invalid' => 0, 'acceptable' => 0];
        foreach (self::tests('ecdh_secp521r1_ecpoint_test.json') as [, $test]) {
            $peer = P521::publicKey(Repo::unhex($test['public']));
            $id = "tcId {$test['tcId']}: {$test['comment']}";
            switch ($test['result']) {
                case 'valid':
                    self::assertNotNull($peer, $id);
                    break;
                case 'invalid':
                case 'acceptable':
                    self::assertNull($peer, $id);
                    break;
                default:
                    self::fail("unexpected result {$test['result']}");
            }
            ++$counts[$test['result']];
        }
        self::assertSame(['valid' => 632, 'invalid' => 28, 'acceptable' => 1], $counts);
    }
}
