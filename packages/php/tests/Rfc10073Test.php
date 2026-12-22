<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\EcdsaP521;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\TestCase;

/**
 * RFC 10073 Appendix E test vector for `id-MLDSA87-ECDSA-P521-SHA512` (suite 0x0104), verified
 * through the public API: the ML-DSA-87 half in pqcrypto_compat, the ECDSA P-521 half in
 * OpenSSL after the strict DER parser. The vector's ctx is a valid purpose label.
 */
final class Rfc10073Test extends TestCase
{
    /** @return array{m: string, ctx: string, pk: string, s: string} */
    private static function vector(): array
    {
        $file = Repo::json('vectors/third-party/rfc10073/testvectors.json');
        foreach ($file['tests'] as $test) {
            if ($test['tcId'] === 'id-MLDSA87-ECDSA-P521-SHA512') {
                return [
                    'm' => (string) \base64_decode($file['m'], true),
                    'ctx' => (string) \base64_decode($file['ctx'], true),
                    'pk' => (string) \base64_decode($test['pk'], true),
                    's' => (string) \base64_decode($test['sWithContext'], true),
                ];
            }
        }
        self::fail('the P-521 test case is missing');
    }

    public function testRfcSignatureVerifiesAndTamperedOnesDoNot(): void
    {
        $v = self::vector();
        self::assertSame(Pqc::SIG_PUBLIC_KEY_LENGTH, \strlen($v['pk']));
        $wire = "\x01\x04" . $v['s'];
        Pqc::verify($v['pk'], $v['ctx'], $v['m'], $wire);
        Pqc::checkSigPublicKey($v['pk']);

        // The ECDSA half of the RFC example is strict DER with a long-form SEQUENCE length.
        $der = \substr($v['s'], 4627);
        self::assertSame("\x30\x81", \substr($der, 0, 2));
        self::assertNotNull(EcdsaP521::parseDer($der));

        $flip = static fn(string $s, int $i) => \substr_replace($s, \chr(\ord($s[$i]) ^ 0x01), $i, 1);
        foreach ([2, 1000, 2 + 4627 - 1, 2 + 4627 + 10, \strlen($wire) - 1] as $i) {
            VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($v['pk'], $v['ctx'], $v['m'], $flip($wire, $i)));
        }
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($v['pk'], $v['ctx'], $v['m'] . 'x', $wire));
        VectorsTest::assertErrorName('VerifyFailed', static fn() => Pqc::verify($v['pk'], $v['ctx'] . 'x', $v['m'], $wire));
        // The retired suite id of the P-384 suite is refused.
        VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($v['pk'], $v['ctx'], $v['m'], "\x01\x03" . $v['s']));
    }
}
