<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\Hpke;
use Jw1980\Pqc\Internal\MlKem1024P384;
use Jw1980\Pqc\Tests\Support\Repo;
use Jw1980\Pqc\Tests\Support\Seeded;
use PHPUnit\Framework\TestCase;

/**
 * draft-ietf-hpke-pq-05 Appendix A.6 (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM; vendored in
 * vectors/third-party/hpke-pq/) through the package's own code: the encapsulation with the
 * draft's `ikmE` gives the draft's `enc` and shared secret (ML-KEM-1024 from pqcrypto_compat,
 * P-384 from OpenSSL, the SHA3-256 combiner), the key schedule gives `key` and `base_nonce`,
 * every one of the ten encryptions is reproduced, and the exporter gives the five exports
 * (with the draft's AEAD id 0x0002 in the HPKE suite_id).
 */
final class HpkePqTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function a6(): array
    {
        $v = Repo::json('vectors/third-party/hpke-pq/hpke-pq-05-a6.json');
        self::assertSame([0, 0x51, 2, 2], [$v['mode'], $v['kem_id'], $v['kdf_id'], $v['aead_id']]);

        return $v;
    }

    public function testEncapsulationFromIkmE(): void
    {
        $v = self::a6();
        $ikmE = Repo::unhex($v['ikmE']);
        [$enc, $sharedSecret] = Seeded::run($ikmE, static fn() => MlKem1024P384::encapsulate(Repo::unhex($v['pkRm'])));
        self::assertSame($v['enc'], \bin2hex($enc));
        self::assertSame($v['shared_secret'], \bin2hex($sharedSecret));
    }

    public function testCombinerIsBoundToEveryInput(): void
    {
        $v = self::a6();
        $ikmE = Repo::unhex($v['ikmE']);
        $pk = Repo::unhex($v['pkRm']);
        [, $reference] = Seeded::run($ikmE, static fn() => MlKem1024P384::encapsulate($pk));
        // Another ML-KEM m, another P-384 scalar, another recipient key: other secrets.
        $otherM = "\x01" . \substr($ikmE, 1);
        $otherScalar = \substr($ikmE, 0, 79) . \chr(\ord($ikmE[79]) ^ 1);
        $otherKey = Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
        foreach ([[$pk, $otherM], [$pk, $otherScalar], [$otherKey, $ikmE]] as [$key, $seed]) {
            [, $secret] = Seeded::run($seed, static fn() => MlKem1024P384::encapsulate($key));
            self::assertNotSame($reference, $secret);
        }
    }

    public function testKeyScheduleAndAllTenEncryptions(): void
    {
        $v = self::a6();
        $sharedSecret = Repo::unhex($v['shared_secret']);
        $info = Repo::unhex($v['info']);
        [$key, $baseNonce] = Hpke::keySchedule($sharedSecret, $info);
        self::assertSame($v['key'], \bin2hex($key));
        self::assertSame($v['base_nonce'], \bin2hex($baseNonce));
        self::assertCount(10, $v['encryptions']);
        foreach ($v['encryptions'] as $e) {
            $nonce = $baseNonce ^ \str_pad(\pack('J', $e['sequence_number']), 12, "\x00", \STR_PAD_LEFT);
            self::assertSame($e['nonce'], \bin2hex($nonce), "nonce {$e['sequence_number']}");
            $tag = '';
            $ct = \openssl_encrypt(Repo::unhex($e['pt']), 'aes-256-gcm', $key, \OPENSSL_RAW_DATA, $nonce, $tag, Repo::unhex($e['aad']), 16);
            self::assertSame($e['ct'], \bin2hex($ct . $tag), "encryption {$e['sequence_number']}");
        }
        // Sequence number 0 through the single-shot seal the package uses.
        $e0 = $v['encryptions'][0];
        self::assertSame($e0['ct'], \bin2hex(Hpke::sealWithSharedSecret($sharedSecret, $info, Repo::unhex($e0['aad']), Repo::unhex($e0['pt']))));
    }

    public function testExports(): void
    {
        $v = self::a6();
        self::assertCount(5, $v['exports']);
        foreach ($v['exports'] as $x) {
            $out = Hpke::exportWithSharedSecret(
                Repo::unhex($v['shared_secret']),
                Repo::unhex($v['info']),
                Repo::unhex($x['exporter_context']),
                $x['L'],
                Hpke::SEAL_SUITE_ID,
            );
            self::assertSame($x['exported_value'], \bin2hex($out));
        }
    }
}
