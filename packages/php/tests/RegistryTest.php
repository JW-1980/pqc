<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\EcdsaP384;
use Jw1980\Pqc\Internal\Hpke;
use Jw1980\Pqc\Internal\MlKem1024P384;
use Jw1980\Pqc\Internal\Sealer;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\TestCase;

/** The package's constants against registry/suites.json and against real output sizes. */
final class RegistryTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function suite(string $id): array
    {
        foreach (Repo::json('registry/suites.json')['suites'] as $suite) {
            if ($suite['id'] === $id) {
                return $suite;
            }
        }
        self::fail("suite $id missing from the registry");
    }

    public function testRegistrySchemaAndRetiredSuites(): void
    {
        $registry = Repo::json('registry/suites.json');
        self::assertSame('pqc-suites-v2', $registry['schema']);
        $retired = [];
        foreach ($registry['suites'] as $suite) {
            if ($suite['status'] === 'retired') {
                $retired[] = (int) \hexdec(\substr($suite['id'], 2));
            }
        }
        \sort($retired);
        self::assertSame(Pqc::RETIRED_SUITE_IDS, $retired);
    }

    public function testSealSuite(): void
    {
        $suite = self::suite('0x0002');
        self::assertSame('built', $suite['status']);
        self::assertSame(Pqc::SEAL_SUITE_ID, \hexdec(\substr($suite['id'], 2)));
        self::assertSame("\x00\x02", Sealer::SUITE_ID);
        self::assertSame('0x0051', $suite['components']['hpke_kem']['id']);
        self::assertSame('0x0002', $suite['components']['hpke_kdf']['id']);
        self::assertSame('0x0002', $suite['components']['hpke_aead']['id']);
        self::assertSame("HPKE\x00\x51\x00\x02\x00\x02", Hpke::SEAL_SUITE_ID);
        self::assertSame(Pqc::SEAL_PUBLIC_KEY_LENGTH, $suite['sizes']['public_key']);
        self::assertSame(MlKem1024P384::ENC_LENGTH, $suite['sizes']['enc']);
        self::assertSame(Pqc::SEAL_OVERHEAD, $suite['sizes']['overhead']);

        $publicKey = Repo::unhex(Repo::vectors()['kem_keys'][0]['public_key']);
        foreach ([0, 1, 100] as $length) {
            self::assertSame($length + Pqc::SEAL_OVERHEAD, \strlen(Pqc::seal($publicKey, 'pqc/registry/v1', '', \str_repeat('a', $length))));
        }
    }

    public function testExportSuite(): void
    {
        $suite = self::suite('0x0004');
        self::assertSame('built', $suite['status']);
        self::assertSame(Pqc::EXPORT_SUITE_ID, \hexdec(\substr($suite['id'], 2)));
        self::assertSame("\x00\x04", Sealer::EXPORT_SUITE_ID);
        self::assertSame("HPKE\x00\x51\x00\x02\xff\xff", Hpke::EXPORT_SUITE_ID);
        self::assertSame('0xffff', $suite['components']['hpke_aead']['id']);
        self::assertSame(Pqc::EXPORT_ENCAPSULATION_LENGTH, $suite['sizes']['encapsulation']);
        self::assertSame(Pqc::EXPORT_MIN_LENGTH, $suite['sizes']['secret_min']);
        self::assertSame(Pqc::EXPORT_MAX_LENGTH, $suite['sizes']['secret_max']);
    }

    public function testSignatureSuite(): void
    {
        $suite = self::suite('0x0103');
        self::assertSame('built', $suite['status']);
        self::assertSame(Pqc::SIG_SUITE_ID, \hexdec(\substr($suite['id'], 2)));
        self::assertSame(Pqc::SIG_PUBLIC_KEY_LENGTH, $suite['sizes']['public_key']);
        self::assertSame(Pqc::SIG_SIGNATURE_MIN_LENGTH, $suite['sizes']['signature_min']);
        self::assertSame(Pqc::SIG_SIGNATURE_MAX_LENGTH, $suite['sizes']['signature_max']);
        self::assertSame(2592, $suite['sizes']['public_key_mldsa87']);
        self::assertSame(4627, $suite['sizes']['signature_mldsa87']);
        self::assertSame(EcdsaP384::SIGNATURE_MIN_LENGTH, $suite['sizes']['signature_ecdsa_min']);
        self::assertSame(EcdsaP384::SIGNATURE_MAX_LENGTH, $suite['sizes']['signature_ecdsa_max']);
        self::assertSame('CompositeAlgorithmSignatures2025', $suite['components']['prefix']);
        self::assertSame('COMPSIG-MLDSA87-ECDSA-P384-SHA512', $suite['components']['label']);
        self::assertSame(Pqc::KEY_ID_LENGTH, Repo::json('registry/suites.json')['key_id']['length']);
    }

    /**
     * The root composer.json (for `composer require jw-1980/pqc` from the Git repository)
     * installs exactly this package: same name and requirements, autoload of these sources.
     */
    public function testRootManifestMatchesThePackage(): void
    {
        $root = Repo::json('composer.json');
        $package = \json_decode((string) \file_get_contents(\dirname(__DIR__) . '/composer.json'), true, 512, \JSON_THROW_ON_ERROR);
        self::assertSame($package['name'], $root['name']);
        self::assertSame($package['require'], $root['require']);
        self::assertSame(['Jw1980\\Pqc\\' => 'packages/php/src/'], $root['autoload']['psr-4']);
        self::assertArrayNotHasKey('version', $root, 'the version comes from the Git tag');
    }

    public function testReservedSuitesAreRefused(): void
    {
        $vectors = Repo::vectors();
        $signature = Repo::unhex($vectors['signatures'][0]['signature']);
        $publicKey = Repo::unhex($vectors['signatures'][0]['public_key']);
        $purpose = Repo::unhex($vectors['signatures'][0]['purpose']);
        $message = Repo::unhex($vectors['signatures'][0]['message']);
        foreach (Repo::json('registry/suites.json')['suites'] as $suite) {
            if ($suite['id'] === '0x0103') {
                continue;
            }
            $id = \pack('n', \hexdec(\substr($suite['id'], 2)));
            VectorsTest::assertErrorName('UnsupportedSuite', static fn() => Pqc::verify($publicKey, $purpose, $message, $id . \substr($signature, 2)));
        }
    }
}
