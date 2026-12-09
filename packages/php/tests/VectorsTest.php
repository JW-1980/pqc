<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests;

use Jw1980\Pqc\Internal\Sealer;
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcException;
use Jw1980\Pqc\Tests\Support\FixedSeedKem;
use Jw1980\Pqc\Tests\Support\Interop;
use Jw1980\Pqc\Tests\Support\Repo;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The contract vectors vectors/pqc-v1.json, for every operation this package has:
 * verify, key_id, seal, the public-key checks and kem_encapsulate_export (open, sign,
 * kem_decapsulate_export and the key derivations are private-key operations
 * that this package deliberately does not have).
 */
final class VectorsTest extends TestCase
{
    private const APPLICABLE = ['verify', 'key_id', 'seal', 'check_kem_public_key', 'check_sig_public_key', 'kem_encapsulate_export'];
    private const NOT_APPLICABLE = ['open', 'sign', 'kem_public_key', 'sig_public_key', 'kem_decapsulate_export'];

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function cases(string $op): iterable
    {
        foreach (Repo::vectors()['cases'] as $case) {
            if ($case['op'] === $op) {
                yield $case['id'] => [$case];
            }
        }
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function verifyCases(): iterable
    {
        return self::cases('verify');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function keyIdCases(): iterable
    {
        return self::cases('key_id');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function sealCases(): iterable
    {
        return self::cases('seal');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function checkCases(): iterable
    {
        yield from self::cases('check_kem_public_key');
        yield from self::cases('check_sig_public_key');
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function exportCases(): iterable
    {
        return self::cases('kem_encapsulate_export');
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('checkCases')]
    public function testCheckPublicKey(array $case): void
    {
        $publicKey = Repo::unhex($case['inputs']['public_key']);
        $call = $case['op'] === 'check_kem_public_key'
            ? static fn() => Pqc::checkKemPublicKey($publicKey)
            : static fn() => Pqc::checkSigPublicKey($publicKey);
        if (isset($case['expected']['error'])) {
            self::assertErrorName($case['expected']['error'], $call);
        } else {
            self::assertTrue($case['expected']['valid']);
            $call();
            $this->addToAssertionCount(1);
        }
    }

    /**
     * With the vector's `encap_seed`, the shipped Sealer reproduces the core's encapsulation
     * and secret byte for byte (X-Wing, the RFC 9180 exporter with AEAD 0xffff, the frame).
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('exportCases')]
    public function testEncapsulateExport(array $case): void
    {
        $in = $case['inputs'];
        $publicKey = Repo::unhex($in['public_key']);
        $purpose = Repo::unhex($in['purpose']);
        $length = (int) $in['length'];
        $fixed = new FixedSeedKem(Repo::unhex($in['encap_seed']));
        if (isset($case['expected']['error'])) {
            self::assertErrorName($case['expected']['error'], static fn() => Pqc::kemEncapsulateExport($publicKey, $purpose, $length));
            self::assertErrorName($case['expected']['error'], static fn() => Sealer::encapsulateExport($fixed, $publicKey, $purpose, $length));

            return;
        }
        $got = Sealer::encapsulateExport($fixed, $publicKey, $purpose, $length);
        self::assertSame($case['expected']['output']['encapsulation'], \bin2hex($got['encapsulation']));
        self::assertSame($case['expected']['output']['secret'], \bin2hex($got['secret']));
        $random = Pqc::kemEncapsulateExport($publicKey, $purpose, $length);
        self::assertSame(Pqc::EXPORT_ENCAPSULATION_LENGTH, \strlen($random['encapsulation']));
        self::assertSame($length, \strlen($random['secret']));
        self::assertNotSame($got['secret'], $random['secret']);
    }

    /** @return iterable<string, array{array<string, mixed>}> */
    public static function signatures(): iterable
    {
        foreach (Repo::vectors()['signatures'] as $signature) {
            yield $signature['id'] => [$signature];
        }
    }

    /** Every case of the file is either run here or belongs to an operation PHP does not have. */
    public function testEveryCaseIsAccountedFor(): void
    {
        $vectors = Repo::vectors();
        self::assertSame('pqc-vectors-v1', $vectors['schema']);
        $counts = [];
        foreach ($vectors['cases'] as $case) {
            $counts[$case['op']] = ($counts[$case['op']] ?? 0) + 1;
        }
        foreach (\array_keys($counts) as $op) {
            self::assertContains($op, [...self::APPLICABLE, ...self::NOT_APPLICABLE], "unknown op $op");
        }
        self::assertSame(169, \array_sum($counts));
        self::assertSame(38, $counts['verify']);
        self::assertSame(3, $counts['key_id']);
        self::assertSame(21, $counts['seal']);
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('verifyCases')]
    public function testVerify(array $case): void
    {
        $in = \array_map(Repo::unhex(...), $case['inputs']);
        $call = static fn() => Pqc::verify($in['public_key'], $in['purpose'], $in['message'], $in['signature']);
        if (isset($case['expected']['error'])) {
            self::assertErrorName($case['expected']['error'], $call);
        } else {
            self::assertTrue($case['expected']['valid']);
            $call();
            $this->addToAssertionCount(1);
        }
    }

    /** @param array<string, mixed> $case */
    #[DataProvider('keyIdCases')]
    public function testKeyId(array $case): void
    {
        $publicKey = Repo::unhex($case['inputs']['public_key']);
        if (isset($case['expected']['error'])) {
            self::assertErrorName($case['expected']['error'], static fn() => Pqc::keyId($publicKey));
        } else {
            self::assertSame($case['expected']['output'], \bin2hex(Pqc::keyId($publicKey)));
        }
    }

    /**
     * Success cases: with the vector's `encap_seed`, the shipped Sealer reproduces the Rust
     * core's `sealed` bytes exactly (X-Wing encapsulation, RFC 9180 key schedule, AEAD, the
     * HPKE aad layout and the framing). Error cases: Pqc::seal gives the expected error.
     *
     * @param array<string, mixed> $case
     */
    #[DataProvider('sealCases')]
    public function testSeal(array $case): void
    {
        $in = \array_map(Repo::unhex(...), $case['inputs']);
        if (isset($case['expected']['error'])) {
            self::assertErrorName(
                $case['expected']['error'],
                static fn() => Pqc::seal($in['public_key'], $in['purpose'], $in['aad'], $in['plaintext']),
            );
            // The deterministic path checks in the same order.
            self::assertErrorName(
                $case['expected']['error'],
                static fn() => Sealer::seal(new FixedSeedKem($in['encap_seed']), $in['public_key'], $in['purpose'], $in['aad'], $in['plaintext']),
            );

            return;
        }
        $sealed = Sealer::seal(new FixedSeedKem($in['encap_seed']), $in['public_key'], $in['purpose'], $in['aad'], $in['plaintext']);
        self::assertSame($case['expected']['output'], \bin2hex($sealed), 'byte-exact against the Rust core');

        $random = Pqc::seal($in['public_key'], $in['purpose'], $in['aad'], $in['plaintext']);
        self::assertSame(\strlen($sealed), \strlen($random));
        self::assertNotSame($sealed, $random);
    }

    /**
     * The randomised success-case seals open in the Rust core with the matching seed from
     * `kem_keys` (the check vectors/README.md prescribes for bindings without a
     * deterministic seal), in addition to the byte-exact check above.
     */
    public function testRandomSealsOfSuccessCasesOpenInRust(): void
    {
        $seeds = [];
        foreach (Repo::vectors()['kem_keys'] as $key) {
            $seeds[$key['public_key']] = Repo::unhex($key['seed']);
        }
        $requests = [];
        $plaintexts = [];
        foreach (self::sealCases() as [$case]) {
            if (isset($case['expected']['error'])) {
                continue;
            }
            $in = \array_map(Repo::unhex(...), $case['inputs']);
            $seed = $seeds[$case['inputs']['public_key']] ?? null;
            self::assertNotNull($seed, $case['id'] . ': public key not in kem_keys');
            $requests[] = ['open', $seed, $in['purpose'], $in['aad'], Pqc::seal($in['public_key'], $in['purpose'], $in['aad'], $in['plaintext'])];
            $plaintexts[] = $in['plaintext'];
        }
        self::assertCount(5, $requests);
        foreach (Interop::run($requests) as $i => $answer) {
            self::assertSame(['ok', $plaintexts[$i]], $answer);
        }
    }

    /**
     * Ed25519 strictness (functional design §7, docs/security.md "Ed25519 rule"): the
     * `verify/ed-*` cases pin the accept/reject answer of libsodium's
     * `sodium_crypto_sign_verify_detached` to that of the Rust core (ed25519-dalek
     * `verify_strict`). If a libsodium upgrade on the host changes the rule (libsodium's
     * unreleased master branch uses the cofactored equation, which accepts
     * `ed-r-plus-torsion`, `ed-mixed-order-key` and `ed-small-order-r`), this test and
     * testVerify fail and name the libsodium version.
     */
    public function testEd25519StrictnessMatchesTheCore(): void
    {
        $seen = 0;
        $accepted = [];
        foreach (self::verifyCases() as $id => [$case]) {
            if (!\str_starts_with($id, 'verify/ed-')) {
                continue;
            }
            ++$seen;
            $in = \array_map(Repo::unhex(...), $case['inputs']);
            try {
                Pqc::verify($in['public_key'], $in['purpose'], $in['message'], $in['signature']);
                $got = 'valid';
                $accepted[] = $id;
            } catch (PqcException $e) {
                $got = $e->errorName();
            }
            self::assertSame(
                $case['expected']['error'] ?? 'valid',
                $got,
                "$id with libsodium " . \SODIUM_LIBRARY_VERSION . ': Ed25519 rule differs from the Rust core',
            );
        }
        self::assertSame(11, $seen);
        self::assertSame(['verify/ed-mixed-order-key-h-0-mod-8'], $accepted);
    }

    /** @param array<string, mixed> $signature */
    #[DataProvider('signatures')]
    public function testSignatureList(array $signature): void
    {
        $in = \array_map(Repo::unhex(...), \array_diff_key($signature, ['id' => true]));
        Pqc::verify($in['public_key'], $in['purpose'], $in['message'], $in['signature']);
        self::assertSame(Pqc::SIG_SIGNATURE_LENGTH, \strlen($in['signature']));
        // The public key belongs to one of sig_keys, and the same signature fails for
        // another message.
        self::assertContains($signature['public_key'], \array_column(Repo::vectors()['sig_keys'], 'public_key'));
        self::assertErrorName('VerifyFailed', static fn() => Pqc::verify($in['public_key'], $in['purpose'], $in['message'] . 'x', $in['signature']));
    }

    public function testKeyIdsOfVectorKeys(): void
    {
        $vectors = Repo::vectors();
        foreach ([...$vectors['kem_keys'], ...$vectors['sig_keys']] as $key) {
            self::assertSame($key['key_id'], \bin2hex(Pqc::keyId(Repo::unhex($key['public_key']))), $key['id']);
        }
    }

    public static function assertErrorName(string $expected, callable $call): void
    {
        try {
            $call();
        } catch (PqcException $e) {
            self::assertSame($expected, $e->errorName());
            self::assertSame($expected, $e->error->value);

            return;
        }
        self::fail("expected PqcException $expected, nothing was thrown");
    }
}
