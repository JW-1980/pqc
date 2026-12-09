<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Tests\Support;

use Jw1980\Pqc\Internal\MlKem1024P384;
use PHPUnit\Framework\TestCase;

/**
 * TEST ONLY: runs code with the encapsulation randomness fixed, so that the public operations
 * reproduce the vectors' bytes. The package itself has no parameter for this (review L5-4);
 * the private static `MlKem1024P384::$testRandomness` is written through scope binding and
 * always reset afterwards.
 */
final class Seeded
{
    /**
     * Runs `$fn` with every draw of encapsulation randomness returning `$encapSeed` (80 bytes).
     *
     * @template T
     *
     * @param callable(): T $fn
     *
     * @return T
     */
    public static function run(string $encapSeed, callable $fn): mixed
    {
        TestCase::assertSame(80, \strlen($encapSeed));

        return self::withSource(static fn(): string => $encapSeed, $fn);
    }

    /**
     * @template T
     *
     * @param \Closure(): string $source
     * @param callable(): T      $fn
     *
     * @return T
     */
    public static function withSource(\Closure $source, callable $fn): mixed
    {
        $set = \Closure::bind(static function (?\Closure $s): void {
            MlKem1024P384::$testRandomness = $s;
        }, null, MlKem1024P384::class);
        $set($source);
        try {
            return $fn();
        } finally {
            $set(null);
        }
    }
}
