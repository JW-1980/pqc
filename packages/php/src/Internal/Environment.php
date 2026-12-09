<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use Jw1980\Pqc\PqcError;
use Jw1980\Pqc\PqcException;

/**
 * Runtime guard for the cryptographic capabilities this package delegates to PHP's OpenSSL and
 * hash extensions (review L5-2). Runs once per process, at the first public operation that
 * needs them, and fails closed: every later call throws the same
 * `PqcException(EnvironmentUnsupported)` again.
 *
 * Behaviour is tested, not version strings, wherever possible (known answers with standard
 * constants):
 *
 * - OpenSSL is version 3 or later (`OPENSSL_VERSION_NUMBER`); 1.1.1 and LibreSSL are not
 *   tested and refused;
 * - P-384 key from a scalar: d = 1 gives the generator G and d = n - 1 gives -G
 *   (SP 800-186 §3.2.1.4 constants), so scalars are neither truncated nor reduced wrongly;
 * - point validation: G is accepted, G with a changed y (off the curve) and a point with
 *   x = p are refused;
 * - ECDH: 1 * G gives the x-coordinate of G;
 * - AES-256-GCM: the all-zero key and nonce with empty input give the tag
 *   530f8afb…cb738b (GCM specification, test case 13);
 * - SHA3-256 (empty input), and HMAC with SHA-384 and SHA-512, are available.
 *
 * The functions needed for ECDSA verification (`openssl_verify` with SHA-384) must exist.
 * The strict DER rules of the ECDSA half are this package's own code and do not depend on
 * OpenSSL.
 *
 * @internal
 */
final class Environment
{
    private const GX = 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7';
    private const GY = '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f';
    /** p - GY: the y-coordinate of -G. */
    private const NEG_GY = 'c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0';
    /** The field prime p of P-384. */
    private const P = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff';
    /** n - 1. */
    private const N_MINUS_1 = 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972';
    private const GCM_TAG = '530f8afbc74536b9a963b4f1c4cb738b';
    private const SHA3_256_EMPTY = 'a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a';
    private const FUNCTIONS = [
        'openssl_pkey_new', 'openssl_pkey_get_details', 'openssl_pkey_get_public', 'openssl_pkey_derive',
        'openssl_verify', 'openssl_encrypt', 'openssl_error_string', 'hash', 'hash_hmac', 'hash_hkdf',
    ];

    /** null: not checked yet; '': supported; otherwise the reason it is not. */
    private static ?string $problem = null;

    private function __construct() {}

    /**
     * Returns if the environment provides every needed capability; otherwise throws.
     *
     * @throws PqcException EnvironmentUnsupported
     */
    public static function require(): void
    {
        self::$problem ??= self::findProblem() ?? '';
        if (self::$problem !== '') {
            throw new PqcException(PqcError::EnvironmentUnsupported);
        }
    }

    /** The reason the environment is unsupported (for diagnostics; contains no input data), or null. */
    public static function problem(): ?string
    {
        self::$problem ??= self::findProblem() ?? '';

        return self::$problem === '' ? null : self::$problem;
    }

    private static function findProblem(): ?string
    {
        foreach (self::FUNCTIONS as $function) {
            if (!\function_exists($function)) {
                return "function $function is not available";
            }
        }
        if (!\defined('OPENSSL_VERSION_NUMBER') || \OPENSSL_VERSION_NUMBER < 0x30000000) {
            return 'OpenSSL 3 or later is required';
        }
        if (!\defined('OPENSSL_ALGO_SHA384')) {
            return 'OpenSSL has no SHA-384 signature algorithm';
        }
        if (!\in_array('sha3-256', \hash_algos(), true) || \hash('sha3-256', '') !== self::SHA3_256_EMPTY) {
            return 'SHA3-256 is not available or wrong';
        }
        $hmac = \hash_hmac_algos();
        if (!\in_array('sha384', $hmac, true) || !\in_array('sha512', $hmac, true)) {
            return 'HMAC-SHA-384 or HMAC-SHA-512 is not available';
        }
        try {
            $tag = '';
            $ciphertext = \openssl_encrypt('', 'aes-256-gcm', \str_repeat("\x00", 32), \OPENSSL_RAW_DATA, \str_repeat("\x00", 12), $tag, '', 16);
            if ($ciphertext !== '' || \bin2hex($tag) !== self::GCM_TAG) {
                return 'AES-256-GCM known answer failed';
            }
            $g = "\x04" . \hex2bin(self::GX) . \hex2bin(self::GY);
            [$one, $pointOne] = P384::keyPair(\str_pad("\x01", P384::SCALAR_LENGTH, "\x00", \STR_PAD_LEFT));
            [, $pointMinusOne] = P384::keyPair((string) \hex2bin(self::N_MINUS_1));
            if ($pointOne !== $g || $pointMinusOne !== "\x04" . \hex2bin(self::GX) . \hex2bin(self::NEG_GY)) {
                return 'P-384 scalar multiplication known answer failed';
            }
            $peer = P384::publicKey($g);
            $offCurve = \substr($g, 0, -1) . \chr(\ord($g[96]) ^ 0x01);
            $xIsP = "\x04" . \hex2bin(self::P) . \hex2bin(self::GY);
            if ($peer === null || P384::publicKey($offCurve) !== null || P384::publicKey($xIsP) !== null) {
                return 'P-384 public point validation does not behave as required';
            }
            if (P384::ecdh($one, $peer) !== \hex2bin(self::GX)) {
                return 'P-384 ECDH known answer failed';
            }
        } catch (\Throwable $e) {
            while (\function_exists('openssl_error_string') && \openssl_error_string() !== false) {
            }

            return 'self-test raised ' . $e::class;
        }

        return null;
    }
}
