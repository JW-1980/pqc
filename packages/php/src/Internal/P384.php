<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use OpenSSLAsymmetricKey;

/**
 * NIST P-384 through ext-openssl (OpenSSL 3): public-point validation, scalar-base
 * multiplication and ECDH, for the MLKEM1024-P384 KEM (the ECDSA half of the signature suite is P-521, see {@see P521}).
 *
 * Points are 97-byte uncompressed SEC1 encodings (`04 || x || y`). OpenSSL also accepts the
 * compressed (02/03) and hybrid (06/07) forms, which the Rust core refuses, so the tag and the
 * length are checked here before OpenSSL sees the point. OpenSSL then decodes the point with
 * `EC_POINT_oct2point`, which refuses coordinates that are not below p and points that are not
 * on the curve; the identity has no 97-byte encoding.
 *
 * @internal
 */
final class P384
{
    public const POINT_LENGTH = 97;
    public const SCALAR_LENGTH = 48;
    /** The group order n, big-endian. */
    public const ORDER = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
        . "\xff\xff\xff\xff\xff\xff\xff\xff\xc7\x63\x4d\x81\xf4\x37\x2d\xdf"
        . "\x58\x1a\x0d\xb2\x48\xb0\xa7\x7a\xec\xec\x19\x6a\xcc\xc5\x29\x73";
    /** SubjectPublicKeyInfo prefix: id-ecPublicKey with namedCurve secp384r1, BIT STRING of 98 bytes. */
    private const SPKI_PREFIX = "\x30\x76\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
        . "\x06\x05\x2b\x81\x04\x00\x22\x03\x62\x00";

    private function __construct() {}

    /** The point as an OpenSSL public key, or null if it is not a valid uncompressed point. */
    public static function publicKey(string $point): ?OpenSSLAsymmetricKey
    {
        if (\strlen($point) !== self::POINT_LENGTH || $point[0] !== "\x04") {
            return null;
        }
        $pem = "-----BEGIN PUBLIC KEY-----\n"
            . \chunk_split(\base64_encode(self::SPKI_PREFIX . $point), 64, "\n")
            . "-----END PUBLIC KEY-----\n";
        $key = \openssl_pkey_get_public($pem);
        self::clearErrors();

        return $key === false ? null : $key;
    }

    /** True if the 48-byte big-endian string is a scalar in [1, n-1]. */
    public static function isScalar(string $scalar): bool
    {
        return \strlen($scalar) === self::SCALAR_LENGTH
            && \strcmp($scalar, self::ORDER) < 0
            && $scalar !== \str_repeat("\x00", self::SCALAR_LENGTH);
    }

    /**
     * The private key for a scalar in [1, n-1] and its uncompressed public point (scalar * G).
     *
     * @return array{0: OpenSSLAsymmetricKey, 1: string}
     */
    public static function keyPair(string $scalar): array
    {
        if (!self::isScalar($scalar)) {
            throw new \DomainException('P-384 scalar out of range');
        }
        $key = \openssl_pkey_new(['ec' => ['curve_name' => 'secp384r1', 'd' => $scalar]]);
        if ($key === false) {
            self::clearErrors();
            throw new \RuntimeException('OpenSSL could not build a P-384 key');
        }
        $details = \openssl_pkey_get_details($key);
        if (!\is_array($details) || !isset($details['ec']['x'], $details['ec']['y'])) {
            throw new \RuntimeException('OpenSSL did not return the P-384 public point');
        }
        $point = "\x04" . self::pad($details['ec']['x']) . self::pad($details['ec']['y']);

        return [$key, $point];
    }

    /** ECDH: the 48-byte x-coordinate of private * peer (SEC 1 §3.3.1, cofactor 1). */
    public static function ecdh(OpenSSLAsymmetricKey $private, OpenSSLAsymmetricKey $peer): string
    {
        // No $key_length argument: PHP 8.5 deprecates it; the length is checked below.
        $shared = \openssl_pkey_derive($peer, $private);
        if ($shared === false || \strlen($shared) !== self::SCALAR_LENGTH) {
            self::clearErrors();
            throw new \RuntimeException('OpenSSL P-384 ECDH failed');
        }

        return $shared;
    }

    /** Left-pads a coordinate that OpenSSL returned without leading zero bytes. */
    private static function pad(string $coordinate): string
    {
        return \str_pad($coordinate, self::SCALAR_LENGTH, "\x00", \STR_PAD_LEFT);
    }

    /** Empties OpenSSL's error queue so that a refused key leaves nothing behind. */
    private static function clearErrors(): void
    {
        while (\openssl_error_string() !== false) {
        }
    }
}
