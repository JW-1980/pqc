<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

use OpenSSLAsymmetricKey;

/**
 * NIST P-521 through ext-openssl (OpenSSL 3): public-point validation and scalar-base
 * multiplication, for the ECDSA half of suite 0x0104 (RFC 10073 id-MLDSA87-ECDSA-P521-SHA512).
 *
 * Points are 133-byte uncompressed SEC1 encodings (`04 || x || y`, 66-byte coordinates).
 * OpenSSL also accepts the compressed (02/03) and hybrid (06/07) forms, which the Rust core
 * refuses, so the tag and the length are checked here before OpenSSL sees the point. OpenSSL
 * then decodes the point with `EC_POINT_oct2point`, which refuses coordinates that are not
 * below p and points that are not on the curve; the identity has no 133-byte encoding.
 *
 * @internal
 */
final class P521
{
    public const POINT_LENGTH = 133;
    public const SCALAR_LENGTH = 66;
    /** The group order n (SEC 2 §2.6.1, RFC 10073 §6), big-endian. */
    public const ORDER = "\x01\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
        . "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"
        . "\xff\xfa\x51\x86\x87\x83\xbf\x2f\x96\x6b\x7f\xcc\x01\x48\xf7\x09"
        . "\xa5\xd0\x3b\xb5\xc9\xb8\x89\x9c\x47\xae\xbb\x6f\xb7\x1e\x91\x38"
        . "\x64\x09";
    /**
     * SubjectPublicKeyInfo prefix: id-ecPublicKey with namedCurve secp521r1 (1.3.132.0.35),
     * BIT STRING of 134 bytes (a zero unused-bits byte and the 133-byte point).
     */
    private const SPKI_PREFIX = "\x30\x81\x9b\x30\x10\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
        . "\x06\x05\x2b\x81\x04\x00\x23\x03\x81\x86\x00";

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

    /** True if the 66-byte big-endian string is a scalar in [1, n-1]. */
    public static function isScalar(string $scalar): bool
    {
        return \strlen($scalar) === self::SCALAR_LENGTH
            && \strcmp($scalar, self::ORDER) < 0
            && $scalar !== \str_repeat("\x00", self::SCALAR_LENGTH);
    }

    /**
     * The private key for a scalar in [1, n-1] and its uncompressed public point (scalar * G).
     * Used by the self-test and the tests; no production path signs.
     *
     * @return array{0: OpenSSLAsymmetricKey, 1: string}
     */
    public static function keyPair(string $scalar): array
    {
        if (!self::isScalar($scalar)) {
            throw new \DomainException('P-521 scalar out of range');
        }
        $key = \openssl_pkey_new(['ec' => ['curve_name' => 'secp521r1', 'd' => $scalar]]);
        if ($key === false) {
            self::clearErrors();
            throw new \RuntimeException('OpenSSL could not build a P-521 key');
        }
        $details = \openssl_pkey_get_details($key);
        if (!\is_array($details) || !isset($details['ec']['x'], $details['ec']['y'])) {
            throw new \RuntimeException('OpenSSL did not return the P-521 public point');
        }
        $point = "\x04" . self::pad($details['ec']['x']) . self::pad($details['ec']['y']);

        return [$key, $point];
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
