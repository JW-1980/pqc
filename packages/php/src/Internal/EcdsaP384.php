<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

/**
 * The ECDSA half of suite 0x0103 (RFC 10073 §3.3): ECDSA P-384 with SHA-384 over M', with the
 * same strict DER rules as the Rust core (`crates/pqc/src/sig.rs`, `parse_ecdsa_der`): the
 * signature is parsed here first and only a strictly valid encoding reaches OpenSSL.
 *
 * @internal
 */
final class EcdsaP384
{
    public const SIGNATURE_MIN_LENGTH = 8;
    public const SIGNATURE_MAX_LENGTH = 104;

    private function __construct() {}

    /** True if `$der` verifies for `$message` under the uncompressed point `$publicKey`. */
    public static function verify(string $publicKey, string $message, string $der): bool
    {
        if (self::parseDer($der) === null) {
            return false;
        }
        $key = P384::publicKey($publicKey);
        if ($key === null) {
            return false;
        }
        $result = \openssl_verify($message, $der, $key, \OPENSSL_ALGO_SHA384);
        while (\openssl_error_string() !== false) {
        }

        return $result === 1;
    }

    /**
     * Strict DER decoding of `Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }` (RFC 5480
     * §2.2.3, X.690 DER): short-form lengths that match exactly, no trailing bytes, both
     * INTEGERs non-negative and minimally encoded, at most 48 value bytes, 1 <= r, s < n. High S
     * is accepted, as in the core.
     *
     * @return array{0: string, 1: string}|null r and s as 48-byte big-endian strings
     */
    public static function parseDer(string $der): ?array
    {
        $length = \strlen($der);
        if ($length < 2 || $length > self::SIGNATURE_MAX_LENGTH || $der[0] !== "\x30") {
            return null;
        }
        if (\ord($der[1]) >= 0x80 || \ord($der[1]) !== $length - 2) {
            return null;
        }
        $pos = 2;
        $r = self::integer($der, $pos);
        if ($r === null) {
            return null;
        }
        $s = self::integer($der, $pos);
        if ($s === null || $pos !== $length) {
            return null;
        }
        if (!P384::isScalar($r) || !P384::isScalar($s)) {
            return null;
        }

        return [$r, $s];
    }

    /** One DER INTEGER at `$der[$pos..]`, left-padded to 48 bytes; advances `$pos`. */
    private static function integer(string $der, int &$pos): ?string
    {
        if ($pos + 2 > \strlen($der) || $der[$pos] !== "\x02") {
            return null;
        }
        $length = \ord($der[$pos + 1]);
        if ($length >= 0x80 || $length === 0 || $pos + 2 + $length > \strlen($der)) {
            return null;
        }
        $content = \substr($der, $pos + 2, $length);
        $pos += 2 + $length;
        if ((\ord($content[0]) & 0x80) !== 0) {
            return null; // negative
        }
        if ($content[0] === "\x00" && $length > 1) {
            if ((\ord($content[1]) & 0x80) === 0) {
                return null; // non-minimal leading zero
            }
            $content = \substr($content, 1);
        }
        if (\strlen($content) > P384::SCALAR_LENGTH) {
            return null;
        }

        return \str_pad($content, P384::SCALAR_LENGTH, "\x00", \STR_PAD_LEFT);
    }
}
