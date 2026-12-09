<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

/**
 * RFC 9180 base mode, sender side, single shot, for exactly one suite:
 * KEM 0x647a (X-Wing), KDF 0x0001 (HKDF-SHA256), AEAD 0x0003 (ChaCha20-Poly1305).
 *
 * Only what `SealBase` needs (RFC 9180 §5.1, §5.2, §6.1): the key schedule for mode_base
 * with the default empty psk and psk_id, and one AEAD seal with sequence number 0, whose
 * nonce is therefore base_nonce itself; and, for suite 0x0003, the exporter of the
 * export-only suite (AEAD 0xffff, RFC 9180 §5.3, §7.3). No other mode, no reusable context.
 *
 * Why this is written here and not taken from a library: `paragonie/hpke` 0.8.0 supports
 * this suite but requires ext-gmp and two ECC libraries that shared hosting cannot be
 * assumed to have (see README.md). The bytes are checked against the Rust core: the PHP
 * tests reproduce the `sealed` output of every seal vector in vectors/pqc-v1.json.
 *
 * @internal
 */
final class Hpke
{
    /** "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2). */
    private const SUITE_ID = "HPKE\x64\x7a\x00\x01\x00\x03";
    /** The same with the export-only AEAD id 0xffff (suite 0x0003). */
    private const EXPORT_SUITE_ID = "HPKE\x64\x7a\x00\x01\xff\xff";
    private const HASH_LENGTH = 32;
    private const VERSION = 'HPKE-v1';
    private const MODE_BASE = "\x00";
    private const KEY_LENGTH = 32;
    private const NONCE_LENGTH = 12;

    private function __construct() {}

    /**
     * Key and base nonce for mode_base (RFC 9180 §5.1 KeySchedule).
     *
     * `secret = LabeledExtract(shared_secret, "secret", psk = "")` is followed by
     * `LabeledExpand(secret, label, context, L)`. HKDF-Extract followed by HKDF-Expand is
     * exactly what `hash_hkdf` computes, with the labeled IKM as `ikm`, the shared secret as
     * `salt` and the labeled info as `info`, so each output is one `hash_hkdf` call.
     *
     * @return array{0: string, 1: string} key (32 bytes), base nonce (12 bytes)
     */
    public static function keySchedule(string $sharedSecret, string $info): array
    {
        $pskIdHash = self::labeledExtract('', 'psk_id_hash', '');
        $infoHash = self::labeledExtract('', 'info_hash', $info);
        $context = self::MODE_BASE . $pskIdHash . $infoHash;
        $labeledSecretIkm = self::VERSION . self::SUITE_ID . 'secret';

        $key = \hash_hkdf(
            'sha256',
            $labeledSecretIkm,
            self::KEY_LENGTH,
            self::labeledInfo('key', $context, self::KEY_LENGTH),
            $sharedSecret,
        );
        $nonce = \hash_hkdf(
            'sha256',
            $labeledSecretIkm,
            self::NONCE_LENGTH,
            self::labeledInfo('base_nonce', $context, self::NONCE_LENGTH),
            $sharedSecret,
        );

        return [$key, $nonce];
    }

    /**
     * Single-shot seal (RFC 9180 §6.1) after the encapsulation: the ciphertext with its tag.
     */
    public static function sealWithSharedSecret(string $sharedSecret, string $info, string $aad, string $plaintext): string
    {
        [$key, $nonce] = self::keySchedule($sharedSecret, $info);
        try {
            return \sodium_crypto_aead_chacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $key);
        } finally {
            \sodium_memzero($key);
        }
    }

    /**
     * RFC 9180 §5.3 `Context.Export(exporterContext, length)` of the base-mode context with
     * AEAD 0xffff: exporter_secret = LabeledExpand(secret, "exp", key_schedule_context, 32),
     * then LabeledExpand(exporter_secret, "sec", exporterContext, length), length <= 64.
     */
    public static function exportWithSharedSecret(string $sharedSecret, string $info, string $exporterContext, int $length): string
    {
        $suite = self::EXPORT_SUITE_ID;
        $pskIdHash = \hash_hmac('sha256', self::VERSION . $suite . 'psk_id_hash', '', true);
        $infoHash = \hash_hmac('sha256', self::VERSION . $suite . 'info_hash' . $info, '', true);
        $context = self::MODE_BASE . $pskIdHash . $infoHash;
        $exporterSecret = \hash_hkdf(
            'sha256',
            self::VERSION . $suite . 'secret',
            self::HASH_LENGTH,
            \pack('n', self::HASH_LENGTH) . self::VERSION . $suite . 'exp' . $context,
            $sharedSecret,
        );
        // HKDF-Expand only (the PRK is exporter_secret): T(i) = HMAC(PRK, T(i-1) || info || i).
        $expandInfo = \pack('n', $length) . self::VERSION . $suite . 'sec' . $exporterContext;
        $out = '';
        $block = '';
        for ($i = 1; \strlen($out) < $length; ++$i) {
            $block = \hash_hmac('sha256', $block . $expandInfo . \chr($i), $exporterSecret, true);
            $out .= $block;
        }
        \sodium_memzero($exporterSecret);

        return \substr($out, 0, $length);
    }

    /** RFC 9180 §4 LabeledExtract with HKDF-SHA256; an empty salt is HMAC with an empty key. */
    private static function labeledExtract(string $salt, string $label, string $ikm): string
    {
        return \hash_hmac('sha256', self::VERSION . self::SUITE_ID . $label . $ikm, $salt, true);
    }

    /** RFC 9180 §4 LabeledExpand info: I2OSP(L, 2) || "HPKE-v1" || suite_id || label || info. */
    private static function labeledInfo(string $label, string $info, int $length): string
    {
        return \pack('n', $length) . self::VERSION . self::SUITE_ID . $label . $info;
    }
}
