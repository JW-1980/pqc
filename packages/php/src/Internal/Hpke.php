<?php

declare(strict_types=1);

namespace Jw1980\Pqc\Internal;

/**
 * RFC 9180 base mode, sender side, single shot, for exactly two suites:
 * KEM 0x0051 (MLKEM1024-P384), KDF 0x0002 (HKDF-SHA384), AEAD 0x0002 (AES-256-GCM) for
 * sealing (suite 0x0002), and the same KEM and KDF with the export-only AEAD 0xffff for the
 * exporter (suite 0x0004, RFC 9180 §5.3, §7.3).
 *
 * Only what `SealBase` needs (RFC 9180 §5.1, §5.2, §6.1): the key schedule for mode_base
 * with the default empty psk and psk_id, and one AEAD seal with sequence number 0, whose
 * nonce is therefore base_nonce itself. No other mode, no reusable context.
 *
 * Written here rather than taken from a library: `paragonie/hpke` does not have the KEM
 * MLKEM1024-P384, and it needs ext-gmp, which shared hosting cannot be assumed to have. The
 * bytes are checked against draft-ietf-hpke-pq-05 Appendix A.6 (key, base nonce, all ten
 * ciphertexts, all five exports) and against every seal and export vector of
 * vectors/pqc-v2.json.
 *
 * @internal
 */
final class Hpke
{
    /** "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2). */
    public const SEAL_SUITE_ID = "HPKE\x00\x51\x00\x02\x00\x02";
    /** The same with the export-only AEAD id 0xffff (suite 0x0004). */
    public const EXPORT_SUITE_ID = "HPKE\x00\x51\x00\x02\xff\xff";
    private const HASH = 'sha384';
    /** Nh of HKDF-SHA384. */
    private const HASH_LENGTH = 48;
    private const VERSION = 'HPKE-v1';
    private const MODE_BASE = "\x00";
    private const KEY_LENGTH = 32;
    private const NONCE_LENGTH = 12;
    private const TAG_LENGTH = 16;

    private function __construct() {}

    /**
     * Key and base nonce for mode_base (RFC 9180 §5.1 KeySchedule) of the seal suite.
     *
     * `secret = LabeledExtract(shared_secret, "secret", psk = "")` is followed by
     * `LabeledExpand(secret, label, context, L)`. HKDF-Extract followed by HKDF-Expand is
     * exactly what `hash_hkdf` computes, with the labeled IKM as `ikm`, the shared secret as
     * `salt` and the labeled info as `info`, so each output is one `hash_hkdf` call.
     *
     * @return array{0: string, 1: string} key (32 bytes), base nonce (12 bytes)
     */
    public static function keySchedule(#[\SensitiveParameter] string $sharedSecret, string $info, string $suite = self::SEAL_SUITE_ID): array
    {
        $context = self::context($info, $suite);
        $key = self::secretExpand($sharedSecret, 'key', $context, self::KEY_LENGTH, $suite);
        $nonce = self::secretExpand($sharedSecret, 'base_nonce', $context, self::NONCE_LENGTH, $suite);

        return [$key, $nonce];
    }

    /**
     * Single-shot seal (RFC 9180 §6.1) after the encapsulation: the ciphertext with its tag.
     */
    public static function sealWithSharedSecret(
        #[\SensitiveParameter]
        string $sharedSecret,
        string $info,
        #[\SensitiveParameter]
        string $aad,
        #[\SensitiveParameter]
        string $plaintext,
    ): string {
        [$key, $nonce] = self::keySchedule($sharedSecret, $info);
        try {
            $tag = '';
            $ciphertext = \openssl_encrypt($plaintext, 'aes-256-gcm', $key, \OPENSSL_RAW_DATA, $nonce, $tag, $aad, self::TAG_LENGTH);
            if ($ciphertext === false || \strlen($tag) !== self::TAG_LENGTH) {
                while (\openssl_error_string() !== false) {
                }
                throw new \RuntimeException('AES-256-GCM encryption failed');
            }

            return $ciphertext . $tag;
        } finally {
            Wipe::all($key);
        }
    }

    /**
     * RFC 9180 §5.3 `Context.Export(exporterContext, length)` of the base-mode context with
     * AEAD 0xffff: exporter_secret = LabeledExpand(secret, "exp", key_schedule_context, 48),
     * then LabeledExpand(exporter_secret, "sec", exporterContext, length), length <= 64.
     * `$suite` is the HPKE suite_id; only the tests pass another one (A.6 with AEAD 0x0002).
     */
    public static function exportWithSharedSecret(
        #[\SensitiveParameter]
        string $sharedSecret,
        string $info,
        string $exporterContext,
        int $length,
        string $suite = self::EXPORT_SUITE_ID,
    ): string {
        $context = self::context($info, $suite);
        $exporterSecret = self::secretExpand($sharedSecret, 'exp', $context, self::HASH_LENGTH, $suite);
        // HKDF-Expand only (the PRK is exporter_secret): T(i) = HMAC(PRK, T(i-1) || info || i).
        $expandInfo = \pack('n', $length) . self::VERSION . $suite . 'sec' . $exporterContext;
        $out = '';
        $block = '';
        for ($i = 1; \strlen($out) < $length; ++$i) {
            $block = \hash_hmac(self::HASH, $block . $expandInfo . \chr($i), $exporterSecret, true);
            $out .= $block;
        }
        Wipe::all($exporterSecret, $block);
        $secret = \substr($out, 0, $length);
        Wipe::all($out);

        return $secret;
    }

    /** key_schedule_context = mode || LabeledExtract("", "psk_id_hash", "") || LabeledExtract("", "info_hash", info). */
    private static function context(string $info, string $suite): string
    {
        $pskIdHash = \hash_hmac(self::HASH, self::VERSION . $suite . 'psk_id_hash', '', true);
        $infoHash = \hash_hmac(self::HASH, self::VERSION . $suite . 'info_hash' . $info, '', true);

        return self::MODE_BASE . $pskIdHash . $infoHash;
    }

    /** LabeledExpand(LabeledExtract(shared_secret, "secret", ""), label, context, L). */
    private static function secretExpand(#[\SensitiveParameter] string $sharedSecret, string $label, string $context, int $length, string $suite): string
    {
        return \hash_hkdf(
            self::HASH,
            self::VERSION . $suite . 'secret',
            $length,
            \pack('n', $length) . self::VERSION . $suite . $label . $context,
            $sharedSecret,
        );
    }
}
