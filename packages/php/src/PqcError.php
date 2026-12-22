<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

/**
 * The stable error names of the pqc library (functional design §6), as far as the public
 * operations of this package can produce them.
 *
 * The values equal the names in `vectors/pqc-v2.json` and `pqc::Error::name()` in the Rust
 * core. `OpenFailed` does not exist here: this package cannot open. `EnvironmentUnsupported`
 * exists only here: the PHP runtime lacks a capability this package needs (review L5-2).
 */
enum PqcError: string
{
    /** The purpose is empty, longer than 255 bytes or not printable ASCII (0x20..0x7e). */
    case InvalidPurpose = 'InvalidPurpose';

    /**
     * A public key has the wrong length or fails its content checks: the ML-KEM part fails the
     * FIPS 203 encapsulation-key check (seal keys), or the P-384 part (seal keys) or the P-521 part
     * (signature keys) is not an uncompressed (0x04) point on the curve.
     */
    case InvalidKey = 'InvalidKey';

    /** The first two bytes of a signature are not the built signature suite 0x0104 (the retired
     * suites 0x0001, 0x0003, 0x0101 and 0x0103 included). */
    case UnsupportedSuite = 'UnsupportedSuite';

    /** The signature is too short or its length is outside 4637..4768 bytes for suite 0x0104. */
    case Malformed = 'Malformed';

    /** Either half of the composite signature does not verify. */
    case VerifyFailed = 'VerifyFailed';

    /** The operating system's random generator failed. */
    case RandomnessUnavailable = 'RandomnessUnavailable';

    /** A requested secret length is outside 16 to 64 bytes (kemEncapsulateExport). */
    case InvalidLength = 'InvalidLength';

    /**
     * PHP only: the runtime fails the self-test of the capabilities this package delegates to
     * ext-openssl and ext-hash (OpenSSL 3 or later, P-384 known answers and point validation,
     * AES-256-GCM, SHA3-256, HMAC-SHA-384/512). Thrown by every operation except `keyId`,
     * before any input is checked.
     */
    case EnvironmentUnsupported = 'EnvironmentUnsupported';

    public function message(): string
    {
        return match ($this) {
            self::InvalidPurpose => 'invalid purpose label',
            self::InvalidKey => 'invalid key',
            self::UnsupportedSuite => 'unsupported suite',
            self::Malformed => 'malformed input',
            self::VerifyFailed => 'signature verification failed',
            self::RandomnessUnavailable => 'random generator unavailable',
            self::InvalidLength => 'invalid secret length',
            self::EnvironmentUnsupported => 'unsupported PHP or OpenSSL environment',
        };
    }
}
