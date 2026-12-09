<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

/**
 * The stable error names of the pqc library (functional design §6), as far as the public
 * operations of this package can produce them.
 *
 * The values equal the names in `vectors/pqc-v2.json` and `pqc::Error::name()` in the Rust
 * core. `OpenFailed` does not exist here: this package cannot open.
 */
enum PqcError: string
{
    /** The purpose is empty, longer than 255 bytes or not printable ASCII (0x20..0x7e). */
    case InvalidPurpose = 'InvalidPurpose';

    /**
     * A public key has the wrong length or fails its content checks: the ML-KEM part fails the
     * FIPS 203 encapsulation-key check (seal keys), or the P-384 part is not an uncompressed
     * (0x04) point on the curve (seal and signature keys).
     */
    case InvalidKey = 'InvalidKey';

    /** The first two bytes of a signature are not the built signature suite 0x0103 (the retired
     * suites 0x0001, 0x0003 and 0x0101 included). */
    case UnsupportedSuite = 'UnsupportedSuite';

    /** The signature is too short or its length is outside 4637..4733 bytes for suite 0x0103. */
    case Malformed = 'Malformed';

    /** Either half of the composite signature does not verify. */
    case VerifyFailed = 'VerifyFailed';

    /** The operating system's random generator failed. */
    case RandomnessUnavailable = 'RandomnessUnavailable';

    /** A requested secret length is outside 16 to 64 bytes (kemEncapsulateExport). */
    case InvalidLength = 'InvalidLength';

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
        };
    }
}
