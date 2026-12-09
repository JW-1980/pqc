<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

/**
 * The stable error names of the pqc library (functional design §6), as far as the public
 * operations of this package can produce them.
 *
 * The values equal the names in `vectors/pqc-v1.json` and `pqc::Error::name()` in the Rust
 * core. `OpenFailed` does not exist here: this package cannot open.
 */
enum PqcError: string
{
    /** The purpose is empty, longer than 255 bytes or not printable ASCII (0x20..0x7e). */
    case InvalidPurpose = 'InvalidPurpose';

    /**
     * A public key has the wrong length or fails its content checks: the ML-KEM part fails the
     * FIPS 203 encapsulation-key check or the X25519 part is a low-order point (seal keys), or
     * the Ed25519 part is not a point of the prime-order subgroup (signature keys).
     */
    case InvalidKey = 'InvalidKey';

    /** The first two bytes of a signature are not the built signature suite 0x0101. */
    case UnsupportedSuite = 'UnsupportedSuite';

    /** The signature is too short or has the wrong length for its suite. */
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
