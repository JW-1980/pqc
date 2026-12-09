<?php

declare(strict_types=1);

namespace Jw1980\Pqc;

use RuntimeException;
use Throwable;

/**
 * The only exception the public operations of this package throw for bad input, a failed
 * verification or a failed random generator. `$error` carries the stable error name.
 *
 * The message is fixed per error and never contains key, message or signature bytes.
 */
final class PqcException extends RuntimeException
{
    public function __construct(
        public readonly PqcError $error,
        ?Throwable $previous = null,
    ) {
        parent::__construct($error->message(), 0, $previous);
    }

    /** The stable error name, for example `VerifyFailed` (vectors/README.md). */
    public function errorName(): string
    {
        return $this->error->value;
    }
}
