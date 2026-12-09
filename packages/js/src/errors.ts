/** The stable error names of the core (`pqc::Error::name`, FD §6 and §7). */
export const PQC_ERROR_NAMES = [
  'InvalidPurpose',
  'InvalidKey',
  'UnsupportedSuite',
  'Malformed',
  'OpenFailed',
  'VerifyFailed',
  'RandomnessUnavailable',
  'InvalidLength',
] as const;

/** One of the stable error names. */
export type PqcErrorName = (typeof PQC_ERROR_NAMES)[number];

const NAMES: ReadonlySet<string> = new Set(PQC_ERROR_NAMES);

/** True if `value` is one of the stable error names. */
export function isPqcErrorName(value: unknown): value is PqcErrorName {
  return typeof value === 'string' && NAMES.has(value);
}

/**
 * The only error this package throws for a failed operation. `name` and `code` are both
 * the stable error name; `OpenFailed` deliberately does not say why opening failed.
 */
export class PqcError extends Error {
  /** The stable error name (same as `code`). */
  override readonly name: PqcErrorName;
  /** The stable error name (same as `name`). */
  readonly code: PqcErrorName;

  constructor(code: PqcErrorName, message?: string) {
    super(message ?? code);
    this.name = code;
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
