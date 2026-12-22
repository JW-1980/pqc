/**
 * `@jw-1980/pqc`: hybrid post-quantum seal/open (HPKE MLKEM1024-P384 / HKDF-SHA384 /
 * AES-256-GCM, suite `0x0002`) and sign/verify (RFC 10073 ML-DSA-87 + ECDSA P-521, suite
 * `0x0104`), security level 5 (decision D12). The suite ids `0x0001`, `0x0003`, `0x0101`
 * and `0x0103` (ML-DSA-87 + ECDSA P-384) are retired and refused with `UnsupportedSuite`.
 *
 * Every operation runs in the WebAssembly build of the Rust core (`crates/pqc-wasm`);
 * this module only checks argument types, converts the purpose and maps errors to
 * {@link PqcError}. Call {@link init} once (and await it) before any other function.
 *
 * @module
 */
import initWasm, * as wasm from '../wasm/pqc_wasm.js';
import { PqcError, isPqcErrorName, type PqcErrorName } from './errors.js';

export * from './constants.js';
export { PqcError, PQC_ERROR_NAMES, isPqcErrorName, type PqcErrorName } from './errors.js';

/** A key pair: the private key (a seed) and the raw public key. */
export interface KeyPair {
  /** Private key: a 32-byte seed for seal keys, 114 bytes (ML-DSA-87 seed 32 || ECPrivateKey DER 82) for signing keys. Keep secret. */
  readonly privateKey: Uint8Array;
  /** Raw public key: 1665 bytes for seal keys, 2725 bytes for signing keys. */
  readonly publicKey: Uint8Array;
}

/** A purpose label: 1 to 255 bytes of printable ASCII (`0x20`–`0x7e`), as bytes or a string. */
export type Purpose = Uint8Array | string;

/**
 * Where to load the WebAssembly module from. Without it, `init()` loads
 * `wasm/pqc_wasm_bg.wasm` next to this package: with `fetch` in a browser or bundler, and
 * from the file system when the package is loaded from a `file:` URL (Node.js 22).
 */
export type InitSource = URL | string | Response | BufferSource | WebAssembly.Module;

let loading: Promise<void> | undefined;
let ready = false;

/**
 * Loads and instantiates the WebAssembly module. Safe to call more than once; every call
 * returns the same promise. A failed load can be retried.
 */
export function init(source?: InitSource): Promise<void> {
  if (loading === undefined) {
    loading = load(source).then(
      () => {
        ready = true;
      },
      (error: unknown) => {
        loading = undefined;
        throw error;
      },
    );
  }
  return loading;
}

/** True once {@link init} has completed. */
export function isReady(): boolean {
  return ready;
}

interface FileReader {
  readFile(path: URL): Promise<Uint8Array>;
}

async function load(source: InitSource | undefined): Promise<void> {
  let moduleOrPath: InitSource | Promise<Response> = source ?? new URL('../wasm/pqc_wasm_bg.wasm', import.meta.url);
  if (moduleOrPath instanceof URL && moduleOrPath.protocol === 'file:') {
    // Node.js (and other runtimes with node:fs) cannot fetch file: URLs. The specifier is
    // a variable so that browser bundlers leave this branch alone.
    const specifier = 'node:fs/promises';
    const fs = (await import(/* @vite-ignore */ specifier)) as FileReader;
    moduleOrPath = await fs.readFile(moduleOrPath);
  }
  await initWasm({ module_or_path: moduleOrPath });
}

function requireReady(): void {
  if (!ready) {
    throw new Error('@jw-1980/pqc: call and await init() before using the library');
  }
}

function isBytes(value: unknown): value is Uint8Array {
  return value instanceof Uint8Array || Object.prototype.toString.call(value) === '[object Uint8Array]';
}

/** Rejects anything that is not a `Uint8Array` with the error that fits the argument. */
function bytes(value: unknown, error: PqcErrorName, what: string): Uint8Array {
  if (!isBytes(value)) {
    throw new PqcError(error, `${what} must be a Uint8Array`);
  }
  return value;
}

const encoder = new TextEncoder();

/**
 * A string purpose is encoded as UTF-8; any character outside printable ASCII then yields
 * bytes the core rejects with `InvalidPurpose`.
 */
function purposeBytes(value: unknown): Uint8Array {
  if (typeof value === 'string') {
    return encoder.encode(value);
  }
  return bytes(value, 'InvalidPurpose', 'purpose');
}

/** Runs a WebAssembly call and turns a core error into a {@link PqcError}. */
function call<T>(operation: () => T): T {
  requireReady();
  try {
    return operation();
  } catch (error) {
    if (error instanceof Error && isPqcErrorName(error.name)) {
      throw new PqcError(error.name, error.message);
    }
    throw error;
  }
}

function keyPair(pair: unknown[]): KeyPair {
  return { privateKey: pair[0] as Uint8Array, publicKey: pair[1] as Uint8Array };
}

/** Generates a seal key pair: a fresh 32-byte private seed and its 1665-byte public key. */
export function kemGenerate(): KeyPair {
  return keyPair(call(() => wasm.kemGenerate()));
}

/** Derives the 1665-byte seal public key from a 32-byte private seed (how a stored key is loaded). */
export function kemPublicKey(seed: Uint8Array): Uint8Array {
  const s = bytes(seed, 'InvalidKey', 'seed');
  return call(() => wasm.kemPublicKey(s));
}

/**
 * Seals `plaintext` to `publicKey` for `purpose`, authenticating `aad` as well (FD §4.1).
 * Output: `00 02 || enc (1665) || ciphertext (plaintext + 16)`.
 */
export function seal(publicKey: Uint8Array, purpose: Purpose, aad: Uint8Array, plaintext: Uint8Array): Uint8Array {
  const p = purposeBytes(purpose);
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  const a = bytes(aad, 'Malformed', 'aad');
  const m = bytes(plaintext, 'Malformed', 'plaintext');
  return call(() => wasm.seal(k, p, a, m));
}

/**
 * Opens a sealed message with the recipient's 32-byte private seed. Every failure after the
 * purpose, key and header checks is `OpenFailed`, whatever its cause.
 */
export function open(seed: Uint8Array, purpose: Purpose, aad: Uint8Array, sealed: Uint8Array): Uint8Array {
  const p = purposeBytes(purpose);
  const s = bytes(seed, 'InvalidKey', 'seed');
  const a = bytes(aad, 'Malformed', 'aad');
  const c = bytes(sealed, 'Malformed', 'sealed');
  return call(() => wasm.open(s, p, a, c));
}

/** Generates a signing key pair: a fresh 114-byte private key and its 2725-byte public key. */
export function sigGenerate(): KeyPair {
  return keyPair(call(() => wasm.sigGenerate()));
}

/** Derives the 2725-byte signature public key from a 114-byte private key. */
export function sigPublicKey(privateKey: Uint8Array): Uint8Array {
  const k = bytes(privateKey, 'InvalidKey', 'privateKey');
  return call(() => wasm.sigPublicKey(k));
}

/** Signs `message` for `purpose` (hedged ML-DSA-87 + ECDSA P-521, FD §4.2). Output: 4637 to
 * 4768 bytes (the DER ECDSA signature varies in length). */
export function sign(privateKey: Uint8Array, purpose: Purpose, message: Uint8Array): Uint8Array {
  const p = purposeBytes(purpose);
  const k = bytes(privateKey, 'InvalidKey', 'privateKey');
  const m = bytes(message, 'Malformed', 'message');
  return call(() => wasm.sign(k, p, m));
}

/**
 * Verifies a composite signature. Returns normally if both halves verify; otherwise throws
 * a {@link PqcError} (`VerifyFailed`, or `InvalidPurpose`/`InvalidKey`/`UnsupportedSuite`/
 * `Malformed` for bad input).
 */
export function verify(publicKey: Uint8Array, purpose: Purpose, message: Uint8Array, signature: Uint8Array): void {
  const p = purposeBytes(purpose);
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  const m = bytes(message, 'Malformed', 'message');
  const s = bytes(signature, 'Malformed', 'signature');
  call(() => wasm.verify(k, p, m, s));
}

/** Key id: SHA-256 of a 1665- or 2725-byte public key (FD §4.3); other lengths are `InvalidKey`. */
export function keyId(publicKey: Uint8Array): Uint8Array {
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  return call(() => wasm.keyId(k));
}

/**
 * Checks a 1665-byte seal public key (ML-KEM-1024 encapsulation key 1568 || uncompressed
 * P-384 point 97) without using it: exactly the checks of {@link seal} (ML-KEM modulus check;
 * P-384 tag `0x04`, on the curve, not the identity). Throws `InvalidKey` if it fails.
 */
export function checkKemPublicKey(publicKey: Uint8Array): void {
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  call(() => wasm.checkKemPublicKey(k));
}

/**
 * Checks a 2725-byte signature public key without using it: length, and a P-521 part that
 * is an uncompressed (`0x04`) point on the curve. Throws `InvalidKey` if it fails.
 */
export function checkSigPublicKey(publicKey: Uint8Array): void {
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  call(() => wasm.checkSigPublicKey(k));
}

/** The result of {@link kemEncapsulateExport}. */
export interface ExportedSecret {
  /** Send this to the recipient: `00 04 || enc (1665)`, 1667 bytes. */
  readonly encapsulation: Uint8Array;
  /** The shared secret (16 to 64 bytes). Keep secret. */
  readonly secret: Uint8Array;
}

function exportLength(length: unknown): number {
  if (typeof length !== 'number' || !Number.isSafeInteger(length) || length < 0) {
    throw new PqcError('InvalidLength', 'length must be an integer from 16 to 64');
  }
  return length;
}

/**
 * Establishes a fresh shared secret of `length` bytes (16 to 64) with the holder of
 * `publicKey`, for `purpose` (suite `0x0004`, RFC 9180 exporter). No sender authentication.
 */
export function kemEncapsulateExport(publicKey: Uint8Array, purpose: Purpose, length: number): ExportedSecret {
  const p = purposeBytes(purpose);
  const n = exportLength(length);
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  const pair = call(() => wasm.kemEncapsulateExport(k, p, n)) as unknown[];
  return { encapsulation: pair[0] as Uint8Array, secret: pair[1] as Uint8Array };
}

/**
 * Recovers the secret of {@link kemEncapsulateExport} with the recipient's 32-byte seed. A
 * tampered ML-KEM part does not throw: it yields an unrelated secret (implicit rejection),
 * so confirm the secret before relying on it. A P-384 part that is not a curve point throws
 * `OpenFailed`.
 */
export function kemDecapsulateExport(
  seed: Uint8Array,
  purpose: Purpose,
  encapsulation: Uint8Array,
  length: number,
): Uint8Array {
  const p = purposeBytes(purpose);
  const n = exportLength(length);
  const s = bytes(seed, 'InvalidKey', 'seed');
  const e = bytes(encapsulation, 'Malformed', 'encapsulation');
  return call(() => wasm.kemDecapsulateExport(s, p, e, n));
}
