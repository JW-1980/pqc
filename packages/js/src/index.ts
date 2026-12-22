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

// ---------------------------------------------------------------------------------------
// External ECDSA P-521 signer (FD §4.2a, RFC 10073 §3.2, §9.2.1, §9.3)

/** Length of a raw ECDSA P-521 signature `r || s` (IEEE P1363, as WebCrypto returns it). */
export const RAW_ECDSA_SIGNATURE_LENGTH = 132;

/** Failures of the external-signer helpers that are not core errors. */
export type ExternalSignerErrorCode =
  | 'KeyNotAllowed'
  | 'NoWebCrypto'
  | 'P521Unsupported'
  | 'AlreadyUsed'
  | 'BadArgument';

/**
 * Thrown by {@link signWithWebCryptoKey}, {@link generateWebCryptoSigningKey} and
 * {@link signFinish} for a misuse that is not a core error: a key that is not allowed, a
 * runtime without WebCrypto or without ECDSA P-521 (this package never falls back to
 * another curve or to a software key by itself: the application decides), a prepared
 * signature used twice, or a wrong argument type.
 */
export class ExternalSignerError extends Error {
  /** Which misuse it was. */
  readonly code: ExternalSignerErrorCode;

  constructor(code: ExternalSignerErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'ExternalSignerError';
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

const preparedState = new WeakMap<object, { inner: wasm.PreparedSignature | undefined; m: Uint8Array }>();

/**
 * The state between {@link signPrepare} and {@link signFinish}. It is opaque: the public key,
 * purpose and message are fixed inside WebAssembly memory, and the only readable member is
 * {@link PreparedSignature.messageRepresentative}. It holds no ML-DSA signature (none is made
 * before the ECDSA half has been checked) and exposes no digest. It can be finished once.
 */
export class PreparedSignature {
  /** @internal Use {@link signPrepare}. */
  constructor(token: symbol, inner: wasm.PreparedSignature, m: Uint8Array) {
    if (token !== internalToken) {
      throw new ExternalSignerError('BadArgument', 'use signPrepare() to create a PreparedSignature');
    }
    preparedState.set(this, { inner, m });
  }

  /** `M'` (RFC 10073 §3.2), a fresh copy: the external signer signs these bytes with SHA-512. */
  messageRepresentative(): Uint8Array {
    const state = preparedState.get(this);
    if (state === undefined) {
      throw new ExternalSignerError('BadArgument', 'not a PreparedSignature');
    }
    return state.m.slice();
  }

  /** Shows no content. */
  toString(): string {
    return 'PreparedSignature';
  }

  /** Shows no content. */
  toJSON(): string {
    return 'PreparedSignature';
  }
}

const internalToken = Symbol('PreparedSignature');

/** Generates the ML-DSA-87 half of a composite key: a fresh 32-byte seed and its 2592-byte public key. */
export function sigMldsaGenerate(): KeyPair {
  return keyPair(call(() => wasm.sigMldsaGenerate()));
}

/** The 2592-byte ML-DSA-87 public key of a 32-byte seed. */
export function sigMldsaPublicKey(seed: Uint8Array): Uint8Array {
  const s = bytes(seed, 'InvalidKey', 'seed');
  return call(() => wasm.sigMldsaPublicKey(s));
}

/**
 * Builds the 2725-byte composite public key from the ML-DSA-87 public key (2592 bytes) and the
 * external key's uncompressed P-521 point (133 bytes, tag `0x04`). The point is checked
 * (tag, coordinates below p, curve equation); a failure is `InvalidKey`.
 */
export function sigPublicKeyFromParts(mldsaPublicKey: Uint8Array, p521Point: Uint8Array): Uint8Array {
  const a = bytes(mldsaPublicKey, 'InvalidKey', 'mldsaPublicKey');
  const b = bytes(p521Point, 'InvalidKey', 'p521Point');
  return call(() => wasm.sigPublicKeyFromParts(a, b));
}

/**
 * Step one of signing with an external ECDSA P-521 key: checks `purpose` and the composite
 * `publicKey`, copies the message into WebAssembly memory (a later change of `message` has
 * no effect) and returns the opaque {@link PreparedSignature}. No signature is made.
 */
export function signPrepare(publicKey: Uint8Array, purpose: Purpose, message: Uint8Array): PreparedSignature {
  const p = purposeBytes(purpose);
  const k = bytes(publicKey, 'InvalidKey', 'publicKey');
  const m = bytes(message, 'Malformed', 'message');
  const inner = call(() => wasm.signPrepare(k, p, m));
  return new PreparedSignature(internalToken, inner, inner.messageRepresentative());
}

function takePrepared(prepared: unknown): wasm.PreparedSignature {
  const state = typeof prepared === 'object' && prepared !== null ? preparedState.get(prepared) : undefined;
  if (state === undefined) {
    throw new ExternalSignerError('BadArgument', 'prepared must come from signPrepare()');
  }
  const inner = state.inner;
  if (inner === undefined) {
    throw new ExternalSignerError('AlreadyUsed', 'the prepared signature was already used');
  }
  state.inner = undefined;
  return inner;
}

function finishWith(inner: wasm.PreparedSignature, seed: Uint8Array, raw: Uint8Array): Uint8Array {
  try {
    return call(() => wasm.signFinish(inner, seed, raw));
  } finally {
    inner.free();
  }
}

/**
 * Step two: combines the ECDSA signature of the external key over `M'` with the ML-DSA-87
 * half made here from `seed`. In this order the core checks that the seed belongs to the
 * ML-DSA half of the public key given to {@link signPrepare} (`InvalidKey`), parses the ECDSA
 * signature and verifies it (`Malformed`, `VerifyFailed`), signs with ML-DSA only then, and
 * verifies the whole. `rawSignature` must be exactly 132 bytes `r || s` (what WebCrypto
 * returns); DER is not recognised. One use: the prepared signature is spent by a call that reaches
 * the core, also when that call fails; a wrong argument type or length (`seed`, `rawSignature`) is
 * refused first and does not spend it. The seed is copied into WebAssembly memory and that copy is wiped;
 * the caller's own array is the caller's to wipe.
 */
export function signFinish(prepared: PreparedSignature, seed: Uint8Array, rawSignature: Uint8Array): Uint8Array {
  const s = bytes(seed, 'InvalidKey', 'seed');
  const r = bytes(rawSignature, 'Malformed', 'rawSignature');
  if (r.length !== RAW_ECDSA_SIGNATURE_LENGTH) {
    throw new PqcError('Malformed', `rawSignature must be exactly ${RAW_ECDSA_SIGNATURE_LENGTH} bytes (r || s)`);
  }
  return finishWith(takePrepared(prepared), s, r);
}

/** The signing parameters of the only key WebCrypto may sign the composite's `M'` with. */
const WEBCRYPTO_ALGORITHM = { name: 'ECDSA', hash: 'SHA-512' } as const;

function defaultSubtle(): SubtleCrypto {
  const subtle = (globalThis as { crypto?: { subtle?: SubtleCrypto } }).crypto?.subtle;
  if (subtle === undefined) {
    throw new ExternalSignerError('NoWebCrypto', 'WebCrypto (crypto.subtle) is not available in this runtime');
  }
  return subtle;
}

function checkSigningKey(key: unknown): CryptoKey {
  const k = key as Partial<CryptoKey> | null;
  const curve = (k?.algorithm as Partial<EcKeyAlgorithm> | undefined)?.namedCurve;
  if (
    typeof k !== 'object' ||
    k === null ||
    k.type !== 'private' ||
    k.algorithm?.name !== 'ECDSA' ||
    curve !== 'P-521' ||
    k.extractable !== false ||
    !Array.isArray(k.usages) ||
    k.usages.length !== 1 ||
    k.usages[0] !== 'sign'
  ) {
    throw new ExternalSignerError(
      'KeyNotAllowed',
      'the key must be a private ECDSA P-521 CryptoKey that is not extractable and has only the "sign" usage',
    );
  }
  return key as CryptoKey;
}

/**
 * Generates a P-521 signing key in WebCrypto for one composite key: a private `CryptoKey`
 * (not extractable, usage `sign` only) and its 133-byte uncompressed point. Use a fresh key
 * for every composite key and make a test signature under that key's own purpose before
 * relying on it (FD §4.2a). If the runtime has no ECDSA P-521 this throws
 * `ExternalSignerError('P521Unsupported')`; nothing falls back to another curve.
 */
export async function generateWebCryptoSigningKey(
  subtle: SubtleCrypto = defaultSubtle(),
): Promise<{ privateKey: CryptoKey; point: Uint8Array }> {
  let pair: CryptoKeyPair;
  try {
    pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, false, ['sign', 'verify']);
  } catch (error) {
    if (error instanceof Error && (error.name === 'NotSupportedError' || error.name === 'SyntaxError')) {
      throw new ExternalSignerError('P521Unsupported', 'this runtime does not support ECDSA P-521 in WebCrypto', {
        cause: error,
      });
    }
    throw error;
  }
  const point = new Uint8Array(await subtle.exportKey('raw', pair.publicKey));
  return { privateKey: checkSigningKey(pair.privateKey), point };
}

/**
 * Finishes a signature with a WebCrypto key. The key is accepted only if it is a private
 * ECDSA P-521 `CryptoKey` that is not extractable and whose usages are exactly `['sign']`
 * (else `ExternalSignerError('KeyNotAllowed')`). This function itself calls
 * `subtle.sign({ name: 'ECDSA', hash: 'SHA-512' }, key, M')`: WebCrypto hashes by itself, so
 * it receives `M'` and not a digest. `prepared` is claimed before the first `await`, so a
 * second finish of the same value, also a concurrent one, throws `AlreadyUsed`; it is spent
 * even if the signer fails. A runtime that rejects the key's algorithm gives
 * `ExternalSignerError('P521Unsupported')`: there is no fallback, the application decides.
 */
export async function signWithWebCryptoKey(
  prepared: PreparedSignature,
  seed: Uint8Array,
  key: CryptoKey,
  subtle?: SubtleCrypto,
): Promise<Uint8Array> {
  // Own copy of the seed: the caller's array may be changed or wiped while the signer awaits, and
  // this function never changes it.
  const s = bytes(seed, 'InvalidKey', 'seed').slice();
  try {
    const checked = checkSigningKey(key);
    const webCrypto = subtle ?? defaultSubtle();
    const state = typeof prepared === 'object' && prepared !== null ? preparedState.get(prepared) : undefined;
    if (state === undefined) {
      throw new ExternalSignerError('BadArgument', 'prepared must come from signPrepare()');
    }
    const mPrime = state.m.slice();
    const inner = takePrepared(prepared);
    let raw: Uint8Array;
    try {
      raw = new Uint8Array(await webCrypto.sign(WEBCRYPTO_ALGORITHM, checked, mPrime));
    } catch (error) {
      inner.free();
      if (error instanceof Error && error.name === 'NotSupportedError') {
        throw new ExternalSignerError('P521Unsupported', 'this runtime cannot sign with ECDSA P-521 / SHA-512', {
          cause: error,
        });
      }
      throw error;
    }
    if (raw.length !== RAW_ECDSA_SIGNATURE_LENGTH) {
      inner.free();
      throw new PqcError('Malformed', `the signer returned ${raw.length} bytes, expected ${RAW_ECDSA_SIGNATURE_LENGTH} (r || s)`);
    }
    return finishWith(inner, s, raw);
  } finally {
    s.fill(0);
  }
}
