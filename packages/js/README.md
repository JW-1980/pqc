# @jw-1980/pqc

**Unaudited. Not for production** (see `docs/status.md`).

TypeScript wrapper around the WebAssembly build of the `pqc` Rust core (`crates/pqc`,
binding `crates/pqc-wasm`). Two hybrid post-quantum operations, byte-identical with the
Rust core and the PHP package (`docs/functional-design.md`):

* **seal / open** (suite `0x0002`): HPKE base mode, single shot, MLKEM1024-P384
  (ML-KEM-1024 + NIST P-384, HPKE KEM `0x0051`) / HKDF-SHA384 / AES-256-GCM;
* **sign / verify** (suite `0x0104`): composite ML-DSA-87 + ECDSA P-521 with SHA-512 pre-hash,
  RFC 10073 `id-MLDSA87-ECDSA-P521-SHA512`, hedged ML-DSA signing, RFC 6979 ECDSA with fresh
  additional input.

Security level 5 (FD decision D12). The level-3 suites `0x0001`, `0x0003` and `0x0101` and the P-384 signature suite `0x0103` are
retired (`UnsupportedSuite`); their ids are exported as `RETIRED_SUITE_IDS`.

ESM only, strict TypeScript types, no runtime dependencies.

## Usage

```ts
import { init, kemGenerate, seal, open, sigGenerate, sign, verify, keyId, PqcError } from '@jw-1980/pqc';

await init(); // once, before anything else

// Seal to a recipient, open with the recipient's 32-byte seed.
const recipient = kemGenerate(); // { privateKey: 32 bytes, publicKey: 1665 bytes }
const purpose = 'example/backup/v1'; // 1–255 bytes of printable ASCII, string or Uint8Array
const aad = new TextEncoder().encode('file-42');
const sealed = seal(recipient.publicKey, purpose, aad, new TextEncoder().encode('hello'));
const plaintext = open(recipient.privateKey, purpose, aad, sealed);

// Sign and verify.
const signer = sigGenerate(); // { privateKey: 114 bytes, publicKey: 2725 bytes }
const signature = sign(signer.privateKey, purpose, new TextEncoder().encode('manifest'));
verify(signer.publicKey, purpose, new TextEncoder().encode('manifest'), signature); // throws if invalid

// Load stored keys: derive the public key from the stored seed.
// kemPublicKey(seed32) / sigPublicKey(private96); keyId(publicKey) = SHA-256 of the key.

try {
  open(recipient.privateKey, 'example/other/v1', aad, sealed);
} catch (e) {
  if (e instanceof PqcError && e.code === 'OpenFailed') {
    /* ... */
  }
}
```

| Function | Returns |
|---|---|
| `init(source?)` | `Promise<void>`; one shared promise, retried after a failure |
| `kemGenerate()` | `{ privateKey (32), publicKey (1665) }` |
| `kemPublicKey(seed)` | public key (1665) |
| `seal(publicKey, purpose, aad, plaintext)` | `00 02 ‖ enc (1665) ‖ ciphertext (plaintext + 16)` |
| `open(seed, purpose, aad, sealed)` | plaintext |
| `sigGenerate()` | `{ privateKey (114), publicKey (2725) }` |
| `sigPublicKey(privateKey)` | public key (2725) |
| `sign(privateKey, purpose, message)` | signature (4637–4768: `01 04 ‖ ML-DSA-87 (4627) ‖ ECDSA DER (8–139)`) |
| `verify(publicKey, purpose, message, signature)` | `void`; throws `PqcError` unless both halves verify |
| `keyId(publicKey)` | SHA-256 of a 1665- or 2725-byte public key (32) |

No deterministic seal or signing function is exported (FD §3).

All byte arguments must be `Uint8Array` (a Node.js `Buffer` or a `subarray` view is fine).
A purpose may also be a string; it is encoded as UTF-8, so any character outside printable
ASCII is rejected with `InvalidPurpose`. Inputs are never modified.

Constants (`SEAL_SUITE_ID`, `SIG_SUITE_ID`, `EXPORT_SUITE_ID`, `RETIRED_SUITE_IDS`,
`SEAL_PUBLIC_KEY_LENGTH`, `SEAL_OVERHEAD`, `SIG_SIGNATURE_MIN_LENGTH`, `SIG_SIGNATURE_MAX_LENGTH`, …) are exported and tested against `registry/suites.json`.

## External signer: the P-521 half in a WebCrypto key

For a composite key whose ECDSA P-521 half lives in a non-extractable WebCrypto key (RFC 10073 §3.2 allows
separate keystores), the package signs the ML-DSA-87 half itself and lets the `CryptoKey` sign `M'`:

```ts
import * as pqc from '@jw-1980/pqc';
await pqc.init();

// Once per composite key: a fresh P-521 key (never reuse one, RFC 10073 §9.3) and the ML-DSA seed.
const { privateKey: cryptoKey, point } = await pqc.generateWebCryptoSigningKey();
const ml = pqc.sigMldsaGenerate();                       // { privateKey: seed (32), publicKey (2592) }
const publicKey = pqc.sigPublicKeyFromParts(ml.publicKey, point);   // 2725 bytes, point checked

// Every signature: prepare (no signature yet), let WebCrypto sign M', then finish.
const prepared = pqc.signPrepare(publicKey, 'myapp/doc/v1', message);   // key, purpose, message fixed inside
const signature = await pqc.signWithWebCryptoKey(prepared, ml.privateKey, cryptoKey);
pqc.verify(publicKey, 'myapp/doc/v1', message, signature);
```

* `signPrepare` returns an opaque object whose only member is `messageRepresentative()` (`M'`). It holds
  no ML-DSA signature and no digest, and a later change of your `message` array has no effect.
* `signFinish(prepared, seed, rawSignature)` takes exactly 132 bytes `r || s` (what WebCrypto returns; DER
  is not recognised), works once (a second call, also a concurrent one, throws `ExternalSignerError`
  `AlreadyUsed`; the object is spent even if the call fails), and wipes its own copy of the seed in WebAssembly
  memory (your `Uint8Array` is yours to wipe). In the core the order is: seed against the public key, then
  the ECDSA signature, then ML-DSA, then the whole signature is verified, so no ML-DSA signature exists
  before the ECDSA half is known good (`docs/security.md` rule 1, FD §4.2a).
* `signWithWebCryptoKey` accepts a `CryptoKey` only if it is ECDSA P-521, `extractable === false` and its
  usages are exactly `['sign']`; it calls `subtle.sign({ name: 'ECDSA', hash: 'SHA-512' }, key, M')` itself
  (WebCrypto hashes by itself, so it receives `M'`, not a digest). A key of another curve, an extractable key
  or a different usage list is `ExternalSignerError` `KeyNotAllowed`.
* **No P-521, no fallback.** A runtime without ECDSA P-521 gives `ExternalSignerError` `P521Unsupported`
  (`NoWebCrypto` without `crypto.subtle`). The package never switches to another curve or to a software key
  on its own; the application decides.
* **Storing the seed.** Keep the 32-byte ML-DSA seed encrypted under a non-extractable AES-256-GCM
  `CryptoKey` (for example in IndexedDB) and decrypt it only for the call to `signFinish`.
  **This does not protect against XSS or any other script running in the page**: such code can call the same
  `CryptoKey` and the same functions. It protects against a copy of the stored data.
* **A fresh P-521 key per composite key,** and one test signature under that key's own purpose before you
  rely on it (the example above does this with `verify`). A P-521 key used for anything else breaks the
  composite's binding (RFC 10073 §9.3).
* Tests: `test/external-signer.test.ts` uses the real WebCrypto of Node.js 22.

## Errors

Every failed operation throws a `PqcError` whose `name` and `code` are one of the core's
stable names: `InvalidPurpose`, `InvalidKey`, `UnsupportedSuite`, `Malformed`,
`OpenFailed`, `VerifyFailed`, `RandomnessUnavailable`, `InvalidLength` (FD §6). `OpenFailed` does not say
why opening failed.

Arguments that are not a `Uint8Array` are rejected in TypeScript before WebAssembly is
called, with the name that fits the argument: a key or seed → `InvalidKey`, a purpose that
is neither string nor bytes → `InvalidPurpose`, anything else (aad, plaintext, message,
sealed, signature) → `Malformed`. These type checks run before the core's own checks, so
when a call has a wrongly *typed* argument *and* another error, the type error wins; with
correctly typed arguments the core's error order of `vectors/README.md` applies exactly.

Calling an operation before `init()` has completed throws a plain `Error` (not a
`PqcError`): it is a programming error, not one of the library's results.

## Loading the WebAssembly module

`init()` without arguments loads `wasm/pqc_wasm_bg.wasm` relative to the package:

* **Browsers and bundlers** fetch it from `new URL('../wasm/pqc_wasm_bg.wasm',
  import.meta.url)`. Checked with Vite 8.4.2 (dev server and production build, package
  installed from the `npm pack` tarball) in headless Chrome without any Vite configuration.
  With a symlinked local install (`npm install ../path`, workspaces) the Vite dev server
  needs that path in `server.fs.allow`. A server must send the file as `application/wasm`
  for streaming compilation (otherwise the glue falls back to a slower path and warns).
* **Node.js 22** (any `file:` URL) reads the file with `node:fs/promises`.
* Anything else: pass the module yourself, `init(bytes | URL | Response | WebAssembly.Module)`.

Randomness comes from `crypto.getRandomValues` (browsers; `globalThis.crypto` in Node.js).
If it is missing or fails, operations throw `RandomnessUnavailable`; there is no fallback.

## Security notes

* **Secret-key operations run inside WebAssembly**, in the Rust core; this package never
  handles key material in JavaScript beyond passing bytes in and out.
* **WebAssembly is not a constant-time guarantee.** The core uses portable (non-SIMD)
  backends, and the engine's JIT may still introduce timing differences. This residual risk
  is stated in `docs/security.md`.
* **JavaScript copies of secrets cannot be wiped by the library.** Seeds and private keys
  you pass in, the `privateKey` arrays returned by `kemGenerate`/`sigGenerate`, and the
  plaintext returned by `open` are ordinary `Uint8Array`s, which the garbage collector may
  copy or keep. You may overwrite them yourself (`array.fill(0)`) when done; that is
  best effort.
* Inside WebAssembly: secret inputs (seeds, private keys, the plaintext given to `seal`)
  are copied into WebAssembly memory by the `wasm-bindgen` glue and wiped by the binding
  before they are freed; generated private keys and opened plaintext are wiped after being
  copied out; the core wipes its seeds and shared secrets on drop. Intermediate buffers
  that dependency crates allocate and free without wiping may leave fragments in
  WebAssembly linear memory, which lives as long as the module instance.
* **Signatures are not strongly unforgeable**: the ECDSA half accepts high S (RFC 10073 allows
  it), so a valid signature can be re-encoded into another valid one. Never use signature bytes
  as identifiers.
* Not reviewed by an external cryptographer (FD §9, §14 Q3).

## Building

The generated WebAssembly and glue are **not committed**; build them:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked   # must equal the crate pin
cd packages/js
npm ci
npm run build      # cargo (release, portable --cfg flags) → wasm-bindgen → tsc
npm test           # node:test, Node.js 22
npm run typecheck  # type-checks the tests
```

`scripts/build.mjs` reads the four portable-backend `--cfg` flags from the workspace's
`.cargo/config.toml` and passes exactly those through `CARGO_ENCODED_RUSTFLAGS`, so a
`RUSTFLAGS` in the environment cannot replace them; it refuses to run if the
`wasm-bindgen` CLI version differs from the crate pinned in `crates/pqc-wasm/Cargo.toml`,
builds with `cargo --locked`, and prints the size and SHA-256 of the resulting `.wasm`.

## Tests

`npm test` runs, in Node.js 22 against the built package:

* every case of `vectors/pqc-v2.json` (seal and export success cases by sealing or
  encapsulating afresh and opening with the matching seed, all other cases exactly; every error
  case by name; every retired suite id gives `UnsupportedSuite`);
* round trips with fresh randomness (two seals and two signatures of the same input differ);
* cross-implementation checks with `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`
  and `@noble/ciphers` (devDependencies, test-only): draft-ietf-hpke-pq-05 Appendix A.6
  through noble's `ml_kem1024_p384` and an independent RFC 9180 key schedule, MLKEM1024-P384
  public keys, byte-exact reproduction of the vector seal outputs, seal/open in both directions,
  and composite ML-DSA-87 + ECDSA P-521 signatures verified independently (and made
  independently and verified by the core);
* negative tests at the JavaScript boundary (wrong types and lengths, every bit flip in a
  sealed message, truncations, unknown suites, half-valid signatures);
* the constants against `registry/suites.json`.

## Key checks and shared-secret export

* `checkKemPublicKey(pk)` / `checkSigPublicKey(pk)` throw `InvalidKey` for a key `seal` or a
  strict verifier would refuse. Seal keys are `ML-KEM-1024 ek (1568) || P-384 point (97)`,
  signature keys `ML-DSA-87 pk (2592) || P-521 point (133)`; points only uncompressed
  (`04 || x || y`) and on the curve.
* `kemEncapsulateExport(pk, purpose, length)` returns `{ encapsulation, secret }` (suite
  `0x0004`, HPKE exporter, `length` 16 to 64, encapsulation 1667 bytes); `kemDecapsulateExport(seed, purpose,
  encapsulation, length)` returns the same secret. Unauthenticated and implicitly rejected:
  confirm the secret before use (`docs/security.md`).
* Packaging: `npm pack` runs the reproducible build (`prepack`) and gives a complete tarball.
