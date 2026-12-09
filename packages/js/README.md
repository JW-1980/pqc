# @jw-1980/pqc

**Unaudited. Not for production** (see `docs/status.md`).

TypeScript wrapper around the WebAssembly build of the `pqc` Rust core (`crates/pqc`,
binding `crates/pqc-wasm`). Two hybrid post-quantum operations, byte-identical with the
Rust core and the PHP package (`docs/functional-design.md`):

* **seal / open** (suite `0x0001`): HPKE base mode, single shot, X-Wing (ML-KEM-768 +
  X25519) / HKDF-SHA256 / ChaCha20-Poly1305;
* **sign / verify** (suite `0x0101`): composite ML-DSA-65 + Ed25519 with SHA-512 pre-hash,
  RFC 10073 `MLDSA65-Ed25519-SHA512`, hedged ML-DSA signing.

ESM only, strict TypeScript types, no runtime dependencies.

## Usage

```ts
import { init, kemGenerate, seal, open, sigGenerate, sign, verify, keyId, PqcError } from '@jw-1980/pqc';

await init(); // once, before anything else

// Seal to a recipient, open with the recipient's 32-byte seed.
const recipient = kemGenerate(); // { privateKey: 32 bytes, publicKey: 1216 bytes }
const purpose = 'example/backup/v1'; // 1–255 bytes of printable ASCII, string or Uint8Array
const aad = new TextEncoder().encode('file-42');
const sealed = seal(recipient.publicKey, purpose, aad, new TextEncoder().encode('hello'));
const plaintext = open(recipient.privateKey, purpose, aad, sealed);

// Sign and verify.
const signer = sigGenerate(); // { privateKey: 64 bytes, publicKey: 1984 bytes }
const signature = sign(signer.privateKey, purpose, new TextEncoder().encode('manifest'));
verify(signer.publicKey, purpose, new TextEncoder().encode('manifest'), signature); // throws if invalid

// Load stored keys: derive the public key from the stored seed.
// kemPublicKey(seed32) / sigPublicKey(private64); keyId(publicKey) = SHA-256 of the key.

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
| `kemGenerate()` | `{ privateKey (32), publicKey (1216) }` |
| `kemPublicKey(seed)` | public key (1216) |
| `seal(publicKey, purpose, aad, plaintext)` | `00 01 ‖ enc (1120) ‖ ciphertext (plaintext + 16)` |
| `open(seed, purpose, aad, sealed)` | plaintext |
| `sigGenerate()` | `{ privateKey (64), publicKey (1984) }` |
| `sigPublicKey(privateKey)` | public key (1984) |
| `sign(privateKey, purpose, message)` | signature (3375) |
| `verify(publicKey, purpose, message, signature)` | `void`; throws `PqcError` unless both halves verify |
| `keyId(publicKey)` | SHA-256 of a 1216- or 1984-byte public key (32) |

No deterministic seal or signing function is exported (FD §3).

All byte arguments must be `Uint8Array` (a Node.js `Buffer` or a `subarray` view is fine).
A purpose may also be a string; it is encoded as UTF-8, so any character outside printable
ASCII is rejected with `InvalidPurpose`. Inputs are never modified.

Constants (`SEAL_SUITE_ID`, `SIG_SUITE_ID`, `SEAL_PUBLIC_KEY_LENGTH`, `SEAL_OVERHEAD`,
`SIG_SIGNATURE_LENGTH`, …) are exported and tested against `registry/suites.json`.

## Errors

Every failed operation throws a `PqcError` whose `name` and `code` are one of the core's
stable names: `InvalidPurpose`, `InvalidKey`, `UnsupportedSuite`, `Malformed`,
`OpenFailed`, `VerifyFailed`, `RandomnessUnavailable` (FD §6). `OpenFailed` does not say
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

`scripts/build.mjs` reads the five portable-backend `--cfg` flags from the workspace's
`.cargo/config.toml` and passes exactly those through `CARGO_ENCODED_RUSTFLAGS`, so a
`RUSTFLAGS` in the environment cannot replace them; it refuses to run if the
`wasm-bindgen` CLI version differs from the crate pinned in `crates/pqc-wasm/Cargo.toml`,
builds with `cargo --locked`, and prints the size and SHA-256 of the resulting `.wasm`.

## Tests

`npm test` runs, in Node.js 22 against the built package:

* every case of `vectors/pqc-v1.json` (seal success cases by sealing afresh and opening with
  the matching seed, all other cases exactly; every error case by name);
* round trips with fresh randomness (two seals and two signatures of the same input differ);
* cross-implementation checks with `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`
  and `@noble/ciphers` (devDependencies, test-only): X-Wing public keys, byte-exact
  reproduction of the vector seal outputs with an independent RFC 9180 key schedule,
  seal/open in both directions, and composite signatures verified independently (and
  made independently and verified by the core);
* negative tests at the JavaScript boundary (wrong types and lengths, every bit flip in a
  sealed message, truncations, unknown suites, half-valid signatures);
* the constants against `registry/suites.json`.

## Key checks and shared-secret export

* `checkKemPublicKey(pk)` / `checkSigPublicKey(pk)` throw `InvalidKey` for a key `seal` or a
  strict verifier would refuse. Seal keys are `ML-KEM-768 ek || X25519` (X-Wing order).
* `kemEncapsulateExport(pk, purpose, length)` returns `{ encapsulation, secret }` (suite
  `0x0003`, HPKE exporter, `length` 16 to 64); `kemDecapsulateExport(seed, purpose,
  encapsulation, length)` returns the same secret. Unauthenticated and implicitly rejected:
  confirm the secret before use (`docs/security.md`).
* Packaging: `npm pack` runs the reproducible build (`prepack`) and gives a complete tarball.
