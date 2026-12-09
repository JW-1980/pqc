# jw-1980/pqc (PHP)

**Unaudited. Not for production** until the external cryptographic review of the pqc library
has taken place (functional design §9, §14 Q3).

The PHP package of the pqc library: the **public** operations only.

| Method | Does |
|---|---|
| `Pqc::seal(string $publicKey, string $purpose, string $aad, string $plaintext): string` | Encrypts to a recipient's 1216-byte X-Wing public key (suite `0x0001`: HPKE base mode, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305). Output is `strlen($plaintext) + 1138` bytes. |
| `Pqc::verify(string $publicKey, string $purpose, string $message, string $signature): void` | Verifies a 3375-byte composite ML-DSA-65 + Ed25519 signature (suite `0x0101`, RFC 10073) against a 1984-byte public key. Returns only if **both** halves verify; throws otherwise. |
| `Pqc::keyId(string $publicKey): string` | SHA-256 of a 1216- or 1984-byte public key (32 raw bytes). |

All arguments and results are raw byte strings. `purpose` is 1 to 255 bytes of printable ASCII
(`0x20`–`0x7e`), by convention `<product>/<use>/v<n>`; a message sealed or signed for one purpose
never opens or verifies under another.

## Why only public operations

The design (D6) forbids long-term post-quantum private keys in PHP. Pure PHP cannot be
constant-time, and the servers that run PHP only store ciphertext and check signatures. So
there is **no `open`, no `sign` and no key generation** here. Open and sign with the Rust core
(native, or the WebAssembly/TypeScript package), where the private keys live.

The primitives used here are pure PHP (`paragonie/pqcrypto_compat` for ML-KEM-768 and ML-DSA-65)
plus ext-sodium (X25519, Ed25519, ChaCha20-Poly1305). `pqcrypto_compat` has **never been
independently audited** and makes **no constant-time claim**. That is acceptable for these two
operations because no long-term secret is involved:

- `verify` handles only public data (public key, message, signature).
- `seal` handles two secrets: the ephemeral encapsulation randomness, used once and thrown
  away, and the plaintext, which the PHP process already holds anyway. A timing leak of the
  ephemeral secret can at worst expose that one message, to an attacker who can time this one
  call precisely.

## Usage

```php
use Jw1980\Pqc\Pqc;
use Jw1980\Pqc\PqcException;

// Seal to a recipient (their public key is stored with the data's context).
$sealed = Pqc::seal($recipientPublicKey, 'boekhouder/server-backup/v3', $header, $backupKey);

// Verify a signature made off-server by the Rust core. There is no boolean to forget:
try {
    Pqc::verify($signerPublicKey, 'boekhouder/policy-bundle/v1', $bundle, $signature);
} catch (PqcException $e) {
    // $e->errorName(): InvalidPurpose | InvalidKey | UnsupportedSuite | Malformed | VerifyFailed
    reject($e->errorName());
    return;
}
use_bundle($bundle); // reached only when both halves verified
```

Errors are one final exception class, `PqcException`, with a stable name
(`$e->error`, a `PqcError` enum; `$e->errorName()` gives the string). The names and the order in
which inputs are checked are those of the Rust core (`vectors/README.md`, *Error precedence*):

| Operation | Order |
|---|---|
| `seal` | purpose → public key length → key content: ML-KEM encapsulation-key check, X25519 half not a low-order point (`InvalidKey`) |
| `verify` | purpose → public key length → shorter than 2 (`Malformed`) → suite ≠ `0x0101` (`UnsupportedSuite`) → length ≠ 3375 (`Malformed`) → anything else `VerifyFailed` |
| `keyId` | length (`InvalidKey`) |

`RandomnessUnavailable` is thrown when `random_bytes` fails. For large payloads, seal a random
32-byte content key and encrypt the payload symmetrically yourself (the library does not
define that outer format).

## Requirements and backends

PHP ^8.3, 64-bit, ext-sodium, ext-hash. No FFI, no other extension: works on shared hosting.

`Pqc::sealBackend()` says which X-Wing implementation is used; the bytes are the same:

- `native`: PHP >= 8.6 built against libsodium >= 1.0.22 has `sodium_crypto_kem_enc`
  (X-Wing). It is used only when that function is an *internal* function, because
  `paragonie/sodium_compat` (a dependency of `pqcrypto_compat`) defines a userland polyfill of
  the same name on older PHP. This backend is covered by a test that is skipped where it does
  not exist (it was skipped on the development machine: PHP 8.3.6, libsodium 1.0.18).
- `pqcrypto_compat`: everything else (or `ext-pqcrypto` if that extension happens to be
  loaded; `pqcrypto_compat` defers to it automatically).

ML-DSA-65 verification always uses `pqcrypto_compat`'s pure PHP (no PHP version ships ML-DSA).

### Performance

Measured on the development machine (Linux container, 4 vCPU, PHP 8.3.6 CLI, libsodium
1.0.18, backend `pqcrypto_compat`, 2026-12-09) with `php bench/bench.php 50`:

| Operation | opcache/JIT off: median (mean) | opcache + tracing JIT: median (mean) |
|---|---|---|
| `seal`, 32-byte plaintext | 3.1 ms (3.7 ms) | 3.6 ms (4.1 ms) |
| `seal`, 64 KiB plaintext | 3.2 ms (3.8 ms) | 3.8 ms (3.8 ms) |
| `verify` | 9.0 ms (10.5 ms) | 5.3 ms (5.2 ms) |

The first call in a fresh process (what a web request without persistent workers pays) took
6.7–11 ms for `seal` and 15–25 ms for `verify` in three runs, on top of autoloading. Measure
on your own host with the same script before relying on these numbers in a request path.

## What is implemented here and what comes from libraries

| Piece | Source |
|---|---|
| ML-KEM-768 encapsulation, including the FIPS 203 §7.2 encapsulation-key (modulus) check | `paragonie/pqcrypto_compat` 0.4.0 (`Compat::xwing_encaps`; the check is in its key parser) |
| X-Wing combiner | `paragonie/pqcrypto_compat` 0.4.0 |
| X25519 | ext-sodium (called by `pqcrypto_compat`) |
| ML-DSA-65 verification | `paragonie/pqcrypto_compat` 0.4.0 (`Compat::mldsa65_verify` with the FIPS 204 context) |
| Ed25519 verification | ext-sodium `sodium_crypto_sign_verify_detached` |
| ChaCha20-Poly1305, SHA-256/512, HMAC, HKDF | ext-sodium, ext-hash (`hash_hkdf`, `hash_hmac`) |
| RFC 9180 base-mode key schedule and single-shot seal (`src/Internal/Hpke.php`) | **written here**, about 40 lines |
| RFC 10073 message representative `M'`, the framing, the checks | **written here** |

The HPKE key schedule is written here because `paragonie/hpke` 0.8.0, which does support
X-Wing with ChaCha20-Poly1305, requires ext-gmp and two ECC libraries that shared hosting
cannot be assumed to have. The key schedule is proven byte for byte: with the `encap_seed` of
each seal vector, this package reproduces the Rust core's `sealed` bytes exactly
(`tests/VectorsTest.php`), and messages sealed here open in the Rust core
(`tests/InteropTest.php`).

## Known difference from the Rust core

**Random-generator failure together with an invalid key.** `pqcrypto_compat` draws the
encapsulation randomness before it checks the key content, so if `random_bytes` fails *and* the key
content is invalid, this package reports `RandomnessUnavailable` where the core reports
`InvalidKey`. The length checks still come first.

There is no other known difference. In particular, a public key whose X25519 half is a low-order
point (all-zero X25519 shared secret) is refused with `InvalidKey` here (ext-sodium throws) and in
the Rust core (functional design §7), and the Ed25519 rule of `verify` (libsodium's
`sodium_crypto_sign_verify_detached`) gives the same answers as the core on every edge case of the
contract vectors (`verify/ed-*`). That last agreement depends on the libsodium version of the host:
libsodium's unreleased `master` branch uses the cofactored Ed25519 equation and would accept three
of those cases. `VectorsTest::testEd25519StrictnessMatchesTheCore` fails on such a host and names
the libsodium version (`docs/security.md`, "Ed25519 rule").

## Tests

```sh
composer install --prefer-source
cargo build -p pqc --example interop   # from the repository root; for the cross-implementation tests
vendor/bin/phpunit
```

Suites: `vectors` (all applicable cases of `vectors/pqc-v1.json` and the registry), `api`,
`wycheproof` (ML-DSA-65 verify and ML-KEM-768 encapsulation keys, including all negative
cases), `interop` (against the Rust core; skipped with a reason if the helper is not built;
`PQC_INTEROP_BIN` overrides its path).

## Key checks and shared-secret export

`Pqc::checkKemPublicKey()` and `Pqc::checkSigPublicKey()` validate stored public keys (seal keys are
`ML-KEM-768 ek || X25519`, X-Wing order). `Pqc::kemEncapsulateExport($pk, $purpose, $length)` returns
the 1122-byte encapsulation and a secret of 16 to 64 bytes (suite `0x0003`); decapsulation needs a
private key and is not in this package. Install with a Composer `vcs` repository on the GitHub
repository; the root `composer.json` maps to `packages/php/src`.
