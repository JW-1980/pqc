# jw-1980/pqc (PHP)

**Unaudited. Not for production** until the external cryptographic review of the pqc library
has taken place (functional design §9, §14 Q3). **The post-quantum halves in this package are
pure PHP from `paragonie/pqcrypto_compat` 0.4.0, which has never been independently audited and
makes no constant-time claim** (see "Limitations" below).

The PHP package of the pqc library: the **public** operations only, at security level 5
(functional design decision D12).

| Method | Does |
|---|---|
| `Pqc::seal(string $publicKey, string $purpose, string $aad, string $plaintext): string` | Encrypts to a recipient's 1665-byte MLKEM1024-P384 public key (suite `0x0002`: HPKE base mode, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM). Output is `strlen($plaintext) + 1683` bytes. |
| `Pqc::verify(string $publicKey, string $purpose, string $message, string $signature): void` | Verifies a composite ML-DSA-87 + ECDSA P-384 signature (suite `0x0103`, RFC 10073, 4637 to 4733 bytes) against a 2689-byte public key. Returns only if **both** halves verify; throws otherwise. |
| `Pqc::keyId(string $publicKey): string` | SHA-256 of a 1665- or 2689-byte public key (32 raw bytes). |
| `Pqc::checkKemPublicKey(string $publicKey): void` | Exactly the checks `seal` runs on a public key; throws `InvalidKey`. |
| `Pqc::checkSigPublicKey(string $publicKey): void` | Length and a valid uncompressed P-384 point; throws `InvalidKey`. |
| `Pqc::kemEncapsulateExport(string $publicKey, string $purpose, int $length): array` | `['encapsulation' => 1667 bytes, 'secret' => $length bytes]`, suite `0x0004` (HPKE exporter), `$length` 16 to 64. |

All arguments and results are raw byte strings. `purpose` is 1 to 255 bytes of printable ASCII
(`0x20`–`0x7e`), by convention `<product>/<use>/v<n>`; a message sealed or signed for one purpose
never opens or verifies under another. The level-3 suites `0x0001`, `0x0003` and `0x0101` are
retired: `verify` throws `UnsupportedSuite` for them (`Pqc::RETIRED_SUITE_IDS`).

## Why only public operations

The design (D6) forbids long-term private keys in PHP. Pure PHP cannot be constant-time, and the
servers that run PHP only store ciphertext and check signatures. So there is **no `open`, no
`sign`, no export decapsulation and no key generation** here. Open and sign with the Rust core
(native, the `pqc` CLI, or the WebAssembly/TypeScript package), where the private keys live.

## Limitations (read before use)

- **Unaudited pure-PHP post-quantum code.** ML-KEM-1024 encapsulation
  (`MLKem1024::encapsulateInternal`, including the FIPS 203 §7.2 encapsulation-key check in its
  key parser) and ML-DSA-87 verification (`Compat::mldsa87_verify`) come from
  `paragonie/pqcrypto_compat` 0.4.0. There is no audited alternative for PHP: libsodium (and the
  `sodium_crypto_kem_*` functions of PHP 8.6) implement X-Wing, not MLKEM1024-P384, and no PHP
  version ships ML-DSA. The package is checked against the Rust core on every contract vector,
  byte for byte for `seal` and `kemEncapsulateExport`, and against Wycheproof (below).
- **Ephemeral secrets in pure PHP.** `verify` handles only public data. `seal` and
  `kemEncapsulateExport` handle the ephemeral ML-KEM message `m`, the ML-KEM shared secret and the
  HPKE key schedule in PHP (the P-384 ephemeral key, ECDH and AES-GCM run in OpenSSL). A timing
  leak can at worst expose that one message or secret, to an attacker who can time this one call
  precisely. The package overwrites its own temporary strings (`Internal/Wipe.php`), which PHP
  cannot guarantee (copy-on-write, the engine's allocator).
- **OpenSSL accepts more point encodings than the contract.** OpenSSL 3 decodes compressed and
  hybrid P-384 points; this package checks the length and the `0x04` tag itself before it hands a
  point to OpenSSL, which then checks the coordinates and the curve equation.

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
| `seal` | purpose → public key length (1665) → ML-KEM encapsulation-key check → P-384 part an uncompressed curve point (all `InvalidKey`) → randomness |
| `kemEncapsulateExport` | purpose → length 16..64 (`InvalidLength`) → public key as in `seal` (`InvalidKey`) → randomness |
| `verify` | purpose → public key length (2689, `InvalidKey`) → shorter than 2 (`Malformed`) → suite ≠ `0x0103` (`UnsupportedSuite`) → length outside 4637..4733 (`Malformed`) → anything else, including an invalid P-384 key and non-strict DER, `VerifyFailed` |
| `checkKemPublicKey` / `checkSigPublicKey` | length → content (both `InvalidKey`) |
| `keyId` | length (`InvalidKey`) |

`RandomnessUnavailable` is thrown when `random_bytes` fails; all key checks run before any
randomness is drawn, as in the core. For large payloads, seal a random 32-byte content key and
encrypt the payload symmetrically yourself (the library does not define that outer format).

## Requirements

PHP ^8.3, 64-bit, **ext-openssl** (OpenSSL 3; developed with OpenSSL 3.0.13) and ext-hash. No
FFI, no other extension: works on shared hosting. ext-sodium is **not** used any more;
`paragonie/sodium_compat` is still installed as a dependency of `pqcrypto_compat` but not called.

### Performance

Measured on the development machine (Linux container, 4 vCPU, PHP 8.3.6 CLI, OpenSSL 3.0.13,
2026-12-09) with `php bench/bench.php 30`:

| Operation | opcache/JIT off: median (mean) | opcache + tracing JIT: median (mean) |
|---|---|---|
| `seal`, 32-byte plaintext | 14.2 ms (13.5 ms) | 8.7 ms (8.9 ms) |
| `seal`, 64 KiB plaintext | 7.9 ms (8.0 ms) | 9.1 ms (9.1 ms) |
| `verify` | 15.5 ms (16.0 ms) | 9.1 ms (9.0 ms) |

The first call in a fresh process (what a web request without persistent workers pays) took
12.0 ms for `seal` and 21.3–21.5 ms for `verify` in three runs, on top of autoloading. The numbers
vary between runs on a shared container; measure on your own host with the same script before
relying on them in a request path.

## What is implemented here and what comes from libraries

| Piece | Source |
|---|---|
| ML-KEM-1024 encapsulation, including the FIPS 203 §7.2 encapsulation-key (modulus) check | `paragonie/pqcrypto_compat` 0.4.0 (`MLKem1024::encapsulateInternal`) |
| P-384: point validation, ephemeral key from a scalar, ECDH, ECDSA-with-SHA384 verification | ext-openssl (`openssl_pkey_get_public`, `openssl_pkey_new`, `openssl_pkey_derive`, `openssl_verify`) |
| ML-DSA-87 verification | `paragonie/pqcrypto_compat` 0.4.0 (`Compat::mldsa87_verify` with the FIPS 204 context) |
| AES-256-GCM, SHA-384/512, SHA3-256, HMAC, HKDF | ext-openssl, ext-hash |
| MLKEM1024-P384 combiner (`src/Internal/MlKem1024P384.php`) | **written here**: `SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")` |
| RFC 9180 base-mode key schedule, single-shot seal and exporter (`src/Internal/Hpke.php`) | **written here** |
| Tag check of P-384 points, strict DER parser for ECDSA signatures (`src/Internal/P384.php`, `src/Internal/EcdsaP384.php`) | **written here** |
| RFC 10073 message representative `M'`, the framing, the checks | **written here** |

The combiner and the HPKE key schedule are written here because no maintained PHP library offers
MLKEM1024-P384. They are proven byte for byte: with the `encap_seed` of each seal and export
vector, this package reproduces the Rust core's bytes exactly (`tests/VectorsTest.php`); it
reproduces draft-ietf-hpke-pq-05 Appendix A.6 (`tests/HpkePqTest.php`); and messages sealed here
open in the Rust core (`tests/InteropTest.php`).

## Known differences from the Rust core

- **A P-384 scalar out of range.** If the 48 bytes of randomness for the ephemeral P-384 scalar are
  zero or not below the group order (probability below 2⁻¹⁸⁹), this package draws again (at most
  four draws in all); the Rust core panics. No vector can show this.
- **Check order inside `verify`.** This package checks the cheap ECDSA half before ML-DSA-87; the
  core checks ML-DSA first. Both give `VerifyFailed` for any failing half, so no result differs.

There is no other known difference: on every case of `vectors/pqc-v2.json`, including the P-384
encodings, the ECDSA DER edge cases and the retired suites, this package gives the core's result.

## Tests

```sh
composer install --prefer-source
cargo build -p pqc --example interop   # from the repository root; for the cross-implementation tests
vendor/bin/phpunit
```

Suites: `vectors` (all applicable cases of `vectors/pqc-v2.json` and the registry), `api`
(including `HpkePqTest`: draft-ietf-hpke-pq-05 Appendix A.6 and the combiner's binding of every
input), `wycheproof` (ML-DSA-87 verify, ML-KEM-1024
encapsulation keys and known answers, ECDSA P-384/SHA-384 through the strict DER parser and
OpenSSL, P-384 ECDH points, including all negative cases), `interop` (against the Rust core;
skipped with a reason if the helper is not built; `PQC_INTEROP_BIN` overrides its path).

Install with a Composer `vcs` repository on the GitHub repository; the root `composer.json` maps
to `packages/php/src`.
