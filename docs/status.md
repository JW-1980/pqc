# Status

**Unaudited. Not for production.**

- **No external cryptographic review** of the design or of any of the three implementations
  has taken place. The only review is a sceptical internal read-only review of the level-3 build
  of 9 December 2026 (findings F1–F15 below) and a sceptical internal read-only review of the
  level-5 rebuild of the same day (decision D12; findings L5-1 to L5-12 below). Neither replaces an
  external one.
- **The RustCrypto backends are unaudited**: `hpke` 0.15.2 (with its MLKEM1024-P384), `ml-kem`
  0.3.7, `ml-dsa` 0.1.3, `p384` 0.14.0, `p521` 0.14.1 and `aes-gcm` 0.11.1 have no published third-party audit
  known to this project (`docs/security.md` has the `p521` advisory and yank findings).
- **The PHP package's post-quantum halves are unaudited pure PHP** (`paragonie/pqcrypto_compat`
  0.4.0: ML-KEM-1024 encapsulation, ML-DSA-87 verification), used for public operations only;
  there is no audited PHP alternative for MLKEM1024-P384 (FD §14 Q4).

This file says what exists and what was run. A result is listed as run only if it was run and
seen in the session named; everything else is under "Not run".

## What exists

| Part | Path | What |
|---|---|---|
| Rust core | `crates/pqc` | `seal`/`open` (suite `0x0002`: HPKE base mode, MLKEM1024-P384, HKDF-SHA384, AES-256-GCM), `sign`/`verify` (suite `0x0104`: RFC 10073 `id-MLDSA87-ECDSA-P521-SHA512`; the earlier P-384 suite `0x0103` is retired), the external-signer API for an ECDSA key in a keystore (`sig_mldsa_*`, `sig_public_key_from_parts`, `sign_prepare`, `sign_finish`; Rust core, WebAssembly and TypeScript with a WebCrypto helper; not in PHP), key generation, `key_id`, `check_kem_public_key`/`check_sig_public_key`, shared-secret export (suite `0x0004`, HPKE exporter); retired suites `0x0001`, `0x0003`, `0x0101` give `UnsupportedSuite`; `hazmat` feature with deterministic variants for tests |
| WebAssembly binding | `crates/pqc-wasm` | the core compiled to `wasm32-unknown-unknown` with `wasm-bindgen` 0.2.130 |
| TypeScript package | `packages/js` (`@jw-1980/pqc`) | typed wrapper around the WebAssembly build; tests include independent oracles on `@noble/post-quantum` 0.8.0 (`ml_kem1024_p384`, ML-DSA-87) and `@noble/curves` 2.5.0 (P-521), test-only |
| PHP package | `packages/php` (`jw-1980/pqc`) | public operations only (`seal`, `verify`, `keyId`, `checkKemPublicKey`, `checkSigPublicKey`, `kemEncapsulateExport`), installable from the root `composer.json`, independent of the Rust code: ML-KEM-1024 and ML-DSA-87 via `paragonie/pqcrypto_compat`, P-384 and AES-256-GCM via ext-openssl; own HPKE key schedule, combiner, strict DER parser; runtime self-test of the OpenSSL capabilities (`EnvironmentUnsupported`); ext-sodium optional (only its native `sodium_memzero`). No native post-quantum backend |
| CLI | `crates/pqc-cli` | binary `pqc`: key generation (secrets written with mode 0600, never printed), public-key, check, key-id, seal, open (`--out` creates the plaintext file with mode 0600 and refuses an existing file unless `--force`; on Windows no ACL is set), sign, verify |
| Contract vectors | `vectors/pqc-v2.json` (schema `pqc-vectors-v2`) | 233 cases (verify 62, open 43, kem_decapsulate_export 31, seal 24, check_kem_public_key 16, kem_encapsulate_export 16, check_sig_public_key 14, sig_public_key 12, key_id 6, kem_public_key 5, sign 4), generated only by `cargo run -p pqc --example gen-vectors`; `pqc-v1.json` removed |
| Registry | `registry/suites.json` (schema `pqc-suites-v2`) | built, reserved and retired suites with sizes |
| Third-party vectors | `vectors/third-party/` | draft-ietf-hpke-pq-05 Appendix A.6; RFC 10073 (`id-MLDSA87-ECDSA-P521-SHA512`); Wycheproof ML-KEM-1024, ML-DSA-87, ECDSA P-521/SHA-512, P-384 and P-521 ECDH points; NIST ACVP ML-KEM-1024 and ML-DSA-87 (provenance and SHA-256 in each README) |
| Checks | `tools/verify.sh` | every local check of all three packages (below); exits 2 ("INCOMPLETE") when a toolchain is missing |
| CI | `.github/workflows/ci.yml` | job `verify`: `tools/verify.sh` on `ubuntu-latest`; job `php`: the PHP suite in the official `php:8.3-cli`, `php:8.4-cli` and `php:8.5-cli` images, each with and without ext-sodium (`tools/php-in-docker.sh`). Results on GitHub: see the commit's check runs |

## Run in this session (2026-12-27: NIST ACVP vectors, robustness tests)

Linux x86-64, Rust 1.100.1 (stable), PHP 8.3.6, `CARGO_INCREMENTAL=0`. No change to the wire format, the
algorithms, the public API or any file under `src/`.

| Check | Result |
|---|---|
| `cargo fmt --all --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings` | both clean |
| `cargo test --workspace --all-features` | 117 passed, 0 failed, 0 ignored |
| NIST ACVP in Rust (`crates/pqc/tests/acvp.rs`) | all 327 vendored tests give NIST's result: ML-KEM-1024 key generation 25, encapsulation 50, decapsulation 52, encapsulation-key check 20, decapsulation-key check 20; ML-DSA-87 key generation 25, signing 90 (byte for byte), verification 45. They run against `ml-kem` and `ml-dsa`, the crates pqc uses; this is **not** a CAVP/ACVP validation. HashML-DSA and signing from expanded private keys are not covered (`vectors/third-party/acvp/README.md`) |
| NIST ACVP in PHP (`tests/AcvpTest.php`) | 30 of the 45 verifications (external and internal; external mu has no entry point there), encapsulation 50, encapsulation-key check 20: all give NIST's result |
| Robustness tests (`crates/pqc/tests/robustness.rs`, 8 tests; `crates/pqc-verify/tests/robustness.rs`, 3 tests) | passed: no panic and no wrong acceptance. Random, truncated, extended and bit-flipped inputs for `open`, `kem_decapsulate_export`, `verify`, the public-key checks, the ECDSA DER and raw readers and the private-key parser, compared with rules written out in the tests. 300 rounds per test. In `crates/pqc` the input generator is deterministic, but the ciphertexts and signatures it alters are randomised per run; `PQC_FUZZ_ROUNDS` and `PQC_FUZZ_SEED` apply to that crate only. The `pqc-verify` tests are fully deterministic with fixed seeds |
| PHP: `vendor/bin/pint --test`, `vendor/bin/phpunit --fail-on-skipped` with the Rust interop helper | pint passed; OK, 201 tests, 4980 assertions, none skipped |

Not run in this session: the JavaScript package (not touched), clippy for wasm32, the run with default
features only, the run without the workspace `--cfg` flags, the MSRV check, `cargo audit`, other PHP versions,
mutation checks of the new tests.

## Run in this session (2026-12-22, PQC-AF-31: signature suite 0x0104, ML-DSA-87 + ECDSA P-521)

Everything below was run in this session on Linux x86-64 (PHP 8.3.6, OpenSSL 3.0.13, Node 22, Rust with
`CARGO_INCREMENTAL=0`). The sections after this one describe the earlier P-384 build of 9 December and are
history, not the current state; where they name suite `0x0103`, sizes of 96/2689/4733 bytes or the 226
vectors, the P-521 build replaces them.

| Check | Result |
|---|---|
| `cargo fmt --all --check` | clean |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo clippy -p pqc -p pqc-wasm --target wasm32-unknown-unknown -- -D warnings` | both clean |
| `cargo test --workspace --all-features` | exit 0, no failed test (all targets of the workspace, 98 test binaries/doc-test groups, 0 failed; `external_signer` has 9 tests, the unit test `scalar_is_drawn_apart_from_the_seed_and_redrawn_when_out_of_range` is new) |
| `cargo test --workspace` (default features) | run before the external-signer rework (first version of 2026-12-22); not repeated after it |
| Crypto-crate feature sets, shipped build against test build (`tools/verify.sh`, review F2 check, run by hand) | identical for 43 crates (after the dev-dependency `p384` lost its `ecdsa` feature, which no test uses any more) |
| RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P521-SHA512` | Rust: `tests/rfc10073.rs` and the unit test of `src/sig.rs` (empty ctx): public key from the RFC's private key equals the RFC's, the RFC signature verifies, DER re-encoding is byte-identical. PHP: `tests/Rfc10073Test.php`. JavaScript: via the vector file. `pk`, `sk`, `s`, `sWithContext` equal the RFC text (compared 2026-12-22) |
| Wycheproof `ecdsa_secp521r1_sha512_test.json` (542 cases) | Rust and PHP accept exactly the 232 valid and refuse the 310 invalid cases |
| Wycheproof `ecdh_secp521r1_ecpoint_test.json` (661 cases) | Rust: every operation (632 valid points accepted, 29 refused, including the compressed `acceptable` one); PHP: `P521::publicKey` |
| `cargo run -p pqc --example gen-vectors` and `tests/vectors.rs` | 233 cases regenerated; the committed file reproduces byte for byte; every case gives its expected result in Rust |
| JavaScript: `node scripts/build.mjs` (wasm-bindgen CLI 0.2.130), `npm run typecheck`, `npm test` | build ok (wasm 699348 bytes, sha256 f7ef9640...); typecheck clean; 299 passed, 0 failed, of which 13 in `test/external-signer.test.ts` with the real WebCrypto of Node 22 |
| JavaScript independent oracle (`@noble/post-quantum` ML-DSA-87 and `@noble/curves` `p521`, sharing no code with RustCrypto) | agrees on public-key derivation, on every verify case of the vector file, on core signatures and on signatures made by noble |
| PHP: `vendor/bin/phpunit` with the Rust interop helper (`PQC_INTEROP_BIN`) | OK, 198 tests, 4794 assertions, none skipped; `vendor/bin/pint --test` passed |
| Mutation checks of the follow-up | `sign_finish` without the seed-against-public-key check makes `external_signer::wrong_seed_key_m_prime_and_inputs_are_refused` fail; a scalar derived from the seed makes the unit test of `sig_generate` fail; in the JavaScript package removing the extractable rule, the one-use claim, or the usages rule each makes `external-signer.test.ts` test 7 or 4 fail (the usages rule on key-shaped objects, since Node never makes a P-521 private key with other usages) |
| Follow-up R1-R4 (2026-12-22) | Rust: `cargo test -p pqc --all-features --lib --test external_signer` ok (9 + 9), clippy `-p pqc --all-targets --all-features -D warnings` clean; JS rebuilt, typecheck clean, 300 passed. Mutations: ML-DSA randomness set to zero, and the early `ecdsa_verify` removed, each make `finish_hedges_and_draws_randomness_only_after_the_ecdsa_check` fail; no seed copy in `signWithWebCryptoKey`, and spending the prepared value before the argument check, each make the JS tests fail. Not repeated: the full workspace test and the PHP suite (only README text changed there) |
| Mutation check (first version) | `sign_finish` without its final `verify` makes `external_signer::wrong_key_wrong_m_prime_and_wrong_inputs_are_refused` fail; removing the explicit `0x04` tag test of `ecdsa_public_key` makes no test fail, because `sec1`'s `from_sec1_bytes` already refuses the hybrid tags (the explicit check is kept as defence in depth) |

Not run in this session: a PHP version of the external signer (there is none), a test of the external signer against a real Android Keystore or Windows CNG key (not available here), `cargo audit` (not installed), the MSRV toolchain check, the run without the
workspace `--cfg` flags, PHP 8.4/8.5 and the Docker images, the CI jobs (GitHub Actions does not run), a
timing or constant-time measurement of any backend, and any cross-check with OpenSSL's composite provider,
Bouncy Castle or .NET `CompositeMLDsa`: OpenSSL here is 3.0.13 (no ML-DSA), and no JVM or .NET toolchain was
looked for. The noble oracle above is the independent implementation that was available.

## Run in this session (2026-12-09, level-5 rebuild)

Environment: Linux container (x86_64, 4 vCPU); rustc 1.97.0 (2d8144b78 2026-07-07), cargo 1.97.0;
rustc 1.88.0 for the MSRV check; Node.js 22.23.5, npm 10.9.9; wasm-bindgen 0.2.130; PHP 8.3.6
with OpenSSL 3.0.13; Composer 2.8.12; cargo-audit 0.23.0.

### `tools/verify.sh`, end to end

Run finished 2026-12-09 03:05:46Z: **exit 0, "verify.sh: all checks passed"**, nothing skipped. A
second full run after the last code change of this session (one Rust unit-test assertion, one PHP
test) is recorded below under "Final run".

| Step | Result |
|---|---|
| `cargo fmt --all --check` | no differences |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | no warnings |
| `cargo clippy -p pqc -p pqc-wasm --target wasm32-unknown-unknown -- -D warnings` | no warnings |
| `cargo test --workspace --all-features` (workspace `--cfg` flags) | **80 passed**, 0 failed, 0 ignored (table below) |
| `cargo build -p pqc` and `cargo test --workspace` (default features only) | 80 passed, 0 failed |
| `cargo test -p pqc --all-features` without the workspace `--cfg` flags (separate target dir) | 73 passed, 0 failed; the script checked that pqc's rustc command line carried none of the four flags |
| feature sets of the crypto crates, `cargo tree -e normal,features` vs `-e normal,dev,features` | identical for 43 crates (F2) |
| `cargo build -p pqc --target wasm32-unknown-unknown --release` | built |
| `cargo build -p pqc --example interop` | built |
| `cargo +1.88 check -p pqc -p pqc-cli` | succeeded (1.87 and older not tried) |
| `cargo audit` | 92 crates scanned against 1629 advisories: no vulnerability, exit 0 |
| `npm --prefix packages/js ci`, build, typecheck, `npm test` | **279 passed**, 0 failed, 0 skipped; `npm ci`: 0 vulnerabilities |
| `composer install`, `vendor/bin/pint --test`, `vendor/bin/phpunit` | pint passed; **180 tests, 3865 assertions, OK** (interop tests ran, none skipped) |

**Final run** after the last code change, finished 2026-12-09 03:15Z: **exit 0, "verify.sh: all
checks passed"**, nothing skipped; the same Rust counts (36 `test result: ok` lines over the three
Rust runs, none failed), JavaScript 279 passed / 0 failed / 0 skipped, PHP **181 tests, 3875
assertions, OK**, feature sets identical for 43 crates, `cargo audit` clean (92 crates).

Rust tests per target (workspace-flags run):

| Target | Passed | What |
|---|---|---|
| lib unit tests | 6 | purpose bounds; RFC 10073 Appendix D message representatives; prefix and label bytes; the RFC's empty-ctx signature; strict DER parser; strict private-key form |
| `tests/api.rs` | 24 | round trips and sizes, every error path and its precedence, every flipped byte and truncation, one valid and one invalid half in both orders, invalid P-384 keys in `verify`, FD §9.4 negative list |
| `tests/checks.rs` | 6 | generated keys pass; lengths and kinds; swapped layout refused; Wycheproof invalid-curve points in every operation; P-384 part rules; `M'` pre-hash |
| `tests/export.rs` | 6 | oracle exporter reproduces the A.6 exports; A.6 keys through suite `0x0004`; every length; implicit rejection and binding; export and seal frames not interchangeable; errors |
| `tests/hpke_pq.rs` | 6 | draft-ietf-hpke-pq-05 A.6: ciphersuite ids, keys, `enc` through the real `pqc::seal` path (`hazmat::seal_with_encap_seed`), independent combiner, all encryptions and exports through hpke, independent key schedule |
| `tests/registry.rs` | 6 | `registry/suites.json` against constants and real sizes; retired and reserved ids refused |
| `tests/rfc10073.rs` | 6 | RFC 10073 `id-MLDSA87-ECDSA-P521-SHA512`: sizes, public key from private key, signature with context, the RFC's high-S ECDSA half and its low-S form both verify, signing with the RFC key, hedging |
| `tests/vectors.rs` | 3 | regenerating `pqc-v2.json` reproduces it byte for byte; all 226 cases give their expected result; listed keys and signatures consistent |
| `tests/wycheproof.rs` | 9 | ML-KEM-1024 (keygen from seed, decaps, encaps, encapsulation keys through `pqc::seal`: 133 accepted, 136 refused with 116 modulus failures), ML-DSA-87 (sign from seed, verify), ECDSA P-521/SHA-512 through the strict DER parser (232 valid, 310 invalid, all as the file says), P-384 and P-521 ECDH points (P-521: 632 valid, 29 invalid) |
| `crates/pqc-cli` `tests/cli.rs` | 8 | CLI round trips, 0600 private keys and `open --out` plaintext files, refusal paths, contract vectors |
| doctest | 1 | crate example |

The JavaScript and PHP suites each run every vector of `pqc-v2.json`; the PHP package reproduces
every seal and export success case byte for byte from its `encap_seed`.

### Mutation checks (this session, by hand, reverted afterwards)

Rust: `cargo test -p pqc --all-features --no-fail-fast` per mutation (script in the session
scratchpad). The combiner mutations were made in a copy of `hpke` 0.15.2 (the code under test)
used through a temporary `[patch.crates-io]`; `Cargo.toml` and `Cargo.lock` were restored from
copies afterwards, and the unmutated copy passed all 10 test targets as a control.

| Mutation | Result |
|---|---|
| `check_sig_public_key`: P-384 point validation skipped (off-curve, invalid-curve, wrong tag accepted) | 5 tests failed (`vectors::every_case…`, `vectors::regeneration…`, `checks::p384_part_rules`, `checks::wycheproof_points_in_every_operation`, `api::verify_rejects_p384_key_that_is_not_a_point`) |
| explicit tag-`0x04` check in `ecdsa_public_key` removed | **not caught**: equivalent mutant — `p384`'s `from_sec1_bytes` refuses a 97-byte string with any other tag itself (all `*-p384-tag-*` and `*-hybrid-tag` vectors still pass); the explicit check stays as defence against a dependency change |
| DER: trailing byte inside the SEQUENCE allowed | first **not caught**; a unit-test assertion was added (`sig::tests::der_parser_is_strict`), then caught |
| DER: non-minimal leading zero allowed | 3 failed (`der_parser_is_strict`, `vectors::every_case…`, `vectors::regeneration…`) |
| DER: negative INTEGER allowed | 2 failed (`der_parser_is_strict`, `wycheproof::ecdsa_secp384r1_sha384_strict_der`) |
| DER: SEQUENCE length not matched to the input | 3 failed (Wycheproof ECDSA, both vector tests) |
| `verify` rejects high S (contract: accept) | 5 failed (Wycheproof ECDSA, vectors, RFC 10073 tests) |
| `sign`: low-S normalisation removed | 2 failed (`rfc10073::sign_from_vector_private_key`, `api::verify_errors_in_order`) |
| private key: `ECPrivateKey` prefix not checked | 3 failed (`private_key_form_is_strict`, both vector tests) |
| private key: curve-OID suffix not checked | 3 failed (same) |
| hpke combiner: `ct_T` dropped | 5 failed (`hpke_pq::a6_encapsulation_through_pqc_seal`, `hpke_pq::a6_encryptions_and_exports_through_hpke`, `export::a6_keys_through_the_export_suite`, both vector tests) |
| hpke combiner: `ek_T` dropped | 5 failed (same) |
| hpke combiner: label dropped | 5 failed (same) |

PHP: `vendor/bin/phpunit` per mutation.

| Mutation | Result |
|---|---|
| `P384::publicKey`: tag-`0x04` check removed (OpenSSL decides alone) | 5 failed: every `*-p384-hybrid-tag` vector of `seal`, `kemEncapsulateExport` and both checks, and `ApiTest::testInvalidP384PartsAreRefused` — OpenSSL 3.0.13 accepts the hybrid encoding |
| `EcdsaP384::verify`: strict DER parser skipped (OpenSSL parses alone) | **not caught**: OpenSSL 3.0.13's `openssl_verify` refused every non-DER and out-of-range case of the vectors and of Wycheproof by itself; the parser stays as defence against an OpenSSL that is laxer |
| DER: trailing byte inside the SEQUENCE / non-minimal zero / negative INTEGER / `r`, `s` range check removed | each caught only by the new `ApiTest::testEcdsaDerParserIsStrict` (1 failure each); without that test they would have survived, because OpenSSL refuses the same inputs in `verify` |
| combiner: `ct_T`, `ek_T`, label or `ss_T` dropped | 12 failed each (`HpkePqTest::testEncapsulationFromIkmE`, `InteropTest::testPhpSealsRustOpens`, every seal and export success vector) |

### Agreement between implementations

On all 226 vectors, including the P-384 encodings, the ECDSA DER edge cases and the retired
suites, the Rust core, the WebAssembly/TypeScript package and the PHP package give the same
result. **No disagreement between the bindings was found.** The JavaScript oracles
(`@noble/post-quantum` 0.8.0 `ml_kem1024_p384` with an independent RFC 9180 key schedule,
`@noble/curves` P-384, noble ML-DSA-87) reproduce draft-ietf-hpke-pq-05 A.6, reproduce the vector
seals byte for byte, open the core's seals, verify the core's signatures (which are low S) and make
signatures the core verifies; noble's DER decoding agreed with the core on every `verify/ecdsa-*`
case.

## Run after the level-5 review fixes (2026-12-09)

Same environment as above, plus Docker 29.9.3 with the official images `php:8.3-cli` (PHP 8.3.37),
`php:8.4-cli` (8.4.28) and `php:8.5-cli` (8.5.13), all with OpenSSL 3.5.9.

`PQC_PHP_DOCKER_IMAGES="php:8.3-cli php:8.4-cli php:8.5-cli" tools/verify.sh`, finished
2026-12-09 04:04Z: **exit 0, "verify.sh: all checks passed"**, nothing skipped. Rust: 36
`test result: ok` lines over the three Rust runs, none failed (81 tests in the workspace-flags run;
the CLI suite now has 8); feature sets identical for 43 crates; `cargo audit` clean (92 crates,
1629 advisories). JavaScript: 279 passed, 0 failed, 0 skipped. PHP, `phpunit --fail-on-skipped`:
**189 tests, 4011 assertions, OK** in each of seven environments — host PHP 8.3.6 / OpenSSL 3.0.13
with ext-sodium, and PHP 8.3.37, 8.4.28 and 8.5.13 / OpenSSL 3.5.9 each with ext-sodium loaded and
with it **not loaded** (the ini file of the shared extension removed; the script checks
`extension_loaded('sodium')` before running).

Evidence for the individual fixes:

- **L5-1.** Before the fix, the unchanged suite in `php:8.3-cli` without ext-sodium gave 21 errors
  (`SodiumException` from sodium_compat's `sodium_memzero` polyfill in every seal and export).
  `RuntimeTest::testSealAndExportWorkWithTheSodiumCompatPolyfill` (subprocess with
  `disable_functions=sodium_memzero`, the polyfill loaded and sodium_compat's own
  `$disableFallbackForUnitTests` switch set) fails with the old `Wipe` (`SodiumException … not
  implemented in sodium_compat`, exit 255) and passes with the new one. The real no-sodium runs
  above pass.
- **Found while doing so:** in the Docker images `zend.exception_ignore_args` is off (no
  production php.ini), and the stack trace of a `verify` failure contained the message argument
  (`ApiTest::testErrorMessagesContainNoInputBytes` failed there). Message, plaintext, aad and
  shared-secret parameters are now `#[\SensitiveParameter]`; the test sets the ini to 0 itself.
- **Found while doing so:** PHP 8.5 deprecates the `$key_length` argument of
  `openssl_pkey_derive`; the suite failed on 8.5 (deprecation output). `P384::ecdh` no longer passes
  it and checks the length itself.
- **L5-2.** `RuntimeTest::testMissingCapabilityFailsClosed`: with `openssl_pkey_derive` disabled,
  every operation except `keyId` throws `EnvironmentUnsupported`.
- **L5-4.** `ApiTest::testNoPublicMethodAcceptsARandomnessSource` fails on the old
  `Sealer::seal(callable $randomness, …)`. `ApiTest::testOutOfRangeScalarDrawIsRetried` now
  exercises the PHP redraw (a zero scalar and an all-`ff` scalar are discarded).
- **L5-7.** `cli::open_out_is_0600_and_not_overwritten_without_force`.

## Reported by the builder on 2026-12-09, not re-run for level 5

- A browser check of the **level-3** TypeScript package, installed from its `npm pack` tarball, in
  headless Chrome with Vite 8.4.2 (dev server and production build) without Vite configuration.
  The level-5 package has not been loaded in a browser.
- The level-3 reviewer's mutation table (review of 9 December 2026); it does not cover the level-5
  code.

## Review findings (9 December 2026, level-3 build)

These findings concern the level-3 build. Where a finding's subject no longer exists after D12
(X25519, Ed25519, x-wing), the status says so.

| # | Severity | Status | How / why |
|---|---|---|---|
| F1 | MEDIUM | RESOLVED | Non-contributory X25519 was refused in both directions. Since D12 there is no X25519; the level-5 equivalent, full P-384 point validation of every public value, is pinned by the `*-p384-*` vectors in every binding and by the mutation checks above. |
| F2 | MEDIUM | RESOLVED | Dev-dependencies use `default-features = false` and no extra features, so test builds have the shipped feature set; verify.sh compares the feature sets (43 crates in the level-5 graph) and fails on a difference, and runs the suite without the workspace `--cfg` flags and with default features only. |
| F3 | MEDIUM | RESOLVED (superseded) | The 11 Ed25519 edge cases were pinned in `pqc-v1.json`. Since D12 the classical half is ECDSA P-384; its rule (strict DER, high S accepted, full point validation) is pinned by the `verify/ecdsa-*` and `*-p384-*` vectors and by Wycheproof in the core and in PHP. |
| F4 | LOW | RESOLVED | Minimum versions for security-relevant transitive crates (`ctutils`, `cmov`, `keccak`, `module-lattice`, `sha3`, `aes-gcm`); duties of dependent workspaces in `docs/security.md`. `cargo audit` in verify.sh. The `curve25519-dalek`, `chacha20` and `poly1305` floors were dropped with D12 (pqc no longer calls them; curve25519-dalek is still compiled by hpke, see `docs/security.md`). |
| F5 | LOW | RESOLVED | `rust-version = "1.88"`; `cargo +1.88 check -p pqc -p pqc-cli` succeeded and is in verify.sh. |
| F6 | LOW | RESOLVED | draft-ietf-hpke-pq-05 vendored with provenance (now Appendix A.6, `vectors/third-party/hpke-pq/README.md`) and tested through the real code path (`tests/hpke_pq.rs`). |
| F7 | LOW | RESOLVED (docs) | FD §7 says zeroisation is best effort. The level-3 gaps were in x-wing and ml-dsa; the level-5 intermediates inside `hpke`, `p384`, `ml-kem` and `ml-dsa` have **not** been reviewed. |
| F8 | LOW | RESOLVED | "Rules for callers" in `docs/security.md` (no component key reuse, not SUF-CMA — now also because of high-S acceptance —, purpose labels). |
| F9 | LOW | RESOLVED | verify.sh runs all three packages and the F2 configurations; each part reports a missing toolchain and the script then exits 2. |
| F10 | LOW | RESOLVED | `hazmat` feature unification documented in `lib.rs`, `hazmat.rs` and `docs/security.md`. |
| F11 | INFORMATIONAL | REPORTED | `ml-kem` 0.3.5–0.3.7 were all released on 2026-12-08. Re-read its changelog and check for newer releases and advisories before first production use. |
| F12 | INFORMATIONAL | RESOLVED | `open` checks the header before expanding the key. |
| F13 | INFORMATIONAL | RESOLVED (docs) / REPORTED (API) | The error notes are in FD §6. Newtypes for purpose and aad in the Rust API were not added. |
| F14 | INFORMATIONAL | REPORTED | No sign-then-verify before a signature is returned. |
| F15 | INFORMATIONAL | RESOLVED | `wasm_js` on non-JavaScript wasm hosts (fail-closed at instantiation) documented. |

## Review findings (9 December 2026, level-5 build)

Sceptical internal read-only review of commits `3e0ea17..1876ac9`. Verdict there: no CRITICAL; the
Rust core, WebAssembly/TypeScript and the wire formats conform to the specifications.

| # | Severity | Status | How / why |
|---|---|---|---|
| L5-1 | HIGH | RESOLVED | PHP `seal`/`kemEncapsulateExport` threw `SodiumException` without ext-sodium (sodium_compat's `sodium_memzero` polyfill always throws). `Wipe` now uses `sodium_memzero` only if ext-sodium is loaded and the function is internal; otherwise it overwrites in place. Test and real no-sodium runs above; README and FD corrected. |
| L5-2 | MEDIUM | RESOLVED | CI job `php`: PHP 8.3/8.4/8.5 × with/without ext-sodium. Runtime self-test `Internal\Environment` (OpenSSL ≥ 3, P-384 known answers and point validation, ECDH, AES-256-GCM, SHA3-256, HMAC) fails closed with `EnvironmentUnsupported`. verify.sh stays the local gate and runs the same matrix when `PQC_PHP_DOCKER_IMAGES` is set. Not done: a deploy-host self-test command running the vectors (the test suite serves; `docs/security.md`). |
| L5-3 | LOW | RESOLVED (docs) | The ephemeral secrets PHP handles are listed precisely in `packages/php/README.md`, `docs/security.md` and FD §7, with the co-tenant timing consequence. |
| L5-4 | LOW | RESOLVED | No public method takes a randomness source any more; the deterministic path is a private static written only by `tests/Support/Seeded.php` through scope binding; rule 9 in `docs/security.md`. |
| L5-5 | LOW | RESOLVED (docs) | Third-party malleability through high S stated in FD §4.2 and `docs/security.md` rule 2 and in the PHP README; no library change (rejecting high S would reject the RFC vector). |
| L5-6 | LOW | RESOLVED | `paragonie/sodium_compat` pinned exactly (2.6.3) next to `pqcrypto_compat` 0.4.0 in both `composer.json`; lock policy and tested commits for dependents in `packages/php/README.md` and `docs/security.md`. A tag cannot be pinned to a commit in a Composer `require` without dev stability, so the commit check is the dependent's. |
| L5-7 | LOW | RESOLVED | CLI `open --out` creates the file with mode 0600 and `create_new`; `--force` truncates and narrows the mode. No ACL on Windows (documented in `pqc help`). |
| L5-8 | INFORMATIONAL | REPORTED | No third-party vector for export suite `0x0004`; the JS noble oracle has no export case. Not added in this round. |
| L5-9 | INFORMATIONAL | REPORTED | `hpke` 0.15.2 cites older drafts than the repository; bytes agree on A.6 today. No action. |
| L5-10 | INFORMATIONAL | REPORTED | Verification order differs (Rust ML-DSA first, PHP ECDSA first); documented in the PHP README; no result differs. |
| L5-11 | INFORMATIONAL | RESOLVED (docs) | FD §4.3: `key_id` is SHA-256 (128-bit collision resistance), a lookup label, not proof of key identity. |
| L5-12 | INFORMATIONAL | RESOLVED / REPORTED | PHP `mldsa87Verify` now catches `\Throwable` (an `\Error` from the pure-PHP verifier becomes `VerifyFailed`); no test can provoke such an `\Error`. The Rust panic on a 2⁻¹⁸⁹ event stays as documented. |

## Not run

- **External cryptographic review**: none (see top). **Independent review of the level-5
  rebuild**: none.
- **phpstan**: not installable in this environment; not run.
- **Browsers** for the level-5 package: none. No Firefox, Safari or Edge at all, no automated
  browser tests.
- **Windows, macOS, Android, aarch64**: no build or test.
- **MSRV below 1.88**: not tried.
- **Timing / constant-time analysis**: none. **Fuzzing**: no coverage-guided fuzzing (cargo-fuzz or similar); only the
  deterministic robustness tests above. **Rust benchmarks**: none (PHP
  timings in `packages/php/README.md`).
- **`RandomnessUnavailable` in Rust**: not tested (the OS generator cannot be made to fail from
  a test); the JS suite tests a failing `crypto.getRandomValues`. **PHP**: a failing
  `random_bytes` is not tested (only the error name).
- **The P-384 scalar out-of-range path** (probability below 2⁻¹⁸⁹; core panics, PHP redraws): no
  test reaches the core's panic; the PHP redraw is tested with a test-only randomness source
  (`ApiTest::testOutOfRangeScalarDrawIsRetried`).
- **Wycheproof `mldsa_87_sign_noseed_test.json`**, and the ACVP HashML-DSA and expanded-key signing groups: not
  vendored.
- **PHP on OpenSSL other than 3.0.13 and 3.5.9**, OpenSSL 1.1.1 or LibreSSL (refused by the
  runtime self-test), or PHP on Windows/macOS: not run. The PHP mutation table above was run on
  3.0.13 only.
- **PHP without ext-sodium on a real shared host**: not run; the runs without ext-sodium are the
  official Docker images above.
- **The NSA advisory PP-26-4956 itself**: not read (FD D12).
