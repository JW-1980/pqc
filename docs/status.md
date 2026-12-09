# Status

**Unaudited. Not for production.**

- **No external cryptographic review** of the design or of any of the three implementations
  has taken place. The only review is a sceptical internal read-only review of 9 December 2026
  (findings F1–F15 below); it does not replace an external one.
- **The RustCrypto backends are unaudited**: `hpke` 0.15.2, `x-wing` 0.1.1, `ml-kem` 0.3.7 and
  `ml-dsa` 0.1.2 have no published third-party audit known to this project. The PHP package's
  `paragonie/pqcrypto_compat` is unaudited as well (used for public operations only).

This file says what exists and what was run. A result is listed as run only if it was run and
seen in the session named; everything else is under "Not run".

## What exists

| Part | Path | What |
|---|---|---|
| Rust core | `crates/pqc` | `seal`/`open` (suite `0x0001`, HPKE base mode with X-Wing, HKDF-SHA256, ChaCha20-Poly1305), `sign`/`verify` (suite `0x0101`, RFC 10073 ML-DSA-65 + Ed25519), key generation, `key_id`, `check_kem_public_key`/`check_sig_public_key`, shared-secret export (suite `0x0003`, HPKE exporter); `hazmat` feature with deterministic variants for tests |
| WebAssembly binding | `crates/pqc-wasm` | the core compiled to `wasm32-unknown-unknown` with `wasm-bindgen` 0.2.130 |
| TypeScript package | `packages/js` (`@jw-1980/pqc`) | typed wrapper around the WebAssembly build; tests include an independent oracle on `@noble/post-quantum` (test-only) |
| PHP package | `packages/php` (`jw-1980/pqc`) | public operations only (`seal`, `verify`, `keyId`, `checkKemPublicKey`, `checkSigPublicKey`, `kemEncapsulateExport`), installable from the root `composer.json`, independent of the Rust code: ML-KEM via `paragonie/pqcrypto_compat`, X25519 and Ed25519 via libsodium; an optional native backend for PHP ≥ 8.6 with libsodium ≥ 1.0.22 |
| CLI | `crates/pqc-cli` | binary `pqc`: key generation (secrets written with mode 0600, never printed), public-key, check, key-id, seal, open, sign, verify |
| Contract vectors | `vectors/pqc-v1.json` | 169 cases (verify 38, open 32, kem_decapsulate_export 22, seal 21, kem_encapsulate_export 15, check_kem_public_key 13, check_sig_public_key 12, kem_public_key 5, sig_public_key 5, sign 3, key_id 3), generated only by `cargo run -p pqc --example gen-vectors` |
| Third-party vectors | `vectors/third-party/` | X-Wing draft-11, RFC 10073, Wycheproof ML-KEM-768/ML-DSA-65, draft-ietf-hpke-pq-05 Appendix A.5 |
| Checks | `tools/verify.sh` | every local check of all three packages (below); exits 2 ("INCOMPLETE") when a toolchain is missing |
| CI | `.github/workflows/ci.yml` | runs `tools/verify.sh` on `ubuntu-latest`; **never run** (see "Not run") |

## Run in this session (2026-12-09)

Environment: Linux container (x86_64); rustc 1.97.0 (2d8144b78 2026-07-07), cargo 1.97.0;
rustc 1.88.0 for the MSRV check; Node.js 22.23.5, npm 10.9.9; wasm-bindgen 0.2.130;
PHP 8.3.6 with libsodium 1.0.18; Composer 2.8.12; cargo-audit 0.23.0.

### `tools/verify.sh`, end to end

Final run 2026-12-09T01:37:33Z–01:38:24Z (with `target/noflags` deleted first, so the no-flags
build was fresh): **exit 0, "verify.sh: all checks passed"**, nothing skipped.

| Step | Result |
|---|---|
| `cargo fmt --all --check` | no differences |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | no warnings |
| `cargo clippy -p pqc -p pqc-wasm --target wasm32-unknown-unknown -- -D warnings` | no warnings |
| `cargo test --workspace --all-features` (workspace `--cfg` flags) | **63 passed**, 0 failed, 0 ignored (table below) |
| `cargo build -p pqc` and `cargo test --workspace` (default features only) | 63 passed, 0 failed |
| `RUSTFLAGS="" cargo test -p pqc --all-features` (separate target dir, no workspace `--cfg` flags) | 63 passed, 0 failed; curve25519-dalek build script chose backend `simd` |
| feature sets of 23 crypto crates, `cargo tree -e normal,features` vs `-e normal,dev,features` | identical (F2) |
| `cargo build -p pqc --target wasm32-unknown-unknown --release` | built |
| `cargo build -p pqc --example interop` | built |
| `cargo +1.88 check -p pqc` | succeeded (1.87 and older not tried) |
| `cargo audit` | 76 crates scanned against 1629 advisories: no vulnerability, exit 0 |
| `npm --prefix packages/js ci`, build, typecheck, `npm test` | **152 passed**, 0 failed, 0 skipped; `npm ci`: 0 vulnerabilities |
| `composer install --prefer-source`, `vendor/bin/pint --test`, `vendor/bin/phpunit` | pint passed; **105 tests, 1356 assertions, 104 passed, 1 skipped** (`BackendTest::testNativeBackendAgainstRust`: needs PHP ≥ 8.6 with libsodium ≥ 1.0.22) |

Rust tests per target (each of the three Rust runs above):

| Target | Passed | What |
|---|---|---|
| lib unit tests | 4 | purpose bounds; RFC 10073 Appendix D message representatives; prefix and label bytes; the RFC's empty-ctx signature |
| `tests/api.rs` | 24 | round trips, every error path, FD §9.4 negative list |
| `tests/ed25519_strict.rs` | 2 | 11 Ed25519 edge cases through `verify_strict`, lax `verify` and a cofactored check, each pinned; the composite `verify` follows the strict column |
| `tests/hpke_pq.rs` | 5 | draft-ietf-hpke-pq-05 A.5: keys, `enc` through the real seal path, the draft's key and nonce decrypt pqc's ciphertext, `pqc::open`, all 10 encryptions and 5 exports, independent key schedule |
| `tests/noncontributory.rs` | 5 | `seal` refuses low-order X25519 parts (normal and `hazmat` path), accepts ordinary ones; `open` refuses a low-order `ct_X` that hpke's accepting `XWing` would open |
| `tests/registry.rs` | 5 | `registry/suites.json` against constants and real sizes |
| `tests/rfc10073.rs` | 5 | RFC 10073 vectors |
| `tests/vectors.rs` | 3 | regenerating `pqc-v1.json` reproduces it byte for byte; all 106 cases give their expected result |
| `tests/wycheproof.rs` | 7 | Wycheproof ML-KEM-768 and ML-DSA-65; the 133/132 encapsulation keys also through `pqc::seal` (133 accepted, 132 refused: 20 wrong length, 112 modulus failures) |
| `tests/xwing_kat.rs` | 2 | X-Wing draft-11 vectors with an independent RFC 9180 key schedule |
| doctest | 1 | crate example |

Before the changes of this session the baseline was 51 Rust tests passed. The JavaScript and
PHP suites each run every vector of `pqc-v1.json`.

### Mutation checks (this session, by hand, reverted afterwards)

| Mutation | Result |
|---|---|
| contributory check in `seal` removed | `vectors::every_case…` and `noncontributory::seal_refuses…` failed |
| `open` back to hpke's accepting `XWing` | `vectors::every_case…` and `noncontributory::open_refuses…` failed |
| `verify_strict` → `verify` | `ed25519_strict::edge_cases` and `vectors::every_case…` failed |
| both X25519 checks removed in the WebAssembly build, JS suite run | 6 of 151 JS tests failed (4 `seal/pk-x25519-*`, 2 `open/non-contributory-*`); the build was restored and rebuilt |
| `default-features = false` removed from the `ml-kem` dev-dependency | verify.sh's F2 check reported `ml-kem v0.3.7|alloc,default,hazmat,zeroize` vs `hazmat,zeroize`; restored |

### Agreement between implementations

On all vectors, including the new low-order X25519 and Ed25519 edge cases, the Rust core, the
WebAssembly/TypeScript package and the PHP package (libsodium 1.0.18, both `seal` paths) give
the same result. **No disagreement between the bindings was found.** The test-only
`@noble/post-quantum` oracle in the JS tests verifies Ed25519 cofactored and therefore accepts 4
edge cases the contract refuses (`ed-r-plus-torsion`, `ed-mixed-order-key`, `ed-identity-r`,
`ed-small-order-r`); this is pinned in `packages/js/test/oracle.test.ts` as a difference of
the oracle, not of the package.

## Reported by the builder on 2026-12-09, not re-run

- A browser check: the TypeScript package, installed from its `npm pack` tarball, loaded in
  headless Chrome with Vite 8.4.2 (dev server and production build) without Vite configuration
  (`packages/js/README.md`). One manual run; no other browser.
- Core mutation checks: ML-DSA result ignored in `verify` (caught by 2 `api` tests); Ed25519
  result ignored (3 `api` tests); purpose length byte dropped from the HPKE aad (`vectors`,
  `xwing_kat`; not by `api`).
- The reviewer's mutation table (review of 9 December 2026), in a scratch copy: removing the
  ML-KEM encapsulation-key check, swapping `info`/`aad`, OR instead of AND in `verify`,
  dropping the suite id from the aad, an empty ML-DSA context, a constant purpose in `info`
  and constant hedging randomness were each caught; `verify_strict` → `verify` and
  `XWing` → `XWingRejectNonContrib` were not (now F3 and F1, both caught, see above).

## Review findings (9 December 2026)

| # | Severity | Status | How / why |
|---|---|---|---|
| F1 | MEDIUM | RESOLVED | Non-contributory X25519 is now refused in both directions, like libsodium: `seal` returns `InvalidKey` (explicit x25519-dalek contributory check on the public key, public data only), `open` returns `OpenFailed` (hpke's `XWingRejectNonContrib`). Contract vectors `seal/pk-x25519-*` (5) and `open/non-contributory-ct-x25519-*` (2); Rust tests; WASM and PHP give the same errors; the "documented divergence" in `packages/php/README.md` is gone; FD §7 corrected. Mutations caught (above). |
| F2 | MEDIUM | RESOLVED | Dev-dependencies use `default-features = false` and no extra features, so test builds have the shipped feature set; verify.sh compares the feature sets of 23 crypto crates and fails on a difference (mutation caught), and runs the suite without the workspace `--cfg` flags and with default features only. |
| F3 | MEDIUM | RESOLVED | 11 Ed25519 edge cases in `pqc-v1.json` as `verify` cases with a valid ML-DSA half; expected results from `verify_strict` (only `ed-mixed-order-key-h-0-mod-8` is accepted). Rust, WASM/TS and PHP agree on all 11. Rule in `docs/security.md`; `VectorsTest::testEd25519StrictnessMatchesTheCore` fails if the host libsodium changes its rule. Watch item: libsodium master verifies cofactored and would accept 4 of these cases (source reading only, not executed). |
| F4 | LOW | RESOLVED | Minimum versions for security-relevant transitive crates as direct dependencies with a comment (`curve25519-dalek` ≥ 5.1.0, `ctutils`, `cmov`, `keccak`, `module-lattice`, `sha3`, `chacha20`, `poly1305`); duties of dependent workspaces in `docs/security.md`. `cargo audit` added to verify.sh. |
| F5 | LOW | RESOLVED | `rust-version = "1.88"` (the highest requirement in the dependency graph, from `sha2` 0.11.3); `cargo +1.88 check -p pqc` succeeded and is in verify.sh. |
| F6 | LOW | RESOLVED | draft-ietf-hpke-pq-05 A.5 vendored with provenance (`vectors/third-party/hpke-pq/README.md`, source text SHA-256 recorded) and tested through the real code path (`tests/hpke_pq.rs`). |
| F7 | LOW | RESOLVED | FD §7 now says zeroisation is best effort and names the gaps inside the dependencies. |
| F8 | LOW | RESOLVED | "Rules for callers" in `docs/security.md` (no component key reuse, not SUF-CMA, purpose labels); FD §4.2 says the bytes after the suite id are exactly the RFC 10073 signature. |
| F9 | LOW | RESOLVED | This file rewritten; verify.sh runs all three packages and the F2 configurations; each part reports a missing toolchain and the script then exits 2. |
| F10 | LOW | RESOLVED | `hazmat` feature unification documented in `lib.rs`, `hazmat.rs` and `docs/security.md`. |
| F11 | INFORMATIONAL | REPORTED | `ml-kem` 0.3.5–0.3.7 were all released on 2026-12-08. Re-read its changelog and check for newer releases and advisories before first production use. Not changed: no newer version to move to and no known defect on the targeted platforms. |
| F12 | INFORMATIONAL | RESOLVED (partly) | `open` now checks the header before expanding the key (error precedence unchanged). The second key expansion inside `x-wing` remains: it is inside the dependency (cost only). |
| F13 | INFORMATIONAL | RESOLVED (docs) / REPORTED (API) | The two error notes (`Malformed` from `seal`, undecodable Ed25519 key gives `VerifyFailed`) are in FD §6. Newtypes for purpose and aad in the Rust API were not added: an API change outside this round. |
| F14 | INFORMATIONAL | REPORTED | No sign-then-verify before a signature is returned. Optional hardening against faults; not done because it doubles signing cost and the design has not asked for it. |
| F15 | INFORMATIONAL | RESOLVED | `wasm_js` on non-JavaScript wasm hosts (fail-closed at instantiation) documented in `lib.rs` and `docs/security.md`. |

## Not run

- **External cryptographic review**: none (see top).
- **CI workflow** `.github/workflows/ci.yml`: written, never run (no GitHub Actions in this
  environment). Whether its tool installation steps work is unknown.
- **phpstan**: not installable in this environment; not run.
- **Native PHP backend** (PHP ≥ 8.6 with libsodium ≥ 1.0.22): no such PHP here; its test is
  skipped.
- **Browsers**: only the builder's one manual headless Chrome run; no Firefox, Safari or Edge,
  no automated browser tests.
- **Windows, macOS, Android, aarch64**: no build or test.
- **MSRV below 1.88**: not tried.
- **Timing / constant-time analysis**: none. **Fuzzing**: none in the repository (the reviewer
  ran 30,000 scratch iterations; not reproducible from here). **Benchmarks**: none.
- **`RandomnessUnavailable` in Rust**: not tested (the OS generator cannot be made to fail from
  a test); the JS suite tests a failing `crypto.getRandomValues`.
- **libsodium master** (cofactored Ed25519 verification): source reading only, not built or run.
- **Wycheproof `mldsa_65_sign_noseed_test.json`**, ACVP/NIST vectors: not vendored.
- Nothing was committed or pushed in this session.
