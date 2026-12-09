# Status

**Unaudited. Not for production.** Rust core only (`crates/pqc`); the WebAssembly binding,
the TypeScript package and the PHP package (FD §8) do not exist yet.

Environment of every run below: Linux container, rustc 1.97.0 (2d8144b78 2026-07-07),
cargo 1.97.0, date 2026-12-09 (UTC).

## Run in this session

| Command | When (UTC) | Result |
|---|---|---|
| `tools/verify.sh` (all four steps below) | 2026-12-09T00:51:39Z | exit 0, "all checks passed" |
| `cargo fmt --all --check` | same run | no differences |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | same run | no warnings |
| `cargo test --workspace --all-features` | same run | 51 passed, 0 failed, 0 ignored (table below) |
| `cargo build -p pqc --target wasm32-unknown-unknown --release` | same run | built, `libpqc.rlib` produced |
| `cargo build -p pqc --target wasm32-unknown-unknown` (debug) | 2026-12-09, after verify.sh | built |
| `cargo clippy -p pqc --all-targets -- -D warnings` (default features) | 2026-12-09 | no warnings |
| `cargo doc -p pqc --no-deps` | 2026-12-09 | no warnings |
| `cargo run -p pqc --example gen-vectors` | 2026-12-09 | 88 cases; file unchanged (SHA-256 `25cd019a…22ca` before and after) |

Tests in `cargo test --workspace --all-features`:

| Test target | Passed | What |
|---|---|---|
| lib unit tests | 4 | purpose bounds; RFC 10073 Appendix D message representatives (byte-exact); prefix/label bytes; the RFC's empty-ctx MLDSA65-Ed25519-SHA512 signature verifies, a modified one does not |
| `tests/xwing_kat.rs` | 2 | X-Wing draft-11 vectors (3): pk from seed, `enc` with the vector `eseed`, an independent RFC 9180 key schedule (hkdf + chacha20poly1305 crates) keyed with the vector's shared secret decrypts pqc's ciphertext, pqc opens it; the oracle rejects a wrong shared secret |
| `tests/rfc10073.rs` | 5 | sizes; public key from private key; the RFC's ctx signature verifies (and negatives); signing with the RFC's key gives the RFC's Ed25519 half byte for byte, and the result verifies; the RFC's ML-DSA half is randomised (so not reproducible) |
| `tests/wycheproof.rs` | 7 | see below |
| `tests/api.rs` | 24 | round-trips, every error path, FD §9.4 negative list |
| `tests/registry.rs` | 5 | `registry/suites.json` against the constants and real output sizes; reserved suites refused |
| `tests/vectors.rs` | 3 | regenerating `vectors/pqc-v1.json` reproduces it; all 88 cases (21 success, 67 error) give their expected result; keys and signatures consistent |
| doctest | 1 | the crate-level example |

Wycheproof (commit `c0cfeee0654850a5f407628a00381e6e685227cd`), through the dependency
crates' public APIs (`ml-kem` 0.3.7, `ml-dsa` 0.1.2); every test in each file ran:

| File | Valid | Invalid |
|---|---|---|
| `mlkem_768_keygen_seed_test.json` | 100 | 0 |
| `mlkem_768_test.json` (decapsulation from seed) | 161 | 40 |
| `mlkem_768_encaps_test.json` | 133 | 132 |
| the same encapsulation keys inside an X-Wing key, through `pqc::seal` | 133 accepted | 132 refused with `InvalidKey` |
| `mlkem_768_semi_expanded_decaps_test.json` | 3 | 6 |
| `mldsa_65_sign_seed_test.json` (incl. the randomized and the mu-only tests) | 101 | 4 |
| `mldsa_65_verify_test.json` | 79 | 131 |

Mutation checks (run by hand, then reverted; sources compared equal to the backups):

| Mutation | Tests that failed |
|---|---|
| ML-DSA result ignored in `verify` | `api`: 2 (field flips, one-valid-half) |
| Ed25519 result ignored in `verify` | `api`: 3 (field flips, one-valid-half, undecodable point) |
| length byte of the purpose dropped from the HPKE aad | `vectors`: 2; `xwing_kat` (independent aad) — the `api` tests alone did **not** catch this, because the purpose is also in HPKE `info` |

## Not run, not done

- **No sceptical read-only review** (FD §9.5): no separate reviewer was available in this
  session. No **external cryptographic review** either.
- **Cross-implementation tests** (FD §9.3): no TypeScript or PHP package exists; no comparison
  with `@noble/post-quantum`.
- **Not vendored:** Wycheproof `mldsa_65_sign_noseed_test.json` (expanded private keys, which
  the core does not use). Wycheproof has no X-Wing or composite-signature files. No ACVP/NIST
  vectors were fetched.
- `cargo audit` / `cargo deny`: not run; dependency advisory status unknown.
- No test on a wasm runtime (the wasm32 target was only *built*; no `wasm-bindgen-test`, no
  browser or Node run). `getrandom` on wasm is therefore untested at runtime.
- No timing / constant-time measurement; no fuzzing; no benchmarks.
- No test that `RandomnessUnavailable` is returned on generator failure (no way to make the
  OS generator fail from a test).
- Builds on Windows, macOS, Android: not run.
- Nothing was committed or pushed.

## Deviations from the functional design

| FD | Issue | What was done |
|---|---|---|
| §6 | No error for a failing random generator, which §7 requires to be an error | added `Error::RandomnessUnavailable` |
| §5 | "validates the syntax" vs. §6's rule (1–255 printable ASCII) | the §6 rule is enforced (`0x20..=0x7e`); the `<product>/<use>/v<n>` form is **not** enforced |
| §4.3 | `key_id` input not specified | accepts only 1216- or 1984-byte inputs, else `InvalidKey` |
| §4.2 | — | consistent with RFC 10073: 3375 = 2 (suite id) + 3309 + 64 |
| §13 | "Does RFC 10073 prescribe hedged signing?" | No: it does not prescribe either; hedged is the FD's choice and is implemented |
| §4.1 | X-Wing non-contributory X25519 shares | not mentioned by the FD; accepted, as in draft-11 (`hpke`'s `XWing`, not `XWingRejectNonContrib`) |
| — | `docs/functional-design.md` is not tracked in git (the only committed file is `LICENSE`) | left as is |
