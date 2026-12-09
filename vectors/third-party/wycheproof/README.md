# Wycheproof ML-KEM-768 and ML-DSA-65 test vectors

| | |
|---|---|
| Origin | https://github.com/C2SP/wycheproof, directory `testvectors_v1/` |
| Version | commit `c0cfeee0654850a5f407628a00381e6e685227cd` (HEAD of `main` on the fetch date) |
| Fetched | 2026-12-09, from `https://raw.githubusercontent.com/C2SP/wycheproof/<commit>/testvectors_v1/<file>` |

Files (unmodified):

| File | SHA-256 |
|---|---|
| `mlkem_768_test.json` | `c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90` |
| `mlkem_768_encaps_test.json` | `9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713` |
| `mlkem_768_keygen_seed_test.json` | `fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4` |
| `mlkem_768_semi_expanded_decaps_test.json` | `e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a` |
| `mldsa_65_sign_seed_test.json` | `e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0` |
| `mldsa_65_verify_test.json` | `1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034` |

Not vendored: `mldsa_65_sign_noseed_test.json` (expanded private keys; this library only
uses seeds, FD D7). Wycheproof has no X-Wing and no composite-signature file.

Used by `crates/pqc/tests/wycheproof.rs`. These files test the dependency crates
(`ml-kem` 0.3.7, `ml-dsa` 0.1.2) through their public APIs, because the pqc API only
exposes the hybrids. The ML-KEM encapsulation-key negative cases are additionally run
through `pqc::seal` (embedded in an X-Wing public key), where they must give `InvalidKey`.
