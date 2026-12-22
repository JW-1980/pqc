# pqc

Hybrid post-quantum encryption and signatures at security level 5, bytes in and bytes out.

- **seal / open** (suite `0x0002`): HPKE base mode with MLKEM1024-P384 (ML-KEM-1024 + NIST P-384,
  HPKE KEM `0x0051`), HKDF-SHA384 and AES-256-GCM.
- **sign / verify** (suite `0x0104`): composite ML-DSA-87 + ECDSA P-521 with SHA-512, as in
  RFC 10073 (`id-MLDSA87-ECDSA-P521-SHA512`).

Level 5 (P-384 for the KEMs, P-521 for the signature, decision PQC-AF-31) is the default since 9 December 2026 for the KEMs and since 22 December 2026 for the signature (decisions D12 and D13 in the functional design: the
December 2026 NSA advisory doubts the 256-bit curves X25519, Ed25519 and P-256, keeps P-384 and P-521,
and CNSA 2.0 targets ML-KEM-1024 and ML-DSA-87). The suites `0x0001`, `0x0003`, `0x0101` (level 3) and `0x0103`
(ML-DSA-87 + ECDSA P-384) are retired: they give `UnsupportedSuite`, and there is no legacy path.

The design is in [`docs/functional-design.md`](docs/functional-design.md) and the suite
registry in [`registry/suites.json`](registry/suites.json). This repository holds three
implementations of the same contract:

- `crates/pqc`: the Rust core (RustCrypto backends), with a `hazmat` feature for
  deterministic tests;
- `crates/pqc-wasm` and `packages/js`: the WebAssembly build of the core and the TypeScript
  package around it;
- `packages/php`: an independent PHP implementation of the public operations only (seal, export,
  verify, key checks, key id): ML-KEM-1024 and ML-DSA-87 in pure PHP (`paragonie/pqcrypto_compat`,
  **unaudited**), P-384, P-521 and AES-256-GCM through ext-openssl.

All three must pass the contract vectors in [`vectors/pqc-v2.json`](vectors/pqc-v2.json),
generated only by `cargo run -p pqc --example gen-vectors`.

```rust
let (seed, public_key) = pqc::kem_generate()?;
let sealed = pqc::seal(&public_key, b"example/backup/v1", b"header", b"secret")?;
let plaintext = pqc::open(seed.as_bytes(), b"example/backup/v1", b"header", &sealed)?;

let (private_key, verifying_key) = pqc::sig_generate()?;
let signature = pqc::sign(private_key.as_bytes(), b"example/release/v1", b"message")?;
pqc::verify(&verifying_key, b"example/release/v1", b"message", &signature)?;
# Ok::<(), pqc::Error>(())
```

| | bytes |
|---|---|
| seal private key (seed) | 32 |
| seal public key: ML-KEM-1024 encapsulation key (1568) ‖ uncompressed P-384 point (97) | 1665 |
| sealed message | plaintext + 1683 |
| export encapsulation (suite `0x0004`) | 1667 |
| signature private key: ML-DSA-87 seed (32) ‖ P-521 `ECPrivateKey` DER (82) | 114 |
| signature public key: ML-DSA-87 (2592) ‖ uncompressed P-521 point (133) | 2725 |
| signature: suite (2) ‖ ML-DSA-87 (4627) ‖ ECDSA DER (8–139) | 4637–4768 |

A seal key in the reverse order, or with a compressed P-384 point, is refused by
`check_kem_public_key`. Composite signatures are **not strongly unforgeable** (the ECDSA half accepts
high S, as RFC 10073 allows): never use signature bytes as identifiers.

Also available: `check_kem_public_key` / `check_sig_public_key`, shared-secret export
(`kem_encapsulate_export`, suite `0x0004`, HPKE exporter) and the `pqc` command-line tool
(`crates/pqc-cli`). PHP is installed from the root `composer.json`.

**Status: unaudited, not for production.** What has been tested, and what not, is in
[`docs/status.md`](docs/status.md); the threat model and residual risks in
[`docs/security.md`](docs/security.md). Run all local checks with `tools/verify.sh`.

Licence: MIT.
