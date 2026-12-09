# pqc

Hybrid post-quantum encryption and signatures, bytes in and bytes out.

- **seal / open** (suite `0x0001`): HPKE base mode with X-Wing (ML-KEM-768 + X25519),
  HKDF-SHA256 and ChaCha20-Poly1305.
- **sign / verify** (suite `0x0101`): composite ML-DSA-65 + Ed25519 with SHA-512, as in
  RFC 10073.

The design is in [`docs/functional-design.md`](docs/functional-design.md) and the suite
registry in [`registry/suites.json`](registry/suites.json). This repository holds three
implementations of the same contract:

- `crates/pqc`: the Rust core (RustCrypto backends), with a `hazmat` feature for
  deterministic tests;
- `crates/pqc-wasm` and `packages/js`: the WebAssembly build of the core and the TypeScript
  package around it;
- `packages/php`: an independent PHP implementation (ML-KEM and ML-DSA from the PHP side,
  X25519 and Ed25519 from libsodium).

All three must pass the contract vectors in [`vectors/pqc-v1.json`](vectors/pqc-v1.json),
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

**Seal public key layout:** `ML-KEM-768 encapsulation key (1184 bytes) || X25519 public key (32 bytes)`,
the X-Wing order. A key in the reverse order is refused by `check_kem_public_key`.

Also available: `check_kem_public_key` / `check_sig_public_key`, shared-secret export
(`kem_encapsulate_export`, suite `0x0003`, HPKE exporter) and the `pqc` command-line tool
(`crates/pqc-cli`). PHP is installed from the root `composer.json`.

**Status: unaudited, not for production.** What has been tested, and what not, is in
[`docs/status.md`](docs/status.md); the threat model and residual risks in
[`docs/security.md`](docs/security.md). Run all local checks with `tools/verify.sh`.

Licence: MIT.
