# pqc

Hybrid post-quantum encryption and signatures, bytes in and bytes out.

- **seal / open** (suite `0x0001`): HPKE base mode with X-Wing (ML-KEM-768 + X25519),
  HKDF-SHA256 and ChaCha20-Poly1305.
- **sign / verify** (suite `0x0101`): composite ML-DSA-65 + Ed25519 with SHA-512, as in
  RFC 10073.

The design is in [`docs/functional-design.md`](docs/functional-design.md) and the suite
registry in [`registry/suites.json`](registry/suites.json). This repository holds the Rust
core (`crates/pqc`); the WebAssembly, TypeScript and PHP packages are not built yet.

```rust
let (seed, public_key) = pqc::kem_generate()?;
let sealed = pqc::seal(&public_key, b"example/backup/v1", b"header", b"secret")?;
let plaintext = pqc::open(seed.as_bytes(), b"example/backup/v1", b"header", &sealed)?;

let (private_key, verifying_key) = pqc::sig_generate()?;
let signature = pqc::sign(private_key.as_bytes(), b"example/release/v1", b"message")?;
pqc::verify(&verifying_key, b"example/release/v1", b"message", &signature)?;
# Ok::<(), pqc::Error>(())
```

**Status: unaudited, not for production.** What has been tested, and what not, is in
[`docs/status.md`](docs/status.md); the threat model and residual risks in
[`docs/security.md`](docs/security.md). Run all local checks with `tools/verify.sh`.

Licence: MIT.
