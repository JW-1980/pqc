# pqc-verify

ML-DSA-verificatie (FIPS 204) voor WebAuthn/COSE (RFC 9964), bedoeld voor omgevingen waar
PHP/OpenSSL 3.5+ ontbreekt. Draait native en als WebAssembly (`wasm32-unknown-unknown`).

| COSE-id | Parameterset |
|---|---|
| -48 | ML-DSA-44 |
| -49 | ML-DSA-65 |
| -50 | ML-DSA-87 |

```rust
pqc_verify::verify_cose(-49, &public_key, &auth_data_and_client_hash, &signature)?;
```

Verificatie is pure ML-DSA met lege context. Onderliggend: RustCrypto `ml-dsa`, die nog niet
onafhankelijk is geaudit.

Status: alleen verificatie. Hybride TLS (X25519MLKEM768) is een rustls-instelling en nog niet
opgenomen. Zie `docs/status.md` van de passkeys-repository voor wat is uitgevoerd.
