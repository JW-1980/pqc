# Security notes

## What the library protects

- **Confidentiality and integrity of sealed messages** against an attacker who records traffic
  now and has a quantum computer later ("harvest now, decrypt later"), as long as *either*
  ML-KEM-768 *or* X25519 holds (X-Wing combiner).
- **Authenticity of signatures** as long as *either* ML-DSA-65 *or* Ed25519 is unforgeable:
  verification requires both halves (RFC 10073 composite).
- **Domain separation**: every operation binds a `purpose` label (HPKE `info` and aad; the
  composite `ctx`), so a message sealed or signed for one purpose never opens or verifies
  under another. The suite id is authenticated as well (inside the HPKE aad and in `M'` through
  the label).
- **No oracle on open**: after the public header checks, every failure of `open` is the same
  `OpenFailed`.

## What it does not protect

- **Senders are not authenticated by `seal`.** HPKE base mode: anyone with the public key can
  seal. Combine with `sign` when the sender matters.
- **No forward secrecy per message** beyond what the recipient's key lifetime gives; a leaked
  recipient seed opens every message sealed to it.
- **Replay and ordering** are the caller's concern (put a counter or timestamp in the aad).
- **Metadata**: message length is visible (plaintext length + 1138).
- **Key storage, rotation and revocation** are outside the library. Secret types zeroize on
  drop, but copies the caller makes (for example through `as_bytes`) are the caller's.

## Residual risks

| Risk | Notes |
|---|---|
| **Unaudited backends** | `hpke` 0.15.2, `x-wing` 0.1.1, `ml-kem` 0.3.7, `ml-dsa` 0.1.2 (RustCrypto) have had no published third-party audit known to this project. Their security-advisory status was not checked in this session (`cargo audit` was not run). `ed25519-dalek`/`curve25519-dalek` have a longer track record. |
| **No external cryptographic review** | Neither this crate nor the design has been reviewed by an external cryptographer (FD §9 requires one; it has not taken place). The sceptical internal review of FD §9.5 has not been done either. |
| **WASM is not constant-time** | WebAssembly engines give no constant-time guarantees; JIT tiers may introduce timing differences. The crate forces portable (non-SIMD, non-assembly) backends through `--cfg` flags, which makes behaviour uniform, not constant-time. Treat in-browser private-key operations as exposed to timing side channels from same-origin or co-located code. |
| **Portable backends everywhere** | The `.cargo/config.toml` flags select software backends on native targets too, trading speed for uniformity. They apply only when building inside this workspace; downstream crates get the dependency defaults unless they set the same flags. |
| **Draft standard** | X-Wing is an IETF draft (draft-11) with KEM id `0x647a` assigned; the final RFC may differ. The vectors pinned here are those of draft-11 (unchanged since draft-06). |
| **Non-contributory X25519 shares** | Following the draft-11 text, a low-order X25519 point is not rejected (the ML-KEM half still provides security). `hpke` also offers a rejecting variant; switching would change behaviour for such keys. |
| **Hedged signatures** | ML-DSA signing uses 32 fresh random bytes (hedged, FIPS 204). If the OS generator fails, `sign` returns `RandomnessUnavailable`; it never falls back silently. The deterministic variant exists only behind the `hazmat` feature (for vectors). |
| **Randomness source** | `getrandom` (OS generator; `crypto.getRandomValues` on wasm32-unknown-unknown). |
| **Panics** | ML-DSA signing can in theory fail after its internal rejection-loop bound (probability negligible); the crate panics there rather than returning a weaker signature. |
