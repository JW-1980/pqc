# Security notes

**Unaudited.** No external cryptographer has reviewed this library or its design, and the RustCrypto
backends it uses have no published third-party audit known to this project; the PHP package's
post-quantum halves are unaudited pure PHP. Do not protect production data with it until that review
has taken place (functional design §9, §14 Q3). What was and was not verified is in
[`status.md`](status.md).

**Security level 5 since 9 December 2026** (FD decision D12): ML-KEM-1024 combined with NIST P-384 for sealing and ML-DSA-87
combined with NIST P-521 for signatures (D13, PQC-AF-31, 22 December 2026). The suites `0x0001` (X-Wing seal), `0x0003` (X-Wing export), `0x0101`
(ML-DSA-65 + Ed25519) and `0x0103` (ML-DSA-87 + ECDSA P-384) are retired and give `UnsupportedSuite`; nothing made with them opens or
verifies.

## What the library protects

- **Confidentiality and integrity of sealed messages** against an attacker who records traffic
  now and has a quantum computer later ("harvest now, decrypt later"), as long as *either*
  ML-KEM-1024 *or* P-384 ECDH holds and SHA3-256 behaves as the combiner's analysis assumes
  (MLKEM1024-P384, CG combiner of draft-irtf-cfrg-hybrid-kems-12 §5.5, which hashes the P-384
  ciphertext and public key into the shared secret).
- **Authenticity of signatures** as long as *either* ML-DSA-87 *or* ECDSA P-521 is unforgeable:
  verification requires both halves (RFC 10073 composite). This is existential unforgeability
  (EUF-CMA), not strong unforgeability: see "Rules for callers".
- **Domain separation**: every operation binds a `purpose` label (HPKE `info` and aad or exporter
  context; the composite `ctx`), so a message sealed or signed for one purpose never opens or
  verifies under another. For sealed messages and exports the suite id is authenticated as well.
  For signatures the two-byte suite id is *not* covered by `M'`; the algorithm is bound
  cryptographically by the RFC 10073 label inside `M'`, and the suite id only selects it.
- **No oracle on open**: after the public header checks, every failure of `open` is the same
  `OpenFailed`. The one check after the header that rejects explicitly — a P-384 part of `enc`
  that is not a valid point — depends only on public data (draft-irtf-cfrg-hybrid-kems-12 §4.2).

## What it does not protect

- **Senders are not authenticated by `seal`.** HPKE base mode: anyone with the public key can
  seal. Combine with `sign` when the sender matters.
- **No forward secrecy per message** beyond what the recipient's key lifetime gives; a leaked
  recipient seed opens every message sealed to it.
- **Replay and ordering** are the caller's concern (put a counter or timestamp in the aad).
- **Metadata**: message length is visible (plaintext length + 1683).
- **Key storage, rotation and revocation** are outside the library.

## Rules for callers

1. **Never reuse a component key outside the composite.** RFC 10073 §3.1 and §9.3: the ML-DSA-87
   and ECDSA P-521 keys inside a composite key MUST NOT be used on their own or in another
   composite. Do not import an existing P-521 key (for example from a certificate) as the ECDSA
   half; generate composite keys with `sig_generate` only. The library cannot detect reuse: it
   accepts any well-formed 114-byte private key. This holds for the **external-signer API**
   too (`sign_prepare`, `sign_finish`, FD §4.2a): a P-521 key in a keystore (WebCrypto, Android
   Keystore, ...) that signs the composite's `M'` must sign nothing else, and the ML-DSA-87 seed of that
   composite must be used for nothing else (RFC 10073 §3.2 allows separate key stores, §9.3
   forbids reuse). `sign_finish` verifies the finished composite before returning it, so a wrong
   key, a wrong `M'` or a wrong purpose is an error, but it cannot know where else the hardware
   key is used.
   *Why `sign_prepare` makes no signature:* in the first version of this API the ML-DSA-87 half
   was signed at prepare time and handed back. A signature over `M'` that exists before the ECDSA
   half is checked is a valid ML-DSA-87 signature on its own: whoever can make the signer sign an
   `M'` of their choosing, or read that value from memory, a log or an exception, holds the
   stripped half that RFC 10073 §9.2.1 describes. The order now used is this library's own, stricter choice within §3.2, not prescribed by the RFC (step 4 makes the halves independent, step 5 only reports an error). Now `sign_finish` checks
   the seed against the public key, then the ECDSA half, signs with ML-DSA only after both pass,
   and verifies the whole; the prepared value is one use, not `Clone`, shows no content in `Debug`,
   and nothing returns the ML-DSA half on its own. The same holds in WebAssembly and TypeScript
   (opaque prepared object, no ML-DSA signature and no digest visible to JavaScript, seed copy
   wiped). This protects against a careless or confused caller, not against code running in the
   same page or process (XSS), which can call the same functions and the same `CryptoKey`.
2. **Composite signatures are not strongly unforgeable (not SUF-CMA, RFC 10073 §9.2.2).** Three
   reasons: ML-DSA and ECDSA are both randomised here, so every `sign` call yields a different
   valid signature for the same message; the halves of two valid signatures on the same message
   can be recombined into a third; and the verifier **accepts high S**, so anyone can turn a valid
   signature into another by replacing the ECDSA `s` with `n − s` (the RFC's own empty-ctx example `s` is
   high-S, its `sWithContext` is low-S, and RFC 10073 does not require low S). This last one needs no private key: any third
   party who sees a signature can make the second one (review L5-5). Never use signature bytes as a unique
   identifier, a deduplication key, a database key or a replay token; identify the signed
   *message* instead. Applications that need SUF-CMA should not use this signature.
3. **Choose purpose labels per use**, in the form `<product>/<use>/v<n>`, one label per kind of
   message, from one list per product (FD §5). Do not derive a purpose from untrusted input.
4. **Do not enable the `hazmat` feature in a product.** It only adds the module
   `pqc::hazmat` (sealing with caller-chosen encapsulation randomness, deterministic signing, the
   bare ECDSA P-521 verifier); `seal` and `sign` are unchanged by it. But Cargo unifies features
   across a build: if any crate in a dependent's dependency graph (a test helper declared as a
   normal dependency, a tool, a binding) enables `pqc/hazmat`, the module becomes callable from
   every crate in that build, including code that could reuse encapsulation randomness and destroy
   confidentiality. Check with `cargo tree -e normal,features -i pqc` that no normal dependency
   enables `hazmat`; enable it only in `[dev-dependencies]`.
5. **WebAssembly outside a JavaScript host.** On `wasm32-unknown-unknown` the crate enables
   `getrandom`'s `wasm_js` backend, which imports `crypto.getRandomValues` from JavaScript. On a
   non-JavaScript host (for example a wasmtime component) the module fails at instantiation
   because the imports are missing: fail-closed, not weak randomness. Such a host needs a
   different target (for example `wasm32-wasip2`), which this project has not built or tested.
6. **Treat `seal`'s arguments carefully.** Every argument is a byte slice; swapping `aad` and
   `plaintext` type-checks and puts the secret in the unencrypted slot. Name the variables at the
   call site.
7. **Export secrets are unauthenticated and implicitly rejected** (suite `0x0004`, FD §4.4).
   Anyone with the public key can make an encapsulation, and a tampered ML-KEM part, a different
   valid P-384 point, a wrong purpose or a wrong length yields an unrelated secret instead of an
   error. Bind the secret to an authenticated transcript or sign the encapsulation, and confirm it
   (a MAC or a first AEAD message) before relying on it. Derive several keys from one export with
   your own KDF.
8. **Check uploaded public keys** with `check_kem_public_key` / `check_sig_public_key` when you
   store them. Seal keys are `ML-KEM-1024 ek (1568) || P-384 point (97)`, signature keys
   `ML-DSA-87 pk (2592) || P-521 point (133)`; points are accepted only uncompressed. A key in
   the reverse order or with a compressed point is refused by the check, never silently converted.
9. **PHP: call only the public classes.** Use `Jw1980\Pqc\Pqc`, `PqcException` and `PqcError`;
   never call anything under `Jw1980\Pqc\Internal\` (internal, unstable). No public PHP method
   takes a randomness source; do not write the test-only static `MlKem1024P384::$testRandomness`
   through scope binding or reflection in a product (a fixed or reused source destroys
   confidentiality; review L5-4). Catch `PqcException`; `EnvironmentUnsupported` means the PHP
   runtime failed the package's OpenSSL self-test and nothing was computed (review L5-2).
10. **Sign a digest manifest for large inputs.** `sign` already hashes the message with SHA-512
   (RFC 10073); there is no streaming or prehash variant. For many or very large parts, sign a
   manifest of their SHA-256 digests with its own purpose and check each part against it.

## Edge-case rules (pinned by contract vectors in every binding)

### P-384 and P-521 public values (suites `0x0002`, `0x0004`: P-384; suite `0x0104`: P-521)

Every P-384 public value — the second part of a seal key and of `enc` — must be 97 bytes, and the
P-521 part of a signature key 133 bytes, `0x04 || x || y`, with `x < p`, `y < p`, on the curve (SP 800-186 §3.2.1.4 full
validation; cofactor 1, so no subgroup check is needed and the identity has no encoding).
Compressed (`0x02`, `0x03`), hybrid (`0x06`, `0x07`) and any other tag are refused, even for a valid
point. Refusals: `InvalidKey` in `seal`, `kem_encapsulate_export` and both checks; `OpenFailed` in
`open` and `kem_decapsulate_export`; `VerifyFailed` in `verify` (RFC 10073 §3.3 step 2).

In the Rust core the seal-side checks are `hpke` 0.15.2's (`PublicKey::from_sec1_point`) after its
own length and tag check; the signature-side check is `p521::ecdsa::VerifyingKey::from_sec1_bytes`
after an explicit tag check. In PHP, OpenSSL 3 validates the point, but it **accepts the hybrid and
compressed encodings**, so `P384::publicKey` and `P521::publicKey` check the length and the tag `0x04` themselves before it
hands the point (as an SPKI) to OpenSSL, which checks the coordinate bounds and the curve equation
(contract vectors `*-p384-hybrid-tag`, `*-p384-tag-0x02`, `*-p384-x-equals-p`, `*-p384-off-curve` and the `*-p521-*` equivalents).

### ECDSA signature encoding (suite `0x0104`)

The ECDSA half is a DER `Ecdsa-Sig-Value`, read **strictly**: in the Rust core by the `der` crate
through `ecdsa::Signature::from_der` (plus a maximum-length check), in PHP by the package's own reader
(`EcdsaP521`; OpenSSL's parser would take BER). Minimal lengths that match exactly (`81 LL` for the
SEQUENCE from 128 on, because two 66-byte integers make it up to 136 bytes), no trailing bytes,
positive minimally encoded integers of at most 66 value bytes, `1 ≤ r, s < n`. **High S is
accepted**; the signer always emits low S. The same rule passes all of Wycheproof
`ecdsa_secp521r1_sha512_test.json` (542 cases) in the core and in PHP. ECDSA uses SHA-512 over `M'`
(`ecdsa-with-SHA512`, RFC 10073 §6); the 64-byte digest is passed as a prehash and never padded to
66 bytes (RUSTSEC-2026-0662 concerns deterministic prehash signing with prehashes of 66 bytes or
more in `p521` 0.14.0, which is yanked and not used).

### ECDSA nonces

The core signs with RFC 6979 deterministic nonces with 66 bytes of fresh randomness as additional
input (RFC 6979 §3.6, through `ecdsa`'s `RandomizedPrehashSigner` on `p521`): a repeated or broken
generator does not repeat a nonce for different messages, and a fresh generator gives fresh
signatures. ECDSA private keys are never used in PHP or JavaScript.

## For dependent workspaces

A workspace that depends on `pqc` (for example `boekhouderv3`) does not use this repository's
`Cargo.lock` or `.cargo/config.toml`. It must:

1. **Take the lock entries.** `crates/pqc/Cargo.toml` pins the direct dependencies exactly and
   sets *minimum* versions for the security-relevant transitive crates (`ctutils` ≥ 0.4.9,
   `cmov` ≥ 0.5.4, `keccak` ≥ 0.2.2, `module-lattice` ≥ 0.2.6, `sha3` ≥ 0.12.0, `aes-gcm` ≥ 0.11.1).
   Cargo enforces those floors in the dependent's graph, but an older lock file there can still
   hold other versions of crates not listed. Run `cargo update -p <crate>` or compare the
   dependent's lock entries with this repository's `Cargo.lock`, and run `cargo audit` in the
   dependent. `hpke` also compiles `x-wing`, `curve25519-dalek`, `x25519-dalek`, `p256` and `p521`
   (unreachable from pqc's API); `cargo audit` reports advisories against them too, and the earlier
   floor `curve25519-dalek ≥ 5.1.0` (RUSTSEC-2026-0620) is no longer set because pqc no longer
   calls it — keep `curve25519-dalek` at 5.1.0 or later in the lock anyway.
2. **Optionally set the four `--cfg` flags** of `.cargo/config.toml` (`aes_backend="soft"`,
   `polyval_backend="soft"`, `sha2_backend="soft"`, `keccak_backend="soft"`). They are not needed
   for correctness: the suite passes without them and the contract vectors regenerate byte for
   byte (`tools/verify.sh` runs that configuration). They are recommended: they select the same
   portable code paths that were tested, including the bitsliced (fixsliced) software AES and the
   portable POLYVAL/GHASH, which are designed to run in constant time without AES-NI or CLMUL. A
   `RUSTFLAGS` environment variable replaces them entirely.
3. **Not enable `hazmat`** outside `[dev-dependencies]` (rule 4 above).
4. **Use a toolchain ≥ 1.88** (the `rust-version` of the pinned set; `sha2` 0.11.3 requires 1.88).

A PHP project that installs `jw-1980/pqc` does not use `packages/php/composer.lock` either (review
L5-6). `composer.json` pins `paragonie/pqcrypto_compat` `0.4.0` and `paragonie/sodium_compat` `2.6.3`
exactly; keep those constraints, and compare the project's lock entries with
`packages/php/composer.lock` (the tested commits are listed in `packages/php/README.md`,
"Dependency versions"), because a moved tag or a new release would change unaudited cryptographic
code. Run the package's test suite once on the deployment host's PHP and OpenSSL if they differ
from the tested set (PHP 8.3–8.5, OpenSSL 3.0.13 and 3.5.9, with and without ext-sodium).

## Residual risks

| Risk | Notes |
|---|---|
| **No external cryptographic review** | Neither this crate nor the design has been reviewed by an external cryptographer. A sceptical internal read-only review of the level-3 build took place on 9 December 2026 (findings F1–F15 in `status.md`); the level-5 rebuild has had no independent review yet. Neither is a substitute. |
| **Unaudited backends** | `hpke` 0.15.2 (including its MLKEM1024-P384 implementation and combiner), `ml-kem` 0.3.7, `ml-dsa` 0.1.3, `p384` 0.14.0, `p521` 0.14.1, `ecdsa` 0.17.1, `sec1` 0.8.1, `der` 0.8.3, `aes-gcm` 0.11.1 (RustCrypto) have had no published third-party audit known to this project. The `p521` README itself says the crate has not been independently audited and that its operations use `subtle` and constant-time formulas but that the generated assembly was not assessed to be constant time; this project did not measure it either. `p521` 0.14.0 is **yanked** on crates.io and affected by RUSTSEC-2026-0662 (private-key leak when deterministic ECDSA prehash signing is given a prehash of 66 bytes or more; fixed in 0.14.1 with `ecdsa` ≥ 0.17.1): the pins are `=0.14.1` and a lock with `ecdsa` 0.17.1. `ml-dsa` 0.1.3 (9 December 2026) fixes operand-dependent long multiplies on Arm Cortex-M3, which does not affect x86-64 or WebAssembly; no open advisory against 0.1.2 or 0.1.3 was found in OSV on 22 December 2026. `ml-kem` 0.3.5–0.3.7 were all released on 8 December 2026 and rewrote NTT arithmetic: re-check its changelog before first production use. The advisory status is in `status.md`. |
| **PHP: unaudited pure-PHP post-quantum code** | The PHP package encapsulates ML-KEM-1024 (`MLKem1024::encapsulateInternal`) and verifies ML-DSA-87 (`Compat::mldsa87_verify`) with `paragonie/pqcrypto_compat` 0.4.0, pure PHP, unaudited, with no constant-time claim. It handles no long-term private key, but `seal` and `kemEncapsulateExport` process ephemeral secrets in PHP (review L5-3): the encapsulation randomness, the ML-KEM message `m` and `ss_PQ`, the ephemeral P-384 scalar (range-checked in PHP, used in OpenSSL) and `ss_T`, the combined shared secret, the HPKE key schedule outputs, the exported secret, and the caller's plaintext and aad. A timing side channel in the pure-PHP ML-KEM code could reveal `m`, the post-quantum half of one message's key, to a co-located attacker; the P-384 half then still protects that message at classical strength. Shared hosting with untrusted co-tenants is exactly that setting: seal elsewhere if this matters. The package refuses to run (`EnvironmentUnsupported`) when its OpenSSL self-test fails (OpenSSL older than 3, wrong P-384 or AES-GCM known answers, lax point validation). P-384 (point validation, ECDH, ECDSA verification) and AES-256-GCM run in OpenSSL 3. Every PHP result is checked against the core's vectors (exact bytes for seal and export). libsodium has no MLKEM1024-P384 or ML-DSA, so no native backend is available (FD §14 Q4). |
| **WASM is not constant-time** | WebAssembly engines give no constant-time guarantees; JIT tiers may introduce timing differences. The crate forces portable (non-SIMD, non-assembly) backends through `--cfg` flags, which makes behaviour uniform, not constant-time. Treat in-browser private-key operations as exposed to timing side channels from same-origin or co-located code. No timing analysis of any backend was done. |
| **Zeroisation is best effort** | The core wipes the secrets it owns (seeds, private keys, encapsulation randomness, signing randomness, opened plaintext) and enables the `zeroize` features of ml-kem and ml-dsa. Intermediates inside `hpke`, `p384`, `ml-kem` and `ml-dsa` were not reviewed for the level-5 path; the level-3 review found unwiped stack copies in x-wing and ml-dsa (`rnd`, `rho''`), and similar copies must be assumed. Copies the caller makes (for example through `as_bytes`, or JavaScript/PHP strings) are the caller's. The PHP package wipes its own temporary strings with ext-sodium's native `sodium_memzero` when that extension is loaded and otherwise overwrites them in place; it never calls sodium_compat's polyfill, which always throws (review L5-1). |
| **Portable backends everywhere** | The `.cargo/config.toml` flags select software backends on native targets too, trading speed for uniformity. They apply only when building inside this workspace. |
| **Draft standards** | MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 on draft-irtf-cfrg-hybrid-kems-12) and its HPKE KEM id `0x0051` (draft-ietf-hpke-pq-05) are drafts. The final RFCs may differ; a change would be a new suite id. RFC 10073 is published. |
| **Advisory basis of D12** | The move away from X25519/Ed25519 rests on press and expert readings of NSA advisory PP-26-4956, whose text was not read; no attack on 256-bit curves has been published. P-384 is what the advisory still accepts, not a proven-secure choice. |
| **Hedged signatures** | ML-DSA signing uses 32 fresh random bytes (hedged, FIPS 204) and ECDSA 66 bytes of RFC 6979 additional input. If the OS generator fails, `sign` returns `RandomnessUnavailable`; it never falls back silently. The deterministic variant exists only behind the `hazmat` feature (for vectors). A fresh signature is not verified before it is returned (optional hardening, review F14). |
| **Randomness source** | `getrandom` (OS generator; `crypto.getRandomValues` on wasm32-unknown-unknown; `random_bytes` in PHP). |
| **Panics** | ML-DSA signing can in theory fail after its internal rejection-loop bound, and an encapsulation can in theory draw a P-384 scalar of zero or at least the group order (probability below 2⁻¹⁸⁹); the Rust core panics in both cases rather than returning a weaker result or reading unsupplied randomness. The PHP package redraws the scalar instead (at most four draws). |
