# Security notes

**Unaudited.** No external cryptographer has reviewed this library or its design, and the RustCrypto
backends it uses have no published third-party audit known to this project. Do not protect production
data with it until that review has taken place (functional design §9, §14 Q3). What was and was not
verified is in [`status.md`](status.md).

## What the library protects

- **Confidentiality and integrity of sealed messages** against an attacker who records traffic
  now and has a quantum computer later ("harvest now, decrypt later"), as long as *either*
  ML-KEM-768 *or* X25519 holds (X-Wing combiner).
- **Authenticity of signatures** as long as *either* ML-DSA-65 *or* Ed25519 is unforgeable:
  verification requires both halves (RFC 10073 composite). This is existential unforgeability
  (EUF-CMA), not strong unforgeability: see "Rules for callers".
- **Domain separation**: every operation binds a `purpose` label (HPKE `info` and aad; the
  composite `ctx`), so a message sealed or signed for one purpose never opens or verifies
  under another. For sealed messages the suite id is authenticated as well (inside the HPKE
  aad). For signatures the two-byte suite id is *not* covered by `M'`; the algorithm is bound
  cryptographically by the RFC 10073 label inside `M'`, and the suite id only selects it.
- **No oracle on open**: after the public header checks, every failure of `open` is the same
  `OpenFailed`.

## What it does not protect

- **Senders are not authenticated by `seal`.** HPKE base mode: anyone with the public key can
  seal. Combine with `sign` when the sender matters.
- **No forward secrecy per message** beyond what the recipient's key lifetime gives; a leaked
  recipient seed opens every message sealed to it.
- **Replay and ordering** are the caller's concern (put a counter or timestamp in the aad).
- **Metadata**: message length is visible (plaintext length + 1138).
- **Key storage, rotation and revocation** are outside the library.

## Rules for callers

1. **Never reuse a component key outside the composite.** RFC 10073 §3.1 and §9.3: the ML-DSA-65
   and Ed25519 keys inside a composite key MUST NOT be used on their own or in another composite.
   Do not import an existing Ed25519 (or ML-DSA) seed as the second (or first) half of a private
   key; generate composite keys with `sig_generate` only. The library cannot detect reuse: it
   accepts any 64 bytes as a private key.
2. **Composite signatures are not strongly unforgeable (not SUF-CMA, RFC 10073 §9.2.2).** ML-DSA
   is hedged, so every `sign` call yields a different valid signature for the same message, and
   the halves of two valid signatures on the same message can be recombined into a third. Never
   use signature bytes as a unique identifier, a deduplication key, a database key or a replay
   token; identify the signed *message* instead. Applications that need SUF-CMA should not use
   this signature.
3. **Choose purpose labels per use**, in the form `<product>/<use>/v<n>`, one label per kind of
   message, from one list per product (FD §5). Do not derive a purpose from untrusted input.
4. **Do not enable the `hazmat` feature in a product.** It only adds the module
   `pqc::hazmat` (sealing with a caller-chosen encapsulation seed, deterministic signing); `seal`
   and `sign` are unchanged by it. But Cargo unifies features across a build: if any crate in a
   dependent's dependency graph (a test helper declared as a normal dependency, a tool, a
   binding) enables `pqc/hazmat`, the module becomes callable from every crate in that build,
   including code that could reuse an encapsulation seed and destroy confidentiality. Check with
   `cargo tree -e normal,features -i pqc` that no normal dependency enables `hazmat`; enable it
   only in `[dev-dependencies]`.
5. **WebAssembly outside a JavaScript host.** On `wasm32-unknown-unknown` the crate enables
   `getrandom`'s `wasm_js` backend, which imports `crypto.getRandomValues` from JavaScript. On a
   non-JavaScript host (for example a wasmtime component) the module fails at instantiation
   because the imports are missing: fail-closed, not weak randomness. Such a host needs a
   different target (for example `wasm32-wasip2`), which this project has not built or tested.
6. **Treat `seal`'s arguments carefully.** Every argument is a byte slice; swapping `aad` and
   `plaintext` type-checks and puts the secret in the unencrypted slot. Name the variables at the
   call site.
7. **Export secrets are unauthenticated and implicitly rejected** (suite `0x0003`, FD §4.4).
   Anyone with the public key can make an encapsulation, and a tampered encapsulation, a wrong
   purpose or a wrong length yields an unrelated secret instead of an error. Bind the secret to
   an authenticated transcript or sign the encapsulation, and confirm it (a MAC or a first AEAD
   message) before relying on it. Derive several keys from one export with your own KDF.
8. **Check uploaded public keys** with `check_kem_public_key` / `check_sig_public_key` when you
   store them. Seal keys are `ML-KEM-768 ek || X25519` (X-Wing order); a key in the reverse order
   has the same length and is refused by the check, never silently reordered.
9. **Sign a digest manifest for large inputs.** `sign` already hashes the message with SHA-512
   (RFC 10073); there is no streaming or prehash variant. For many or very large parts, sign a
   manifest of their SHA-256 digests with its own purpose and check each part against it.

## Edge-case rules (pinned by contract vectors in every binding)

### Ed25519 rule (signature suite `0x0101`)

The Ed25519 half is verified with ed25519-dalek's `verify_strict`:

- `S` must be canonical (`S < L`); `S + L` is rejected;
- `R` and the public key `A` must not be of small order (identity and the other torsion points),
  in any encoding;
- `R` is compared as bytes with the canonical encoding of `[S]B − [h]A`, so a non-canonical `R`
  fails;
- the **cofactorless** equation is used; a mixed-order key (`aB + T`) is therefore accepted only
  when the cofactorless equation holds (for example when `h ≡ 0 mod 8`).

libsodium 1.0.18 to 1.0.22 (`crypto_sign_verify_detached`, used by the PHP package) gives the same
answer on all eleven `verify/ed-*` cases of `vectors/pqc-v1.json` (run in this repository with
libsodium 1.0.18; 1.0.22 by source reading in the review of 9 December 2026). The cases and the
answers of a lax (`verify`) and of a cofactored verifier are tabulated in
`crates/pqc/tests/ed25519_strict.rs`. A non-canonical encoding of a public key of *large* order is
not rejected explicitly by ed25519-dalek (libsodium rejects it); nobody can produce a signature for
such a key (its discrete logarithm is unknown), so this difference cannot be exercised.

**Watch item:** libsodium's `master` branch (ChangeLog "1.0.22-stable", not in any release tag
as of 9 December 2026) switches to the **cofactored** equation. That libsodium would accept
`verify/ed-r-plus-torsion`, `verify/ed-mixed-order-key` and `verify/ed-small-order-r`, which the
Rust core rejects: a malicious key holder could then make signatures that verify in PHP and not
in Rust/WebAssembly. Only the key holder can make them, and the ML-DSA half is unaffected. The
PHP test `VectorsTest::testEd25519StrictnessMatchesTheCore` fails on such a host and names the
libsodium version; decide then whether to switch the core to the cofactored rule (a new decision,
with new expected answers in the vectors) or to check the edge cases in PHP before calling
libsodium. The JavaScript test oracle (`@noble/curves`, cofactored) already differs on these
cases plus `verify/ed-identity-r`; that list is pinned in `packages/js/test/oracle.test.ts`.

### Non-contributory X25519 (seal suite `0x0001`)

An all-zero X25519 shared secret is **rejected** in both directions, matching libsodium 1.0.22's
X-Wing and ext-sodium (FD §7): `seal` refuses a public key whose X25519 part is a low-order point
(`InvalidKey`); `open` refuses a message whose X25519 ciphertext part is a low-order point
(`OpenFailed`). Both checks use x25519-dalek's `was_contributory` (constant-time comparison) and
depend only on public data. The X-Wing draft does not specify either behaviour; if the RFC picks
acceptance, this is a new decision.

## For dependent workspaces

A workspace that depends on `pqc` (for example `boekhouderv3`) does not use this repository's
`Cargo.lock` or `.cargo/config.toml`. It must:

1. **Take the lock entries.** `crates/pqc/Cargo.toml` pins the direct dependencies exactly and
   sets *minimum* versions for the security-relevant transitive crates (`curve25519-dalek`
   ≥ 5.1.0 for RUSTSEC-2026-0620, `ctutils` ≥ 0.4.9, `cmov` ≥ 0.5.4, `keccak` ≥ 0.2.2,
   `module-lattice` ≥ 0.2.6, `sha3` ≥ 0.12.0, `chacha20` ≥ 0.10.2, `poly1305` ≥ 0.9.1). Cargo
   enforces those floors in the dependent's graph, but an older lock file there can still hold
   other versions of crates not listed. Run `cargo update -p <crate>` or compare the dependent's
   lock entries with this repository's `Cargo.lock`, and run `cargo audit` in the dependent.
2. **Optionally set the five `--cfg` flags** of `.cargo/config.toml`
   (`curve25519_dalek_backend="serial"`, `chacha20_backend="soft"`, `poly1305_backend="soft"`,
   `sha2_backend="soft"`, `keccak_backend="soft"`). They are not needed for correctness: the
   suite passes without them and the contract vectors regenerate byte for byte (`tools/verify.sh`
   runs that configuration). They are recommended: they select the same portable code paths that
   were tested, and they would have kept the AVX-512 code of RUSTSEC-2026-0620 out of a build even
   with a vulnerable `curve25519-dalek`. A `RUSTFLAGS` environment variable replaces them entirely.
3. **Not enable `hazmat`** outside `[dev-dependencies]` (rule 4 above).
4. **Use a toolchain ≥ 1.88** (the `rust-version` of the pinned set; `sha2` 0.11.3 requires 1.88).

## Residual risks

| Risk | Notes |
|---|---|
| **No external cryptographic review** | Neither this crate nor the design has been reviewed by an external cryptographer. A sceptical internal read-only review took place on 9 December 2026 (findings F1–F15 in `status.md`); it is not a substitute. |
| **Unaudited backends** | `hpke` 0.15.2, `x-wing` 0.1.1, `ml-kem` 0.3.7, `ml-dsa` 0.1.2 (RustCrypto) have had no published third-party audit known to this project. `ml-kem` 0.3.5–0.3.7 were all released on 8 December 2026 and rewrote NTT arithmetic: re-check its changelog before first production use. `ed25519-dalek`/`curve25519-dalek` have a longer track record. The PHP package's `paragonie/pqcrypto_compat` is unaudited and makes no constant-time claim (used for public operations only). The advisory status is in `status.md`. |
| **WASM is not constant-time** | WebAssembly engines give no constant-time guarantees; JIT tiers may introduce timing differences. The crate forces portable (non-SIMD, non-assembly) backends through `--cfg` flags, which makes behaviour uniform, not constant-time. Treat in-browser private-key operations as exposed to timing side channels from same-origin or co-located code. No timing analysis of any backend was done. |
| **Zeroisation is best effort** | The core wipes the secrets it owns (seeds, private keys, encapsulation seed, signing randomness, opened plaintext) and enables the `zeroize` features of its dependencies. Intermediates inside the dependencies are not all wiped: x-wing 0.1.1 leaves the 64-byte ML-KEM seed, the X25519 secret and `ss_M` in stack arrays; ml-dsa 0.1.2 leaves `rnd` and `rho''`. Copies the caller makes (for example through `as_bytes`, or JavaScript/PHP strings) are the caller's. |
| **Portable backends everywhere** | The `.cargo/config.toml` flags select software backends on native targets too, trading speed for uniformity. They apply only when building inside this workspace. |
| **Draft standards** | X-Wing (draft-connolly-cfrg-xwing-kem-11) and HPKE-PQ (draft-ietf-hpke-pq-05) are drafts; KEM id `0x647a` is assigned. The final RFCs may differ (including on non-contributory shares). |
| **Hedged signatures** | ML-DSA signing uses 32 fresh random bytes (hedged, FIPS 204). If the OS generator fails, `sign` returns `RandomnessUnavailable`; it never falls back silently. The deterministic variant exists only behind the `hazmat` feature (for vectors). A fresh signature is not verified before it is returned (optional hardening, review F14). |
| **Randomness source** | `getrandom` (OS generator; `crypto.getRandomValues` on wasm32-unknown-unknown; `random_bytes` in PHP). |
| **Panics** | ML-DSA signing can in theory fail after its internal rejection-loop bound (probability negligible); the crate panics there rather than returning a weaker signature. |
