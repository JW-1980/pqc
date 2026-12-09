# pqc — functional design

**Status:** design accepted for build, 9 December 2026. What is built and what was actually run is recorded in
[`status.md`](status.md); this document describes intent and never claims a test result.

**Research behind it** (three studies of 9 December 2026, sources with URL and date in each):
the standards and library study, the inventory of `boekhouderv3`, and the inventory of `passkey`.
Their conclusions are summarised in §2 and §12; anything they could not verify is listed in §14 as unknown.

## 1. Purpose

One small library that gives every product of ours the same two post-quantum operations, with the same bytes
on every platform:

1. **Seal / open** — encrypt a message to a recipient's public key (confidentiality that survives a future
   quantum computer, including traffic or files recorded today).
2. **Sign / verify** — sign a message so that it cannot be forged by a future quantum computer.

Two supporting operations use the same keys (added 9 December 2026 for `boekhouderv3`, gaps G4 and G5):
**public-key checks** (validate a stored or uploaded public key without using it) and **shared-secret export**
(establish a fresh secret with a recipient's seal key, for protocols that derive their own session keys).

Both are **hybrid**: a classical algorithm and a post-quantum algorithm together, so that an attacker has to
break both. There is no mode in which only one of them protects the data.

The library exists because the inventory of `boekhouderv3` found seven different home-made ways of combining
a classical and a post-quantum key exchange and four different hybrid-signature constructions, spread over
four Rust library families, a JavaScript library and two PHP FFI libraries. None follows a published
construction, several do not bind the ciphertext or the public keys, and none has cross-implementation
vectors from a standard. Operator decision PQC-AUDIT-A9 (8 December 2026, `boekhouderv3`) asks for exactly
one recipe; this library is that recipe.

## 2. Decisions

| # | Decision | Reason |
|---|---|---|
| D1 | **Key encapsulation: X-Wing** (ML-KEM-768 + X25519; HPKE KEM id `0x647a`) | The only hybrid KEM that is at the same time named by NIST SP 800-227 as its example, specified with test vectors (draft-connolly-cfrg-xwing-kem-11, identical to MLKEM768-X25519 in the CFRG concrete-hybrid-kems draft), shipped in libsodium 1.0.22 and PHP 8.6, and available in Rust, JavaScript and PHP. It binds the X25519 ciphertext and public key itself. |
| D2 | **Encryption: HPKE base mode, single shot** — KEM `0x647a`, KDF HKDF-SHA256 `0x0001`, AEAD ChaCha20-Poly1305 `0x0003` | HPKE (RFC 9180) is the standard way to turn a KEM into public-key encryption; the Rust core does not write a key schedule itself (it uses the `hpke` crate). This exact combination is a standard pairing: draft-ietf-hpke-pq-05 Appendix A.5 ("MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305") has an official test vector for it, which the core passes (`vectors/third-party/hpke-pq/`). ChaCha20-Poly1305 is constant-time in software (WebAssembly, PHP), AES is not. Single shot avoids the nonce-reuse class of bugs found in two HPKE libraries. **Exception, PHP:** the PHP package contains its own RFC 9180 base-mode key schedule and single-shot seal (about 40 lines, `packages/php/src/Internal/Hpke.php`), because the maintained PHP HPKE library (`paragonie/hpke`) requires ext-gmp and ECC libraries that shared hosting cannot be assumed to have. It is proven byte-exact against the core: with each seal vector's encapsulation seed it reproduces the core's sealed bytes, and its seals open in the core. |
| D3 | **Signature: composite ML-DSA-65 + Ed25519 with SHA-512 pre-hash** (RFC 10073, `MLDSA65-Ed25519-SHA512`) | A published standard since November 2026. Both halves must verify. Keys are seeds. Domain separation is built in. |
| D4 | **Security level 3** (ML-KEM-768, ML-DSA-65) | Recommended by BSI TR-02102-1, "acceptable" for AIVD/CWI/TNO. The only standard level-5 hybrid KEM (MLKEM1024-P384) does not exist in libsodium or PHP. A suite id is reserved for level 5 (§4). This is an open question for the operator (§14). |
| D5 | **One Rust core**, compiled to native and to WebAssembly; a TypeScript package wraps the WebAssembly build | One implementation of the secret-key operations instead of three. The browser no longer holds long-term post-quantum secrets in pure JavaScript, which its own library says is not constant-time. |
| D6 | **PHP does public operations only**: verify a signature, seal to a public key | The servers store ciphertext and do not compute on it. Pure PHP cannot be constant-time, so no long-term post-quantum private key is ever used in PHP. It needs no FFI and therefore works on shared hosting. |
| D7 | **Private keys are 32-byte seeds, never expanded keys** | Required by X-Wing and RFC 10073. An expanded ML-KEM key can be malformed in ways a seed cannot. |
| D8 | **No negotiation, no fallback, no legacy suites** | Operator premise of 8 December 2026: nothing has been in production, so nothing old has to stay readable. An unknown suite id is an error. |
| D10 | **Shared-secret export is a separate suite** (`0x0003`): the HPKE exporter (RFC 9180 §5.3), single shot (§6.2), base mode, X-Wing / HKDF-SHA256 / the export-only AEAD id `0xffff` (§7.3) | Products need a fresh secret for their own key schedules (SFrame and the session keys of *meekijken*, the SPAKE2 transcript of *kennismaking*); without it each would seal a random secret and run HKDF itself, a home-made construction again. The exporter is HPKE's standard interface for this. The export-only AEAD id is what RFC 9180 prescribes when no AEAD is used, and because it is part of the key schedule's suite id the exported secret is cryptographically separate from every seal (AEAD `0x0003`) of the same encapsulation. Length 16 to 64 bytes: shorter is a footgun, longer is better derived by the product's own KDF from 32 bytes. Decided on the sources: RFC 9180 §5.3, §6.2, §7.3; draft-ietf-hpke-pq-05 A.5 exports (our test oracle's exporter reproduces them). |
| D11 | **Public keys can be validated without use** | Servers store uploaded keys (`boekhouderv3` chat accounts, partner-feed keys, cloud key holders); refusing a bad key at upload is better than at first use, and the check must be the same in all three languages. `check_kem_public_key` runs exactly `seal`'s checks; `check_sig_public_key` checks the length and the Ed25519 part (§6). |
| D9 | **The core hides its backend** | The RustCrypto crates are unaudited and still receive timing fixes. The public API exposes bytes only, so the backend can be swapped (for example for AWS-LC) without changing one byte on the wire. |

What the library deliberately does **not** do: TLS (stays X25519MLKEM768 through rustls and aws-lc-rs),
passkeys (no certified authenticator makes ML-DSA passkeys; see §11), symmetric file formats, key storage,
policy distribution, and COSE (there is no assigned COSE algorithm for ML-DSA-65 + Ed25519).

## 3. Operations

All inputs and outputs are byte strings. `purpose` is an ASCII label from the registry of the calling
product (§5); it is mandatory and may not be empty.

| Operation | Input | Output |
|---|---|---|
| `kem_generate()` | randomness | recipient key pair: private seed (32) and public key (1216) |
| `kem_public_key(seed)` | private seed | public key (1216) |
| `seal(public_key, purpose, aad, plaintext)` | | sealed message (§4.1) |
| `open(seed, purpose, aad, sealed)` | | plaintext, or one error |
| `sig_generate()` | randomness | signing key pair: private key (64) and public key (1984) |
| `sig_public_key(private)` | | public key (1984) |
| `sign(private, purpose, message)` | | signature (§4.2) |
| `verify(public_key, purpose, message, signature)` | | accepted or rejected |
| `key_id(public_key)` | a public key of 1216 or 1984 bytes, anything else is `InvalidKey` | SHA-256 of the public key bytes (32) |
| `check_kem_public_key(public_key)` | | accepted, or `InvalidKey`: exactly the checks `seal` runs (§6) |
| `check_sig_public_key(public_key)` | | accepted, or `InvalidKey` (§6) |
| `kem_encapsulate_export(public_key, purpose, length)` | `length` 16–64 | encapsulation (§4.4, 1122) and a secret of `length` bytes |
| `kem_decapsulate_export(seed, purpose, encapsulation, length)` | | the same secret, or one error |

Deterministic variants (`seal` and `kem_encapsulate_export` with a caller-supplied encapsulation seed, key generation from a seed) exist
only for test vectors and are not exported by the WebAssembly or PHP packages, except key generation from a
seed, which is how a stored key is loaded.

## 4. Wire formats

Every sealed message and every signature starts with a two-byte suite id, big-endian. The registry is one
machine-readable file, [`registry/suites.json`](../registry/suites.json); every binding reads its constants
from it or is tested against it.

| Suite id | Meaning | Status |
|---|---|---|
| `0x0001` | HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305 | built |
| `0x0002` | reserved: level-5 encryption, MLKEM1024-P384 (HPKE KEM `0x0051`) | not built |
| `0x0003` | HPKE base exporter, X-Wing / HKDF-SHA256 / export-only (`0xffff`) | built |
| `0x0101` | composite ML-DSA-65 + Ed25519, SHA-512 | built |
| `0x0102` | reserved: composite ML-DSA-65 + ECDSA P-256 (classical half in hardware) | not built |
| `0x0103` | reserved: level-5 signature, composite ML-DSA-87 + ECDSA P-384, SHA-512 (RFC 10073, OID 1.3.6.1.5.5.7.6.49) | not built |

The two level-5 reservations follow the research of 9 December 2026 (Q1): MLKEM1024-P384 is the only
standardised level-5 hybrid KEM (draft-irtf-cfrg-concrete-hybrid-kems-04; KEM id `0x0051` in
draft-ietf-hpke-pq-05), and `id-MLDSA87-ECDSA-P384-SHA512` is the level-5 composite of RFC 10073 (the OID
was read from the certificate in the RFC's test-vector file, `vectors/third-party/rfc10073/`). KDF, AEAD,
sizes and the exact wire layout are fixed only when a suite is built; the ECDSA half is DER-encoded, so that
signature has a variable length. A level-5 export suite gets its own id when it is needed.

### 4.1 Sealed message (suite `0x0001`)

```
sealed = suite_id (2) || enc (1120) || ciphertext (len(plaintext) + 16)
```

- `enc` is the X-Wing ciphertext; `ciphertext` is the HPKE single-shot output.
- HPKE `info` = `purpose`.
- HPKE `aad` = `suite_id (2) || len(purpose) (1) || purpose || aad` — the suite id and the purpose are
  authenticated a second time, together with the caller's own associated data.
- Overhead: 1138 bytes. For large payloads the caller seals a random 32-byte content key and encrypts the
  payload symmetrically; the library does not define that outer format.

### 4.2 Signature (suite `0x0101`)

```
signature   = suite_id (2) || ML-DSA-65 signature (3309) || Ed25519 signature (64)      = 3375 bytes
public key  = ML-DSA-65 public key (1952) || Ed25519 public key (32)                    = 1984 bytes
private key = ML-DSA-65 seed (32) || Ed25519 seed (32)                                  =   64 bytes
```

The bytes after the two-byte suite id are exactly the RFC 10073 signature (`mldsaSig || tradSig`) and the
public and private keys are exactly the RFC 10073 encodings, with `ctx = purpose`. The suite id itself is not
part of the RFC signature and is not covered by `M'` (it selects the algorithm; the label inside `M'` binds
the algorithm cryptographically). The message representative is:

```
M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA65-Ed25519-SHA512" || len(ctx) (1) || ctx || SHA-512(M)
```

ML-DSA-65 signs `M'` with the label as its FIPS 204 context, hedged (fresh randomness; RFC 10073 leaves the
choice open, BSI prescribes hedged); Ed25519 signs `M'`.
Verification accepts only if **both** verify. The message-representative construction is the only
cryptographic code the project writes itself, and it is checked against the RFC's own vectors.

### 4.3 Keys

Public keys travel as the raw bytes above, without a prefix; the context in which a key is stored says what
it is. A key id is the SHA-256 of those bytes.

**Seal public key layout (G12): `ML-KEM-768 encapsulation key (1184) || X25519 public key (32)`**, exactly as
X-Wing (draft-connolly-cfrg-xwing-kem-11 §5.2) defines it. Some existing formats put the X25519 key first;
such a key has the same length, so a length check cannot tell. `check_kem_public_key` (and `seal`) refuse a
swapped key with overwhelming probability, because its ML-KEM part then fails the FIPS 203 modulus check
(contract vector `check_kem_public_key/swapped-layout`). Convert old keys by reordering, never by guessing.

### 4.4 Export encapsulation (suite `0x0003`)

```
encapsulation    = suite_id (2) || enc (1120)                       = 1122 bytes
HPKE             = RFC 9180 base mode; kem 0x647a, kdf 0x0001, aead 0xffff (export-only)
HPKE info        = purpose
exporter_context = suite_id (2) || len(purpose) (1) || purpose
secret           = Context.Export(exporter_context, length), 16 <= length <= 64
```

The same seal key pair is used (the X-Wing key). Properties callers must know (`docs/security.md`):

- **No sender authentication** (base mode): anyone with the public key can create an encapsulation. Bind the
  secret to an authenticated transcript, or sign the encapsulation (§4.2).
- **Implicit rejection**: ML-KEM decapsulation never fails on a tampered `enc`; the recipient then derives an
  unrelated secret. A wrong purpose or length likewise gives a different secret, not an error. The only
  failure after the frame checks is a low-order X25519 part of `enc` (`OpenFailed`, as in `open`). Confirm the
  secret (a MAC or the first AEAD message under a derived key) before relying on it.
- Exporting from one encapsulation gives one secret; products derive their several keys from it with their own
  KDF and labels.

## 5. Purpose labels

A purpose is 1 to 255 bytes of printable ASCII, in the form `<product>/<use>/v<n>`, for example
`boekhouder/server-backup/v3`. It reaches the cryptography through the two standard slots only (HPKE `info`
and the composite `ctx`). A message sealed or signed for one purpose never opens or verifies under another.
Each product keeps the list of its purposes in one file. The library enforces only length and character set
(1 to 255 bytes, each `0x20`–`0x7e`); the `<product>/<use>/v<n>` form is a convention.

## 6. Errors

The library has a deliberately small error set, and decryption does not say *why* it failed:

| Error | When |
|---|---|
| `InvalidPurpose` | empty, longer than 255 bytes or not printable ASCII |
| `InvalidKey` | wrong length; a seal public key that fails the ML-KEM encapsulation-key check or whose X25519 part is a low-order point (all-zero X25519 shared secret, §7); in `check_sig_public_key`, an Ed25519 part that is not a point of the prime-order subgroup |
| `UnsupportedSuite` | the first two bytes are not a built suite |
| `Malformed` | the message is too short or has the wrong length for its suite |
| `OpenFailed` | any failure to open a sealed message |
| `VerifyFailed` | either half of a signature does not verify |
| `RandomnessUnavailable` | the operating system's random generator failed |
| `InvalidLength` | a requested export secret length outside 16–64 (export operations only) |

There is no partial success, no warning result and no fallback.

Two notes on where an error lands:

- In `verify`, an Ed25519 half of the public key that is the right length but does not decode to a curve
  point gives `VerifyFailed`, not `InvalidKey`: RFC 10073 §3.3 step 2 treats an undecodable component key as
  an invalid signature. `InvalidKey` in `verify` means only a public key of the wrong length.
- `seal` can in theory return `Malformed` for a plaintext beyond the AEAD's length limit (about 256 GiB),
  which is outside that error's usual meaning; it is unreachable in practice.

- `check_sig_public_key` is stricter than `verify`. Every 1952-byte string decodes as an ML-DSA-65 public key
  (FIPS 204 `pkDecode` has no invalid inputs), so only the length is checked there. The Ed25519 part must
  decode to a point that is not of small order and lies in the prime-order subgroup — the rule of libsodium's
  `crypto_core_ed25519_is_valid_point` and `crypto_sign_ed25519_pk_to_curve25519`. A non-canonical encoding
  (`y ≥ p`) decodes to a point with `y < 19`, and none of those is both of large order and in the subgroup, so
  it is refused as well. `verify` (RFC 10073, `verify_strict`) can accept a signature under a mixed-order key
  in rare cases (`verify/ed-mixed-order-key-h-0-mod-8`); the check refuses such a key
  (`check_sig_public_key/ed-mixed-order`). Honestly generated keys always pass.

The error precedence (which check wins when several inputs are wrong) is fixed in `vectors/README.md` and
tested in every binding.

## 7. Failure and misuse analysis

| Risk | Treatment |
|---|---|
| A caller disables the post-quantum half | Impossible: no such parameter exists. |
| Downgrade by an attacker | The suite id is authenticated (HPKE `aad`); there is only one suite per operation; unknown ids are refused. |
| Cross-purpose replay | Purpose is bound in `info`/`ctx` and again in `aad`. |
| Malformed public key | Length check, the FIPS 203 encapsulation-key check, and the X25519 contributory check (below) before use. |
| Malformed private key | Cannot exist: private keys are seeds. |
| Nonce reuse | Single-shot HPKE with a fresh encapsulation per message; no reusable context is exposed. |
| Weak randomness | The operating system generator (`getrandom`; `crypto.getRandomValues` in the browser; `random_bytes` in PHP). A failure of the generator is an error, never a silent default. |
| Secrets left in memory | **Best effort only.** The Rust core wipes what it owns on drop: seeds and private keys (`Secret`), the encapsulation seed and signing randomness, the opened plaintext, and, through the enabled `zeroize` features, the hpke shared secret and the x-wing, ml-kem, ml-dsa and dalek key types. Intermediates inside the dependencies are **not** all wiped: x-wing 0.1.1 copies the 64-byte ML-KEM seed `d‖z`, the 32-byte X25519 secret (`expand_key`/`read_from`) and the ML-KEM shared secret `ss_M` into stack arrays it does not clear; ml-dsa 0.1.2 leaves the signing randomness `rnd` and `rho''` on the stack (review F7, 9 December 2026). libsodium wipes the equivalents. JavaScript and PHP callers hold copies the library cannot wipe; this is documented, not hidden. |
| Timing leaks in pure JavaScript or PHP | Secret-key operations run only in the Rust core (native or WebAssembly). WebAssembly is better than JavaScript here but is not a constant-time guarantee; this residual risk is stated in `security.md`. |
| Backend bug in an unaudited crate | Exact version pins of the direct dependencies and minimum versions (security floors) for the security-relevant transitive ones, so that a dependent workspace cannot resolve a known-vulnerable release (`docs/security.md` "For dependent workspaces"); standard test vectors including negative ones (§9), among them the official HPKE-PQ vector for this exact ciphersuite; independent test oracles that share only primitives with the code under test (the key schedule in the Rust tests, `@noble/*` in the JavaScript tests); and D9 so the backend can be replaced. |
| An all-zero X25519 result (non-contributory share) | **Rejected** in both directions, as libsodium 1.0.22's X-Wing and ext-sodium do (operator decision, 9 December 2026, after review F1). `seal` refuses a public key whose X25519 part is a low-order point (`InvalidKey`); `open` refuses a message whose X25519 ciphertext part is one (`OpenFailed`, through the `hpke` crate's `XWingRejectNonContrib`). Rationale: draft-connolly-cfrg-xwing-kem-11 is silent on the all-zero case (RFC 7748 §6.1 lets an implementation abort), so implementations inherit their X25519 library's behaviour; libsodium and PHP reject, and the CFRG has said the RFC will pick one behaviour. Rejecting everywhere gives one accept/reject answer on all three platforms; confidentiality never depended on it (the ML-KEM half and the combiner still protect the message). An earlier version of this row said the draft specifies acceptance and that rejecting would differ from libsodium and PHP; both statements were wrong. The checks branch only on public data (the recipient's public key, the X25519 part of `enc`). If the X-Wing RFC chooses acceptance, this becomes a new decision. Contract vectors `seal/pk-x25519-*` and `open/non-contributory-*` pin the behaviour in every binding. |
| X-Wing is not yet an RFC | The construction is byte-identical in the CFRG draft and in libsodium; the vectors of the draft, and the HPKE-PQ draft's vector for the whole ciphersuite, are part of the suite. A change would become a new suite id. |
| Ed25519 verification rule differs between libraries | The rule is fixed: ed25519-dalek `verify_strict` (canonical S, no small-order R or A, canonical R, cofactorless equation), which equals libsodium 1.0.18–1.0.22 on every pinned edge case. Eleven `verify/ed-*` contract vectors pin it in every binding; libsodium's unreleased master branch moves to the cofactored equation and would fail three of them (`docs/security.md`). |
| Misuse by callers (key reuse, signature bytes as identifiers, hazmat) | Rules in `docs/security.md` "Rules for callers". |

## 8. Packages

| Package | Path | For | Secret-key operations |
|---|---|---|---|
| Rust core `pqc` | `crates/pqc` | desktop, Android, servers in Rust, the two bindings below | yes |
| WebAssembly binding | `crates/pqc-wasm` | built with `wasm-bindgen` for the browser | yes |
| TypeScript `@jw-1980/pqc` | `packages/js` | typed wrapper around the WebAssembly build | yes (inside WebAssembly) |
| PHP `jw-1980/pqc` | `packages/php` (installed from the repository root `composer.json`) | PHP 8.3+, no extension beyond `sodium`, no FFI | **no**: `seal`, `verify`, `keyId`, `checkKemPublicKey`, `checkSigPublicKey`, `kemEncapsulateExport` |
| CLI `pqc` | `crates/pqc-cli` | off-server key generation, signing and opening for products whose servers must not hold private keys (Q2); scripts and operators | yes (native) |

**Consuming the packages (G1, G2, G11).**

- *Rust*: `pqc = { git = "https://github.com/JW-1980/pqc", tag = "v0.1.0" }`. Tested on 9 December 2026 as a
  `path` and as a `git` dependency (a `file://` clone with a tag), native and `wasm32-unknown-unknown`, without
  any `--cfg` flag. The five `--cfg` flags of `.cargo/config.toml` select portable backends of
  curve25519-dalek, chacha20, poly1305, sha2 and keccak. They **cannot be replaced by Cargo features**: these
  crates offer backend selection only through `--cfg` (their build scripts or `cfg` attributes read them), and
  Cargo does not pass rustflags to dependents. They are therefore **optional** for dependents, not required: the
  whole suite also passes without them and the contract vectors regenerate byte for byte (`tools/verify.sh`
  runs that configuration). Set them for byte-for-byte the tested code paths; skip them for the auto-detected
  (SIMD) backends.
- *JavaScript*: recommended route for `boekhouderv3` is to re-export the Rust crate through its own
  `wasm-bindgen` crate (one WebAssembly module). For a standalone package, `npm pack` in `packages/js` runs the
  reproducible build (`prepack`) and gives a complete tarball (WebAssembly included) to attach to a release;
  the built files are not committed, and a plain git dependency on the repository does not work (npm installs
  from the root, the package lives in `packages/js`).
- *PHP*: a Composer `vcs` repository pointing at the GitHub repository and `"jw-1980/pqc": "^0.1"`. The root
  `composer.json` maps the autoloader to `packages/php/src`. It requires `paragonie/pqcrypto_compat` 0.4.0,
  which requires `paragonie/sodium_compat` `^2`; tested on 9 December 2026 together with
  `paragonie/sodium_compat` 2.5.1 (the version `boekhouderv3` pins). The native backend is chosen only when
  `sodium_crypto_kem_enc` is an internal function, so sodium_compat's polyfill of that name is never used.

## 9. Evidence required before anything is called done

1. **Standard vectors, in the Rust core:** the X-Wing draft vectors; the HPKE-PQ vector for exactly this
   ciphersuite (draft-ietf-hpke-pq-05 Appendix A.5); RFC 10073 vectors for MLDSA65-Ed25519-SHA512;
   Wycheproof ML-KEM-768 and ML-DSA-65 files including the negative cases, to the extent the core's API can
   reach them. A vector set that could not be obtained is reported as not run.
2. **Own vectors:** `vectors/*.json`, generated by the Rust core with fixed seeds, covering every operation
   and every error. They are the contract between the bindings.
3. **Cross-implementation:** the TypeScript and PHP packages run the same vector files; additionally a
   message sealed in PHP opens in Rust, a signature made in Rust or WebAssembly verifies in PHP, and an
   independent implementation (`@noble/post-quantum`, test-only) agrees with the core on X-Wing and on the
   composite signature.
4. **Negative tests:** wrong purpose, wrong `aad`, flipped byte in every field, truncated input, unknown
   suite id, a signature with one valid and one invalid half (both orders), a public key failing the
   encapsulation-key check, low-order X25519 parts in a public key and in `enc`, and the Ed25519 edge cases
   (small-order and mixed-order keys and R, non-canonical encodings, S + L). A test that still passes when a
   check is removed is not a test: the checks for the X25519 contributory rule and the Ed25519 rule were each
   removed once and the tests failed (`status.md`).
5. **A sceptical read-only review** of the result by a separate reviewer, with findings and their status in
   `status.md`.
6. **The test build uses the shipped feature set** of the crypto dependencies, and the suite also passes
   without the workspace's `--cfg` flags (the configuration a dependent gets by default); `tools/verify.sh`
   checks both.

This is not a substitute for a review by an external cryptographer, which `boekhouderv3` already requires
(PQC-AUDIT-A9, FO §11.5) and which has not taken place.

## 10. Adoption in `boekhouderv3`

Not part of this build; recorded here so the library is designed for it.

| Today (inventory, 9 December 2026) | Becomes |
|---|---|
| Seven hybrid KEM combiners (`boekhoud-hybride`, `boekhoud-sync/hybride_kem.rs`, `boekhoud-core/pqc.rs`, `boekhoud-cose` Encrypt0, noble `ml_kem768_p256`, `chat-e2ee`, PHP `BHSRVBK2`) | `seal` / `open`, suite `0x0001`, one purpose label each. `boekhoud-hybride` remains only where the classical half must stay in P-256 hardware (Android Keystore, TPM), as PQC-AUDIT-A9 allows. |
| Four hybrid signature constructions (two-signature `COSE_Sign`, `BHSIG2`, the medewerkerportaal composite, meekijken) | `sign` / `verify`, suite `0x0101`. Hardware-bound P-256 signers wait for suite `0x0102`. |
| `fips203`/`fips204`, `ml-kem`/`ml-dsa` in three crates, `@noble/post-quantum` in production code, two FFI libraries with PHP preload | one dependency on this library; noble only in tests; FFI not needed for the public operations PHP performs. |

Order: (1) server backup (single writer, single reader, already X25519-based, exercises PHP seal and Rust
open); (2) signed artefacts verified by many clients (policy bundle, feeds, update manifest, plugin
packages); (3) the sync key hierarchy and chat, after the external review. Files changed by the open pull
request #2992 of `boekhouderv3` are left to that work.

## 11. `passkey`

The inventory found no legitimate use for this library inside `passkey`: its secrets are random single-use
codes and hashes, its tokens are Firebase's (RS256, fixed by Google), and signatures are not exposed to
record-now-decrypt-later. What `passkey` needs is algorithm agility, built there and not here: a configurable
ordered list of accepted passkey algorithms that refuses to start when it names an algorithm the
verification library cannot verify; the algorithm stored per passkey with a count per algorithm; and hybrid
TLS preferred in the Rust client. ML-DSA passkeys (COSE `-49`, RFC 9964) can then be switched on when
authenticators and the PHP runtime support them.

## 12. Rejected alternatives

| Alternative | Why not |
|---|---|
| Post-quantum only, no classical half | Against EU, BSI and AIVD guidance while the lattice implementations are young. |
| Keep the existing combiners and add vectors | Home-made constructions without published analysis; decision PQC-AUDIT-A9 removes them. |
| AWS-LC (`aws-lc-rs`) as the core | FIPS-validated, but does not build for `wasm32-unknown-unknown`, so the browser would need a second implementation. Kept as a possible backend behind D9 and for TLS. |
| `libcrux` as the core | Formally verified ML-KEM core, but self-declared pre-release with a year of correctness advisories around it and no composite signatures. Reconsider at 0.1. |
| A native library per language | JavaScript and PHP cannot be constant-time; three implementations of secret-key code to review. |
| PHP through FFI or a sidecar | Not assured on shared hosting (unmeasured), and unnecessary for public operations. |
| `liboqs` / `pqcrypto-*` bindings | `pqcrypto-mlkem` is unmaintained and omits the FIPS 203 input checks. |
| P-256 instead of X25519 everywhere | Only needed for hardware-bound keys; X-Wing has the wider, standard support. Suite ids are reserved for the P-256 composites. |
| COSE or JOSE containers | No assigned algorithm number for this composite; inventing one would look registered and not be. |

## 13. Considered and declined, or left for later (9 December 2026)

| # | Request from the integration plan | Decision | Reason |
|---|---|---|---|
| G6 | Deterministic `seal`/`sign` outside `hazmat` (idempotent retries) | **Declined** | A reused encapsulation seed destroys confidentiality; deterministic ML-DSA gives up hedging, which BSI prescribes. Idempotence belongs in the product: store the first envelope and resend it. |
| G7 | Streaming or chunked encryption of large payloads | **Declined for v0.1** | Seal a random 32-byte content key and encrypt the payload with a vetted streaming AEAD (for example libsodium `secretstream`), bound to the same purpose. A library chunk format would be a new wire format with its own analysis. Possible later as its own suite. |
| G8 | Pre-hash / streaming `sign` | **Not needed** | RFC 10073 already pre-hashes: the message enters `M'` only as `SHA-512(M)` (§4.2). This was checked in our code: `message_representative` hashes the message, and `M'` has a fixed length of `32 + 30 + 1 + len(purpose) + 64` bytes whatever the message length (test `checks::message_is_prehashed_with_sha512`). The API takes the message as one byte string, so for very large inputs callers sign a **manifest of SHA-256 (or SHA-512) digests** of the parts, with its own purpose label, and verify each part against the signed manifest. A second pre-hash variant would be a different, non-standard signature. |
| G9 | Multi-signature, threshold, countersignature or detached containers | **Declined** | Container formats belong to the products. `verify` is a pure function: calling it N times over the same message with N keys is safe, and `key_id` is the recommended signer identifier. Combining signatures needs the product's own envelope that lists signers by `key_id`. |
| G10 | Suite `0x0102` (ML-DSA-65 + ECDSA P-256 with the ECDSA half in hardware) with a two-step API | **Future** | Stays reserved. It needs an external-signer API (prepare `M'`, combine with a DER ECDSA signature) and P-256 vectors from RFC 10073; not built in v0.1, and the P-256 question of December 2026 is open (research B.4). |
| G15 | Sender authentication for sealed messages | **Pattern, no API** | HPKE base mode is anonymous by design. Sign the sealed bytes with a purpose-bound signature and verify before opening. |

## 14. Open questions and unknowns

| # | Question | Recommendation |
|---|---|---|
| Q1 | Level 3 or level 5? AIVD prefers level 5. | Level 3 now (D4); add suite `0x0002`/`0x0103` when a standard level-5 hybrid is available on all three platforms. |
| Q2 | May a PHP server ever sign with a post-quantum key? | No (D6): sign off-server with the Rust core, as the fiscal feed already does. |
| Q3 | External cryptographer review | Required before the library protects production data; not arranged. |

Unknown at the time of writing: the content of the FIPS 203/204 errata notes; Firefox and Safari plans for post-quantum WebCrypto; whether
the hosting offers PHP 8.6, where `sodium_crypto_kem_*` could replace the pure-PHP X-Wing with the same bytes.
