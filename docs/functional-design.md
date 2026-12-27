# pqc — functional design

**Status:** design accepted for build, 9 December 2026; security level 5 by default since the same day
(decision D12). What is built and what was actually run is recorded in [`status.md`](status.md); this
document describes intent and never claims a test result.

**Research behind it** (studies of 9 December 2026, sources with URL and date in each):
the standards and library study, the best-practice study of the December 2026 advisories, the inventory of
`boekhouderv3`, and the inventory of `passkey`. Their conclusions are summarised in §2 and §12; anything they
could not verify is listed in §14 as unknown.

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
| D12 | **Security level 5, hybrid, by default** (operator decision, 9 December 2026; replaces D4 and the level-3 choices of D1–D3, D10): ML-KEM-1024 with NIST P-384 for encryption, ML-DSA-87 with ECDSA P-384 for signatures (the signature half later moved to P-521 by D13). The level-3 suites `0x0001`, `0x0003` and `0x0101` are **retired** (`UnsupportedSuite`), with no legacy path (D8) | NSA advisory PP-26-4956 "Immediate Actions to Push Toward Post-Quantum" (2 December 2026) asks national-security systems to inventory "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA" — that is, it casts doubt on the 256-bit curves this library used (X25519 in X-Wing, Ed25519 in the composite) while still accepting P-384 and P-521. CNSA 2.0 targets ML-KEM-1024 and ML-DSA-87. The Cryptography Incident Review Group (30 November 2026) advises to "choose the highest security level each application can support" and to use "hybrids that combine schemes based on different mathematical foundations". Read together: move both halves up — the post-quantum half to level 5, the classical half to the curve the advisory still accepts — and stay hybrid while the lattice implementations are young (BSI still recommends combining). Certainty **MIDDEL**: the NSA PDF itself was not read; its wording comes from press and expert blogs, and the expert reading that 256-bit curves are "likely broken or significantly weaker" (Valsorda) is an interpretation, not a published attack. Sources: csoonline.com/article/4256210 (3 Dec 2026); bitsight.com/blog/is-nist-p-256-elliptic-curve-broken (4 Dec 2026); words.filippo.io/nsa-advisory (2 and 4 Dec 2026); cirg.org/statements/1 (30 Nov 2026); nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security (3 Dec 2026); schneier.com (3 Dec 2026, hearsay by his own account). Cost: larger keys and messages (§3), and the PHP package can no longer use libsodium (§8). |
| D13 | **The signature suite is ML-DSA-87 + ECDSA P-521 with SHA-512, suite id `0x0104`** (operator decision PQC-AF-31, 22 December 2026; replaces the P-384 signature suite `0x0103`, D3 and the signature part of D12). `0x0103` is **retired** like `0x0101` and gives `UnsupportedSuite`; nothing was in production, so there is no transition (D8). The new suite takes the next free id (ids are never reused; `0x0102` stays reserved). P-384 stays in the KEM (`0x0002`, `0x0004`): the operator named the signature only | P-521 is the curve the December 2026 advisory of D12 accepts next to P-384, and RFC 10073 §6 defines `id-MLDSA87-ECDSA-P521-SHA512` (OID 1.3.6.1.5.5.7.6.54, label `COMPSIG-MLDSA87-ECDSA-P521-SHA512`, pre-hash SHA-512, `ecdsa-with-SHA512`); the RFC's Appendix E has a test vector for it (checked against the vendored file, `vectors/third-party/rfc10073/README.md`). All sizes come from RFC 10073 Appendix A Table 6: public key 2725 (2592 + 133), private key 114 (32 + 82-byte `ECPrivateKey`), signature at most 4766 (4627 + 139) without the suite id. Certainty **HOOG** for the RFC facts, from the RFC text itself (SHA-256 in the vectors README); that P-521 is the right choice for this product is the operator's decision. Cost: keys and signatures grow (§3); ECDSA P-521 is slower than P-384 (not measured here) |
| D1 | **Key encapsulation: MLKEM1024-P384** (HPKE KEM id `0x0051`) | The only standardised level-5 hybrid KEM: draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3 defines it on the generic construction of draft-irtf-cfrg-hybrid-kems-12 with the CG combiner (§5.5), which binds the classical ciphertext and public key itself: `ss = SHA3-256(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ "MLKEM1024-P384")`. draft-ietf-hpke-pq-05 assigns the HPKE KEM id and gives an official test vector for the whole ciphersuite (Appendix A.6), which the core passes. Neither document is an RFC yet (§7). |
| D2 | **Encryption: HPKE base mode, single shot** — KEM `0x0051`, KDF HKDF-SHA384 `0x0002`, AEAD AES-256-GCM `0x0002` | HPKE (RFC 9180) is the standard way to turn a KEM into public-key encryption; the Rust core does not write a key schedule itself (it uses the `hpke` crate). This is exactly the ciphersuite of draft-ietf-hpke-pq-05 Appendix A.6 ("MLKEM1024-P384, HKDF-SHA384, AES-256-GCM"), so the official vector covers every byte; AES-256 and SHA-384 are also what CNSA 2.0 lists. AES in software is constant-time only with a bitsliced implementation: the Rust core forces RustCrypto's portable `soft` (fixsliced) backends for AES and POLYVAL/GHASH (§8); the PHP package uses OpenSSL. Single shot avoids the nonce-reuse class of bugs found in two HPKE libraries. **Exception, PHP:** the PHP package contains its own RFC 9180 base-mode key schedule and single-shot seal (`packages/php/src/Internal/Hpke.php`) and its own MLKEM1024-P384 encapsulation (`MlKem1024P384.php`), because no maintained PHP library offers MLKEM1024-P384. Both are proven byte-exact against the core: with each seal and export vector's encapsulation randomness PHP reproduces the core's bytes, and its seals open in the core. |
| D3 | **Signature: composite ML-DSA-87 + ECDSA P-521 with SHA-512 pre-hash** (RFC 10073, `id-MLDSA87-ECDSA-P521-SHA512`, OID 1.3.6.1.5.5.7.6.54; replaces `id-MLDSA87-ECDSA-P384-SHA512` by D13) | A published standard since November 2026, with test vectors. Both halves must verify. Domain separation is built in. The ECDSA half is DER-encoded, so the signature has a variable length (§4.2). |
| D4 | *Replaced by D12.* Was: security level 3 (ML-KEM-768, ML-DSA-65) | — |
| D5 | **One Rust core**, compiled to native and to WebAssembly; a TypeScript package wraps the WebAssembly build | One implementation of the secret-key operations instead of three. The browser no longer holds long-term post-quantum secrets in pure JavaScript, which its own library says is not constant-time. |
| D6 | **PHP does public operations only**: verify a signature, seal to a public key, check public keys, key id, export encapsulation | The servers store ciphertext and do not compute on it. Pure PHP cannot be constant-time, so no long-term private key is ever used in PHP. It needs no FFI and therefore works on shared hosting. |
| D7 | **Private keys are seeds where the standard allows it** | The seal private key is a 32-byte seed (MLKEM1024-P384 `DeriveKeyPair`: SHAKE256 expands it into the 64-byte ML-KEM-1024 seed and the 48-byte P-384 scalar seed). The signature private key is RFC 10073's encoding: the 32-byte ML-DSA-87 seed followed by the 64-byte RFC 5915 `ECPrivateKey` of the P-384 key (§4.2) — RFC 10073 defines no seed for the ECDSA half. An expanded ML-KEM or ML-DSA key can be malformed in ways a seed cannot; the ECDSA part is parsed strictly (§6). |
| D8 | **No negotiation, no fallback, no legacy suites** | Operator premise of 8 December 2026: nothing has been in production, so nothing old has to stay readable. An unknown or retired suite id is an error. |
| D10 | **Shared-secret export is a separate suite** (`0x0004`): the HPKE exporter (RFC 9180 §5.3), single shot (§6.2), base mode, MLKEM1024-P384 / HKDF-SHA384 / the export-only AEAD id `0xffff` (§7.3) | Products need a fresh secret for their own key schedules (SFrame and the session keys of *meekijken*, the SPAKE2 transcript of *kennismaking*); without it each would seal a random secret and run HKDF itself, a home-made construction again. The exporter is HPKE's standard interface for this. The export-only AEAD id is what RFC 9180 prescribes when no AEAD is used, and because it is part of the key schedule's suite id the exported secret is cryptographically separate from every seal (AEAD `0x0002`) of the same encapsulation. Length 16 to 64 bytes: shorter is a footgun, longer is better derived by the product's own KDF from 32 bytes. Decided on the sources: RFC 9180 §5.3, §6.2, §7.3. The exports listed in draft-ietf-hpke-pq-05 A.6 use AEAD `0x0002` in the suite id, so they are not this suite's bytes; our test oracle's exporter reproduces them, which checks the exporter, and the suite's own bytes are pinned by the contract vectors. |
| D11 | **Public keys can be validated without use** | Servers store uploaded keys (`boekhouderv3` chat accounts, partner-feed keys, cloud key holders); refusing a bad key at upload is better than at first use, and the check must be the same in all three languages. `check_kem_public_key` runs exactly `seal`'s checks; `check_sig_public_key` checks the length and the P-384 part (§6). |
| D9 | **The core hides its backend** | The RustCrypto crates are unaudited and still receive timing fixes. The public API exposes bytes only, so the backend can be swapped (for example for AWS-LC) without changing one byte on the wire. |

What the library deliberately does **not** do: TLS (stays with the hybrid groups of rustls and aws-lc-rs),
passkeys (no certified authenticator makes ML-DSA passkeys; see §11), symmetric file formats, key storage,
policy distribution, and COSE (there is no assigned COSE algorithm for this composite).

## 3. Operations

All inputs and outputs are byte strings. `purpose` is an ASCII label from the registry of the calling
product (§5); it is mandatory and may not be empty.

| Operation | Input | Output |
|---|---|---|
| `kem_generate()` | randomness | recipient key pair: private seed (32) and public key (1665) |
| `kem_public_key(seed)` | private seed | public key (1665) |
| `seal(public_key, purpose, aad, plaintext)` | | sealed message (§4.1), `len(plaintext) + 1683` bytes |
| `open(seed, purpose, aad, sealed)` | | plaintext, or one error |
| `sig_generate()` | randomness | signing key pair: private key (114) and public key (2725) |
| `sig_public_key(private)` | | public key (2725) |
| `sign(private, purpose, message)` | | signature (§4.2), 4637 to 4768 bytes |
| `verify(public_key, purpose, message, signature)` | | accepted or rejected |
| `key_id(public_key)` | a public key of 1665 or 2725 bytes, anything else is `InvalidKey` | SHA-256 of the public key bytes (32) |
| `check_kem_public_key(public_key)` | | accepted, or `InvalidKey`: exactly the checks `seal` runs (§6) |
| `check_sig_public_key(public_key)` | | accepted, or `InvalidKey` (§6) |
| `kem_encapsulate_export(public_key, purpose, length)` | `length` 16–64 | encapsulation (§4.4, 1667) and a secret of `length` bytes |
| `kem_decapsulate_export(seed, purpose, encapsulation, length)` | | the same secret, or one error |

Deterministic variants (`seal` and `kem_encapsulate_export` with caller-supplied encapsulation randomness, key
generation from a seed) exist only for test vectors and are not exported by the WebAssembly or PHP packages,
except key generation from a seed, which is how a stored key is loaded. In PHP no public method of any class
takes a randomness source (`ApiTest::testNoPublicMethodAcceptsARandomnessSource`); the tests reach the
deterministic path only by writing a private static property through scope binding (`tests/Support/Seeded.php`,
review L5-4).

## 4. Wire formats

Every sealed message, export encapsulation and signature starts with a two-byte suite id, big-endian. The
registry is one machine-readable file, [`registry/suites.json`](../registry/suites.json) (schema
`pqc-suites-v2`); every binding reads its constants from it or is tested against it.

| Suite id | Meaning | Status |
|---|---|---|
| `0x0001` | HPKE base, X-Wing / HKDF-SHA256 / ChaCha20-Poly1305 (level 3) | **retired** (D12) |
| `0x0002` | HPKE base, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM | built |
| `0x0003` | HPKE base exporter, X-Wing / HKDF-SHA256 / export-only (level 3) | **retired** (D12) |
| `0x0004` | HPKE base exporter, MLKEM1024-P384 / HKDF-SHA384 / export-only (`0xffff`) | built |
| `0x0101` | composite ML-DSA-65 + Ed25519, SHA-512 (level 3) | **retired** (D12) |
| `0x0102` | reserved: composite ML-DSA-65 + ECDSA P-256 (classical half in hardware) | not built |
| `0x0103` | composite ML-DSA-87 + ECDSA P-384, SHA-512 (RFC 10073, OID 1.3.6.1.5.5.7.6.49) | **retired** (D13) |
| `0x0104` | composite ML-DSA-87 + ECDSA P-521, SHA-512 (RFC 10073, OID 1.3.6.1.5.5.7.6.54) | built |

A retired id is never reused and gives `UnsupportedSuite` in every operation of every binding, exactly like an
unknown id. Each operation accepts only its own suite: a seal id in `kem_decapsulate_export` or `verify`, an
export id in `open`, a signature id in `open`, are all `UnsupportedSuite`.

### 4.1 Sealed message (suite `0x0002`)

```
sealed     = suite_id (2) || enc (1665) || ciphertext (len(plaintext) + 16)
public key = ML-KEM-1024 encapsulation key (1568) || P-384 point (97)                 = 1665 bytes
enc        = ML-KEM-1024 ciphertext (1568)         || P-384 point (97)                 = 1665 bytes
P-384 point = 04 || x (48) || y (48), uncompressed SEC1
```

- `enc` is the MLKEM1024-P384 ciphertext; `ciphertext` is the HPKE single-shot output.
- HPKE `info` = `purpose`.
- HPKE `aad` = `suite_id (2) || len(purpose) (1) || purpose || aad` — the suite id and the purpose are
  authenticated a second time, together with the caller's own associated data.
- The KEM shared secret is `SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "MLKEM1024-P384")`, where `ss_T` is the
  48-byte x-coordinate of the P-384 ECDH result (draft-irtf-cfrg-hybrid-kems-12 §5.5;
  draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3).
- One encapsulation consumes 80 bytes of randomness: 32 for the ML-KEM-1024 message `m`, then 48 for the P-384
  ephemeral scalar (big-endian, must lie in [1, n − 1]), the order of draft-ietf-hpke-pq-05 A.6 (`ikmE`).
- Overhead: 1683 bytes. For large payloads the caller seals a random 32-byte content key and encrypts the
  payload symmetrically; the library does not define that outer format.

### 4.2 Signature (suite `0x0104`)

```
signature   = suite_id (2) || ML-DSA-87 signature (4627) || ECDSA signature, DER (8..139)  = 4637..4768 bytes
public key  = ML-DSA-87 public key (2592) || P-521 point (133, uncompressed)               = 2725 bytes
private key = ML-DSA-87 seed (32) || ECPrivateKey DER (82)                                 =  114 bytes
ECPrivateKey = 30 50 02 01 01 04 42 <scalar, 66 bytes> a0 07 06 05 2b 81 04 00 23
```

The bytes after the two-byte suite id are exactly the RFC 10073 signature (`mldsaSig || tradSig`) and the
public and private keys are exactly the RFC 10073 encodings (§4 of the RFC; Table 6 gives the sizes; the private
key is the `sk` field of the RFC's test vector for this algorithm: RFC 5915 `ECPrivateKey`, version 1, the
`namedCurve secp521r1` parameters, no public key), with `ctx = purpose`. The suite id itself is not part of
the RFC signature and is not covered by `M'` (it selects the algorithm; the label inside `M'` binds the
algorithm cryptographically). The message representative (RFC 10073 §3.2) is:

```
M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA87-ECDSA-P521-SHA512" || len(ctx) (1) || ctx || SHA-512(M)
```

- ML-DSA-87 signs `M'` with the label as its FIPS 204 context, **hedged** (32 bytes of fresh randomness;
  RFC 10073 leaves the choice open, BSI prescribes hedged).
- ECDSA P-521 signs `M'` with SHA-512 (`ecdsa-with-SHA512`, RFC 10073 §6; the 64-byte digest is the hash input as
  it is, not padded to 66 bytes). The nonce is RFC 6979 with 66 bytes of fresh randomness as additional input
  (RFC 6979 §3.6), so a broken generator does not repeat a nonce. The signer emits low S.
- The ECDSA signature is the DER `Ecdsa-Sig-Value` (RFC 5480 §2.2.3 and X.690 DER), parsed **strictly** (§6): `r`
  and `s` are at most 66 bytes, so the SEQUENCE is at most 139 bytes and its length is in the long form `81 LL`
  from 128 on (the RFC's own example has `30 81 87`). The verifier **accepts high S**: RFC 10073 and X9.62 do not
  require low S. Consequence: the composite is **not strongly unforgeable** (a valid signature can be turned into
  a second valid signature of the same message by replacing `s` with `n − s`; ML-DSA alone is SUF-CMA, the
  composite is EUF-CMA). This needs no private key: **any third party** holding a signature can produce the second
  one (at level 3, with Ed25519's canonical `S`, only the signer could make a different valid signature). Callers
  must never use signature bytes as unique identifiers, deduplication or database keys or replay tokens
  (`security.md`, rule 2; review L5-5). In the RFC's P-521 example `s` (empty ctx) is high S and `sWithContext` is low S; the high-S twin of `sWithContext` is a vector.
- Verification accepts only if **both** verify.

The message-representative construction (and the order and framing of the two halves) is the only
cryptographic code the project writes itself in the core. The DER reader and writer of the ECDSA half and
the `ECPrivateKey` reader are the `ecdsa`, `der` and `sec1` crates (the reader is followed by a re-encoding
compared byte for byte, so only the canonical form passes), and ML-DSA-87 and P-521 are `ml-dsa` and `p521`. All of it is checked against the RFC's own
vectors and against Wycheproof (§9).

### 4.2a External ECDSA signer (RFC 10073 §3.2, §9.2.1, §9.3)

RFC 10073 §3.2 allows the component private keys to live in separate software or hardware keystores, as long as
the output and the error handling are those of the process in the RFC. For an ECDSA P-521 half in a keystore that
offers ECDSA P-521 with SHA-512 (the W3C WebCrypto `ECDSA` algorithm lists P-521; whether a given Android or
Windows keystore offers it is not verified here and must be checked by the caller) the Rust core (`crates/pqc`)
offers, next to `sign`:

| Operation | Input | Output |
|---|---|---|
| `sig_mldsa_generate()` | randomness | the 32-byte ML-DSA-87 seed and its 2592-byte public key |
| `sig_mldsa_public_key(seed)` | the 32-byte seed | the 2592-byte public key; any other seed length is `InvalidKey` |
| `sig_public_key_from_parts(mldsa_public, p521_point)` | the ML-DSA-87 public key (2592) and the external key's uncompressed SEC1 point (133) | the 2725-byte composite public key; the point is checked as in §6, any failure is `InvalidKey` |
| `sign_prepare(public_key, purpose, message)` | the composite public key, the purpose, the message | `M'` and `SHA-512(M')`; **no signature of any kind** |
| `sign_finish(prepared, mldsa_seed, ecdsa_signature, format)` | the prepared value (one use), the 32-byte ML-DSA seed, and the signature of the external key over `M'` (a signer that hashes by itself, such as WebCrypto `subtle.sign` with `SHA-512`) or over `SHA-512(M')` (a signer that takes a digest), as DER or as `r ‖ s` (66 + 66 bytes) | the composite signature of §4.2, in the same bytes `sign` would give |

**Order inside `sign_finish`** (this library's own, stricter choice within RFC 10073 §3.2, not prescribed by it: step 4 makes the two halves independent and step 5 only reports an error; the reason is §9.2.1): (1) the seed must belong to the ML-DSA half of the
public key given to `sign_prepare` (`InvalidKey` otherwise, before anything is signed); (2) the ECDSA signature is
parsed strictly in the stated format (`Malformed`), converted to low S and verified over `M'` with the public
key's P-521 point (`VerifyFailed`); (3) only then the ML-DSA-87 half is signed (hedged); (4) the whole composite
is verified as `verify` does before it is returned. **Why this order:** an ML-DSA-87 signature over `M'` that
exists before the ECDSA half has been checked is a valid ML-DSA-87 signature on its own, and it carries no ECDSA
half. If it could reach a caller, a log, an exception or a JavaScript object, a party that can make a signer sign a
`M'` of its choosing would hold exactly the stripped half the composite construction exists to prevent (§9.2.1).
So `sign_prepare` makes no signature, the prepared value is not `Clone` and its `Debug` shows no content,
`sign_finish` consumes it, the key, purpose and message are fixed inside it (a later change of the caller's message
buffer changes nothing), and the ML-DSA half is never returned on its own.

**WebAssembly and TypeScript.** `@jw-1980/pqc` offers the same operations: `signPrepare` returns an opaque object
whose only member is `messageRepresentative()`, `signFinish(prepared, seed, rawSignature)` takes the
signature as exactly 132 bytes `r ‖ s` (no DER is recognised), is one use, and wipes its own copy of the seed, and
`signWithWebCryptoKey` accepts a `CryptoKey` only if it is ECDSA P-521, not extractable and usable for `sign`
only, and itself calls `subtle.sign` with `SHA-512` over `M'` (WebCrypto hashes itself, so it receives `M'`
and not the digest). If the runtime has no ECDSA P-521, the helper throws a clear error; it never falls back to
another curve or to a software key by itself (the application decides). Store the ML-DSA seed under a
non-exportable AES-256-GCM `CryptoKey` and create a fresh P-521 key for each composite key, with a test signature
under its own purpose. This does **not** protect against script injection (XSS): code that runs in the page can
call the same `CryptoKey` and the same functions.

`sign_finish` returns `Malformed` when the ECDSA signature does not parse in the stated format (wrong length, not
strict DER, `r` or `s` zero or not below `n`), `VerifyFailed` when it does not verify (a signature of another key,
over another `M'`), and the key and purpose errors of `verify`. The ECDSA signature is never taken on trust.

**The component keys are not to be used on their own anywhere else** (RFC 10073 §9.3, key reuse "MUST be
avoided"): the hardware P-521 key signs only the `M'` bytes that `sign_prepare` produced, and no other protocol,
certificate or context may use it; the ML-DSA-87 seed likewise belongs to this composite alone. A component key
used elsewhere makes stripping and cross-protocol attacks possible and takes away the binding of the label, the
purpose and the other half. The library cannot enforce this for a key it does not hold; the caller must.

### 4.3 Keys

Public keys travel as the raw bytes above, without a prefix; the context in which a key is stored says what
it is. A key id is the SHA-256 of those bytes. SHA-256 gives 128-bit collision resistance, below the level-5
target of the rest of the library (review L5-11); a collision only lets someone who builds both keys give two
of their own keys one id, so a key id is a label for lookup, not a proof of key identity. Compare the full key
where identity matters.

**Seal public key layout (G12): `ML-KEM-1024 encapsulation key (1568) || P-384 point (97)`**, exactly as
draft-irtf-cfrg-concrete-hybrid-kems-04 and draft-ietf-hpke-pq-05 define it. A key in the swapped layout has
the same length; `check_kem_public_key` (and `seal`) refuse it with overwhelming probability, because its
ML-KEM part then fails the FIPS 203 modulus check (contract vector `check_kem_public_key/swapped-layout`).
Convert old keys by reordering, never by guessing. The same holds for a signature key whose parts are swapped
(`check_sig_public_key/swapped-layout`).

### 4.4 Export encapsulation (suite `0x0004`)

```
encapsulation    = suite_id (2) || enc (1665)                       = 1667 bytes
HPKE             = RFC 9180 base mode; kem 0x0051, kdf 0x0002, aead 0xffff (export-only)
HPKE info        = purpose
exporter_context = suite_id (2) || len(purpose) (1) || purpose
secret           = Context.Export(exporter_context, length), 16 <= length <= 64
```

The same seal key pair is used. Properties callers must know (`docs/security.md`):

- **No sender authentication** (base mode): anyone with the public key can create an encapsulation. Bind the
  secret to an authenticated transcript, or sign the encapsulation (§4.2).
- **Implicit rejection**: ML-KEM decapsulation never fails on a tampered ciphertext part; the recipient then
  derives an unrelated secret. A different valid P-384 point, a wrong purpose or a wrong length likewise gives
  a different secret, not an error. The only failure after the frame checks is a P-384 part of `enc` that is
  not an uncompressed curve point (`OpenFailed`, as in `open`). Confirm the secret (a MAC or the first AEAD
  message under a derived key) before relying on it.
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
| `InvalidKey` | wrong length; a seal public key that fails the ML-KEM encapsulation-key check or whose P-384 part is not a valid point (below); in `check_sig_public_key`, a P-521 part that is not a valid point; a signature private key whose ECDSA part is not exactly the encoding of §4.2 with a scalar in [1, n − 1] |
| `UnsupportedSuite` | the first two bytes are not the built suite of this operation (retired, reserved, other operation or unknown) |
| `Malformed` | the message is too short or has the wrong length for its suite |
| `OpenFailed` | any failure to open a sealed message, including a P-384 part of `enc` that is not a valid point |
| `VerifyFailed` | either half of a signature does not verify, including a non-strict DER encoding and a P-521 key that is not a valid point |
| `RandomnessUnavailable` | the operating system's random generator failed |
| `InvalidLength` | a requested export secret length outside 16–64 (export operations only) |
| `EnvironmentUnsupported` | **PHP package only**: the runtime fails the package's self-test of what it delegates to ext-openssl and ext-hash (OpenSSL 3 or later, P-384 and P-521 known answers and point validation, AES-256-GCM, SHA3-256, HMAC-SHA-384/512); thrown by every PHP operation except `keyId`, before any input check (review L5-2) |

There is no partial success, no warning result and no fallback.

**A valid P-384 point** (the P-384 values of the KEM: the seal key and `enc`) is 97 bytes, and **a valid P-521
point** (the ECDSA half of a signature key) is 133 bytes: `0x04 || x || y`, with `x < p`, `y < p` and
`y² = x³ − 3x + b mod p` (SP 800-186 §3.2.1.4 and §3.2.1.5, "full public-key
validation"; both curves have cofactor 1, so every such point lies in the prime-order group, and the point at
infinity has no such encoding). Compressed (`0x02`/`0x03`) and hybrid (`0x06`/`0x07`) encodings are refused
even when they encode a valid point: RFC 10073 §4 and the HPKE-PQ draft use the uncompressed form only, and
one accepted encoding per point keeps `key_id` unambiguous. OpenSSL accepts the hybrid and compressed forms,
so the PHP package checks the tag itself before it calls OpenSSL (contract vectors `*-p384-hybrid-tag` and `*-p521-hybrid-tag`).

**Strict DER** for the ECDSA signature: `30 len 02 len r 02 len s` with definite minimal lengths that match
the input exactly (the SEQUENCE length in short form below 128 and as `81 LL` from 128 on; no other long form),
no trailing bytes, both integers positive and minimally encoded (a leading `0x00` only when the next byte has
its top bit set), at most 66 significant bytes, and `1 ≤ r, s ≤ n − 1` (n of P-521). Anything else is
`VerifyFailed`. The Rust core takes this rule from the `der` crate through `ecdsa::Signature::from_der`; the PHP
package has its own reader (OpenSSL's parser accepts BER). Both reject every BER, malformed and out-of-range
case of Wycheproof's `ecdsa_secp521r1_sha512_test.json` and accept its valid ones, high S included.

Two notes on where an error lands:

- In `verify`, a P-521 half of the public key that is the right length but not a valid point gives
  `VerifyFailed`, not `InvalidKey`: RFC 10073 §3.3 step 2 treats an undecodable component key as an invalid
  signature. `InvalidKey` in `verify` means only a public key of the wrong length.
- `seal` can in theory return `Malformed` for a plaintext beyond the AEAD's length limit (about 64 GiB for
  AES-GCM), which is outside that error's usual meaning; it is unreachable in practice.
- `check_sig_public_key` is stricter than `verify`. Every 2592-byte string decodes as an ML-DSA-87 public key
  (FIPS 204 `pkDecode` has no invalid inputs), so only the length is checked there; the P-521 part must be a
  valid point. Honestly generated keys always pass.

The error precedence (which check wins when several inputs are wrong) is fixed in `vectors/README.md` and
tested in every binding.

## 7. Failure and misuse analysis

| Risk | Treatment |
|---|---|
| A caller disables the post-quantum half | Impossible: no such parameter exists. |
| Downgrade by an attacker | The suite id is authenticated (HPKE `aad`, exporter context); there is only one suite per operation; unknown and retired ids are refused. |
| Cross-purpose replay | Purpose is bound in `info`/`ctx` and again in `aad` or the exporter context. |
| Malformed public key | Length check, the FIPS 203 encapsulation-key check, and full P-384 or P-521 point validation (§6) before use, the same in all three languages. |
| Invalid-curve attack on P-384 | The P-384 part of every public key and of `enc` is validated on the curve before any scalar multiplication (Wycheproof `ecdh_secp384r1_ecpoint_test.json`: all 16 invalid-curve points refused). |
| Malformed private key | The seal key is a seed and cannot be malformed. The signature key's ECDSA part is parsed strictly: exactly the 64-byte encoding of §4.2, scalar in [1, n − 1]; anything else is `InvalidKey`. |
| Nonce reuse | Single-shot HPKE with a fresh encapsulation per message; no reusable context is exposed. ECDSA nonces are RFC 6979 with fresh additional input. |
| Weak randomness | The operating system generator (`getrandom`; `crypto.getRandomValues` in the browser; `random_bytes` in PHP). A failure of the generator is an error, never a silent default. All randomness is drawn before any cryptography runs. |
| A P-384 scalar out of range from the generator | Probability below 2⁻¹⁸⁹ per encapsulation. The Rust core then **panics** (it pre-draws exactly 80 bytes, and `hpke` 0.15.2 would draw more; the specification raises an exception too, draft-irtf-cfrg-concrete-hybrid-kems-04 §3.1.1); the PHP package draws again (at most four draws). Documented, not hidden; no vector can reach it. |
| Signature malleability | The composite accepts high S (§4.2) and is therefore not strongly unforgeable. Callers must not use signature bytes as identifiers or for replay detection; use `key_id` and the message (`security.md`). |
| Secrets left in memory | **Best effort only.** The Rust core wipes what it owns on drop: seeds and private keys (`Secret`), the encapsulation randomness and signing randomness, the opened plaintext; ml-kem and ml-dsa are built with their `zeroize` features. Intermediates inside the dependencies (`hpke`, `p384`, `ml-kem`, `ml-dsa`) were **not** reviewed for this release; the level-3 review found unwiped stack copies in x-wing and ml-dsa (review F7), and the same must be assumed for the level-5 path until it is reviewed. JavaScript and PHP callers hold copies the library cannot wipe; the PHP package overwrites its own ephemeral strings (`Wipe`) on a best-effort basis that PHP cannot guarantee. |
| Timing leaks in pure JavaScript or PHP | Secret-key operations run only in the Rust core (native or WebAssembly). WebAssembly is better than JavaScript here but is not a constant-time guarantee; this residual risk is stated in `security.md`. The PHP package handles **no long-term private key, but ephemeral secrets** in every `seal` and `kemEncapsulateExport` (review L5-3): the 80 bytes of encapsulation randomness, the ML-KEM message `m` and `ss_PQ` (pure PHP, secret-dependent data flow), the ephemeral P-384 scalar (range check in PHP with `strcmp`; scalar multiplication and ECDH in OpenSSL) and `ss_T`, the combined shared secret, the HPKE key, nonce and exporter secret, the exported secret, and the caller's plaintext and aad. A co-located timing attacker could in principle recover `m` and so the post-quantum half of one message's key; the P-384 half still protects that message at classical strength. No timing analysis exists. |
| Backend bug in an unaudited crate or package | Exact version pins of the direct dependencies and minimum versions (security floors) for the security-relevant transitive ones (`docs/security.md` "For dependent workspaces"); standard test vectors including negative ones (§9), among them the official HPKE-PQ vector for this exact ciphersuite and the RFC 10073 vector for this exact composite; independent test oracles that share only primitives with the code under test (the key schedule and combiner in the Rust tests, `@noble/*` in the JavaScript tests); and D9 so the backend can be replaced. **The PHP package's post-quantum halves are pure PHP from `paragonie/pqcrypto_compat` 0.4.0, which is unaudited** and makes no constant-time claim; it is used for public operations only (D6), and every PHP result is checked against the core's vectors. |
| Crates compiled but not used | `hpke` 0.15.2 compiles `x-wing`, `curve25519-dalek`, `x25519-dalek`, `p256` and `p521` with the features this library needs (`mlkem`, `nistp`); none of them is reachable from the public API. They count for advisories (`cargo audit`) and build size; removing them needs a feature split in `hpke`. |
| The KEM drafts are not yet RFCs | MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04, draft-irtf-cfrg-hybrid-kems-12) and its HPKE KEM id (draft-ietf-hpke-pq-05) may still change. The official A.6 vector and an independent implementation (`@noble/post-quantum` 0.8.0 `ml_kem1024_p384`) agree with the core today. A change of the final RFC would become a new suite id. |
| ECDSA verification rule differs between libraries | The rule is fixed: strict DER, full point validation, high S accepted (§6). The `verify/ecdsa-*` and `*-p521-*` contract vectors pin it in every binding; the core and the PHP package additionally run the whole Wycheproof P-521 ECDSA file. |
| Misuse by callers (key reuse, signature bytes as identifiers, hazmat) | Rules in `docs/security.md` "Rules for callers". |

## 8. Packages

| Package | Path | For | Secret-key operations |
|---|---|---|---|
| Rust core `pqc` | `crates/pqc` | desktop, Android, servers in Rust, the two bindings below | yes |
| WebAssembly binding | `crates/pqc-wasm` | built with `wasm-bindgen` for the browser | yes |
| TypeScript `@jw-1980/pqc` | `packages/js` | typed wrapper around the WebAssembly build | yes (inside WebAssembly) |
| PHP `jw-1980/pqc` | `packages/php` (installed from the repository root `composer.json`) | PHP 8.3+ (64-bit), `ext-openssl` (OpenSSL 3, checked by a self-test at first use) and `ext-hash`, no FFI; ext-sodium optional | **no**: `seal`, `verify`, `keyId`, `checkKemPublicKey`, `checkSigPublicKey`, `kemEncapsulateExport` |
| CLI `pqc` | `crates/pqc-cli` | off-server key generation, signing and opening for products whose servers must not hold private keys (Q2); scripts and operators | yes (native) |

**Consuming the packages (G1, G2, G11).**

- *Rust*: `pqc = { git = "https://github.com/JW-1980/pqc", tag = "v0.1.0" }` (the tag is created by the
  operator; none exists for the level-5 build yet). The four `--cfg` flags of `.cargo/config.toml` select the
  portable `soft` backends of aes, polyval, sha2 and keccak. They **cannot be replaced by Cargo features**:
  these crates offer backend selection only through `--cfg`, and Cargo does not pass rustflags to dependents.
  They are therefore **optional** for dependents: the whole suite also passes without them and the contract
  vectors regenerate byte for byte (`tools/verify.sh` runs that configuration). Set them for byte-for-byte the
  tested code paths and for bitsliced AES; without them the auto-detected backends (AES-NI, CLMUL, SIMD) are
  used.
- *JavaScript*: recommended route for `boekhouderv3` is to re-export the Rust crate through its own
  `wasm-bindgen` crate (one WebAssembly module). For a standalone package, `npm pack` in `packages/js` runs the
  reproducible build (`prepack`) and gives a complete tarball (WebAssembly included) to attach to a release;
  the built files are not committed, and a plain git dependency on the repository does not work (npm installs
  from the root, the package lives in `packages/js`).
- *PHP*: a Composer `vcs` repository pointing at the GitHub repository and `"jw-1980/pqc": "^0.1"`. The root
  `composer.json` maps the autoloader to `packages/php/src`. It requires `paragonie/pqcrypto_compat` 0.4.0
  (pure-PHP ML-KEM-1024 and ML-DSA-87) and `paragonie/sodium_compat` 2.6.3 (a dependency of pqcrypto_compat),
  both pinned exactly, and `ext-openssl` for P-384, P-521 and AES-256-GCM. A dependent does not get this repository's
  `composer.lock`: it compares its lock entries with `packages/php/composer.lock` and keeps the exact pins
  (`packages/php/README.md`, review L5-6). **libsodium is not a backend**: libsodium and PHP 8.6 offer X-Wing
  but not MLKEM1024-P384, so since D12 there is no native PHP backend for the post-quantum half (§14).
  ext-sodium is optional: when loaded, only its native `sodium_memzero` is used, for wiping; without it the
  package overwrites temporary secrets itself and never calls sodium_compat's always-throwing `sodium_memzero`
  polyfill (review L5-1). CI tests PHP 8.3, 8.4 and 8.5, each with and without ext-sodium.

## 9. Evidence required before anything is called done

1. **Standard vectors, in the Rust core:** the HPKE-PQ vector for exactly this ciphersuite
   (draft-ietf-hpke-pq-05 Appendix A.6, seal and exports); RFC 10073 vectors for MLDSA87-ECDSA-P521-SHA512
   (signatures with and without context, the key encoding, the component ML-DSA-87); Wycheproof ML-KEM-1024,
   ML-DSA-87, ECDSA P-521/SHA-512, P-384 ECDH and P-521 ECDH point files including the negative cases; NIST ACVP ML-KEM-1024
   and ML-DSA-87 (key generation, encapsulation, decapsulation, key checks, signing, verification), to the
   extent the core's API can reach them. A vector set that could not be obtained is reported as not run.
2. **Own vectors:** `vectors/pqc-v2.json`, generated by the Rust core with fixed seeds, covering every
   operation and every error. They are the contract between the bindings.
3. **Cross-implementation:** the TypeScript and PHP packages run the same vector file; additionally a
   message sealed in PHP opens in Rust, a signature made in Rust or WebAssembly verifies in PHP, and an
   independent implementation (`@noble/post-quantum` 0.8.0 and `@noble/curves` 2.5.0, test-only) agrees with the
   core on MLKEM1024-P384 (including A.6) and on the composite signature.
4. **Negative tests:** wrong purpose, wrong `aad`, flipped byte in every field, truncated input, retired and
   unknown suite ids, a signature with one valid and one invalid half (both orders), a public key failing the
   encapsulation-key check, invalid P-384 encodings and points in a seal key, in `enc` and in a signature key,
   non-strict DER and out-of-range ECDSA values, and malformed signature private keys. A test that still
   passes when a check is removed is not a test: the P-384 point check, the strict DER parser, the private-key
   parser and the combiner's binding were each removed or altered once and the tests failed (`status.md`).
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
| Seven hybrid KEM combiners (`boekhoud-hybride`, `boekhoud-sync/hybride_kem.rs`, `boekhoud-core/pqc.rs`, `boekhoud-cose` Encrypt0, noble `ml_kem768_p256`, `chat-e2ee`, PHP `BHSRVBK2`) | `seal` / `open`, suite `0x0002`, one purpose label each. `boekhoud-hybride` remains only where the classical half must stay in hardware (Android Keystore, TPM), as PQC-AUDIT-A9 allows; whether that hardware offers P-384 is unknown (§14). |
| Four hybrid signature constructions (two-signature `COSE_Sign`, `BHSIG2`, the medewerkerportaal composite, meekijken) | `sign` / `verify`, suite `0x0104`. Hardware-bound P-256 signers wait for a decision on suite `0x0102` (§13, G10). |
| `fips203`/`fips204`, `ml-kem`/`ml-dsa` in three crates, `@noble/post-quantum` in production code, two FFI libraries with PHP preload | one dependency on this library; noble only in tests; FFI not needed for the public operations PHP performs. |

Order: (1) server backup (single writer, single reader, exercises PHP seal and Rust open); (2) signed
artefacts verified by many clients (policy bundle, feeds, update manifest, plugin packages); (3) the sync key
hierarchy and chat, after the external review. Files changed by the open pull request #2992 of `boekhouderv3`
are left to that work.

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
| Post-quantum only, no classical half | Against EU, BSI and AIVD guidance while the lattice implementations are young; CIRG (30 November 2026) recommends hybrids. CNSA 2.0's pure ML-KEM-1024 / ML-DSA-87 remains possible as a later suite. |
| Stay at level 3 (X-Wing, ML-DSA-65 + Ed25519) | The classical halves are the 256-bit curves the December 2026 advisory flags (D12); keeping them for a library that protects long-lived data is the riskier choice. Retired, not kept as legacy (D8). |
| MLKEM1024 with P-521, or ML-DSA-87 with ECDSA P-521 | Accepted by the advisory, but no standardised hybrid KEM and no RFC 10073 composite uses P-521 with these parameters; inventing one is a home-made construction again. |
| X-Wing at level 3 with ML-KEM-1024 | Does not exist as a standard; the X25519 half would remain. |
| Keep the existing combiners and add vectors | Home-made constructions without published analysis; decision PQC-AUDIT-A9 removes them. |
| AWS-LC (`aws-lc-rs`) as the core | FIPS-validated, but does not build for `wasm32-unknown-unknown`, so the browser would need a second implementation. Kept as a possible backend behind D9 and for TLS. |
| `libcrux` as the core | Formally verified ML-KEM core, but self-declared pre-release with a year of correctness advisories around it and no composite signatures. Reconsider at 0.1. |
| A native library per language | JavaScript and PHP cannot be constant-time; three implementations of secret-key code to review. |
| PHP through FFI or a sidecar | Not assured on shared hosting (unmeasured), and unnecessary for public operations. |
| `liboqs` / `pqcrypto-*` bindings | `pqcrypto-mlkem` is unmaintained and omits the FIPS 203 input checks. |
| COSE or JOSE containers | No assigned algorithm number for this composite; inventing one would look registered and not be. |

## 13. Considered and declined, or left for later (9 December 2026)

| # | Request from the integration plan | Decision | Reason |
|---|---|---|---|
| G6 | Deterministic `seal`/`sign` outside `hazmat` (idempotent retries) | **Declined** | A reused encapsulation seed destroys confidentiality; deterministic ML-DSA gives up hedging, which BSI prescribes. Idempotence belongs in the product: store the first envelope and resend it. |
| G7 | Streaming or chunked encryption of large payloads | **Declined for v0.1** | Seal a random 32-byte content key and encrypt the payload with a vetted streaming AEAD (for example libsodium `secretstream`), bound to the same purpose. A library chunk format would be a new wire format with its own analysis. Possible later as its own suite. |
| G8 | Pre-hash / streaming `sign` | **Not needed** | RFC 10073 already pre-hashes: the message enters `M'` only as `SHA-512(M)` (§4.2). `M'` has a fixed length of `32 + 33 + 1 + len(purpose) + 64` bytes whatever the message length (test `checks::message_is_prehashed_with_sha512`). For very large inputs callers sign a **manifest of SHA-256 (or SHA-512) digests** of the parts, with its own purpose label, and verify each part against the signed manifest. A second pre-hash variant would be a different, non-standard signature. |
| G9 | Multi-signature, threshold, countersignature or detached containers | **Declined** | Container formats belong to the products. `verify` is a pure function: calling it N times over the same message with N keys is safe, and `key_id` is the recommended signer identifier. Combining signatures needs the product's own envelope that lists signers by `key_id`. |
| G10 | Suite `0x0102` (ML-DSA-65 + ECDSA P-256 with the ECDSA half in hardware) with a two-step API | **Future, in doubt** | Stays reserved. It needs an external-signer API (prepare `M'`, combine with a DER ECDSA signature) and P-256 vectors from RFC 10073. Since D12 a P-256 suite contradicts the reason for level 5; a hardware-bound variant is ML-DSA-87 + ECDSA P-521 with the external-signer API of §4.2a on suite `0x0104`, if the keystore offers ECDSA P-521 with SHA-512 (unknown for Android Keystore and Windows CNG: not verified here; WebCrypto lists P-521). |
| G15 | Sender authentication for sealed messages | **Pattern, no API** | HPKE base mode is anonymous by design. Sign the sealed bytes with a purpose-bound signature and verify before opening. |

## 14. Open questions and unknowns

| # | Question | Recommendation |
|---|---|---|
| Q1 | Level 3 or level 5? | **Resolved by D12** (operator, 9 December 2026): level 5, hybrid with P-384. |
| Q2 | May a PHP server ever sign with a post-quantum key? | No (D6): sign off-server with the Rust core, as the fiscal feed already does. |
| Q3 | External cryptographer review | Required before the library protects production data; not arranged. |
| Q4 | Audited native PHP backend for ML-KEM-1024 and ML-DSA-87 | None exists for MLKEM1024-P384; keep the pure-PHP backend for public operations, re-evaluate when libsodium or PHP adds ML-KEM-1024 or ML-DSA. |

Unknown at the time of writing: the text of NSA advisory PP-26-4956 itself (only press quotes were read); the
revised NIST deprecation timeline announced on 3 December 2026; the content of the FIPS 203/204 errata notes;
Firefox and Safari plans for post-quantum WebCrypto; whether the hardware of `boekhouderv3` (Android Keystore,
TPM) offers P-384; whether the final RFCs of the hybrid-KEM drafts keep MLKEM1024-P384 byte-identical.
