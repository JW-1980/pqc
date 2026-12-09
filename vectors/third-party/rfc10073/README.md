# RFC 10073 composite ML-DSA test vectors

| | |
|---|---|
| Origin | https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/f0627ab/src/testvectors.json |
| Version | commit `f0627ab` (7 January 2026), the commit cited as [TestVectors] in RFC 10073 §11.2 |
| Fetched | 2026-12-09 |
| File | `testvectors.json`, unmodified, SHA-256 `a60f697f9fd94c3cd5e4501a40c4396d9a9ffc7cf0f8a1ddd87dedbb46a7abf0` |

The file on `main` was byte-identical to the one at `f0627ab` on the fetch date. For the
test case `id-MLDSA65-Ed25519-SHA512` all fields (`pk`, `x5c`, `sk`, `sk_pkcs8`, `s`,
`sWithContext`) were compared with the word-wrapped copy in RFC 10073 Appendix E
(https://www.rfc-editor.org/rfc/rfc10073.txt, SHA-256 of the fetched text
`f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0`) and are identical.

Format: `m` and `ctx` are base64 (global), and each test has base64 fields. Only
`id-MLDSA65-Ed25519-SHA512` (and `id-ML-DSA-65` for the component) is used, by
`crates/pqc/tests/rfc10073.rs`. The X.509 certificate and PKCS #8 fields are not used.
