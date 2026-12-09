# HPKE-PQ test vector for suite 0x0001 (draft-ietf-hpke-pq-05, Appendix A.5)

`hpke-pq-05-a5.json` is Appendix A.5, "MLKEM768-X25519, HKDF-SHA256, ChaCha20Poly1305",
of draft-ietf-hpke-pq-05 (R. Barnes, D. Connolly, 6 July 2026): mode 0 (base),
`kem_id` 25722 = `0x647a` (X-Wing), `kdf_id` 1 (HKDF-SHA256), `aead_id` 3
(ChaCha20-Poly1305). This is exactly the ciphersuite of the seal suite `0x0001`
(`docs/functional-design.md` §4.1, D2).

| | |
|---|---|
| Source | <https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt> |
| Fetched | 2026-12-09 |
| SHA-256 of the fetched text | `c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d` |
| Extracted with | `python3 -I tools/extract-hpke-pq-vectors.py draft-ietf-hpke-pq-05.txt A.5 > hpke-pq-05-a5.json` |
| SHA-256 of `hpke-pq-05-a5.json` | `bf9d25be0df2ae25b77576aa49424fb4ab7f6cc03f18e9509741d6066ab96893` |

The values are copied unchanged (hex strings joined across line and page breaks; the
integer fields as numbers). The extraction was compared field by field with an independent
extraction made during the review of 2026-12-09: identical. The draft is an Internet-Draft,
not an RFC; later drafts may renumber the appendix.

Used by `crates/pqc/tests/hpke_pq.rs`: `skRm`→`pkRm` through `pqc::kem_public_key`, `enc`
through `pqc::hazmat::seal_with_encap_seed` with `ikmE` as the encapsulation seed and `info`
as the purpose, the draft's `key`/`base_nonce` on pqc's ciphertext, all ten encryptions and
the five exports through the `hpke` crate in pqc's configuration, and the test suite's
independent RFC 9180 key-schedule oracle.

The draft's text is © IETF Trust and the persons identified as the document authors; code
components (including test vectors) are under the Revised BSD License (BCP 78, TLP §4).
