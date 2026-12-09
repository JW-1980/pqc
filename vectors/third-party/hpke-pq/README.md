# HPKE-PQ test vector for suites 0x0002 and 0x0004 (draft-ietf-hpke-pq-05, Appendix A.6)

`hpke-pq-05-a6.json` is Appendix A.6, "MLKEM1024-P384, HKDF-SHA384, AES-256-GCM",
of draft-ietf-hpke-pq-05 (R. Barnes, D. Connolly, 6 July 2026): mode 0 (base),
`kem_id` 81 = `0x0051` (MLKEM1024-P384), `kdf_id` 2 (HKDF-SHA384), `aead_id` 2
(AES-256-GCM). This is exactly the ciphersuite of the seal suite `0x0002`
(`docs/functional-design.md` §4.1, D12). Its exports use the same KEM, KDF and exporter
algorithm as the export suite `0x0004` (§4.4), but not the same bytes: the HPKE `suite_id`
in every labeled KDF call contains the AEAD id (RFC 9180 §5.1), `0x0002` here and `0xffff`
in suite `0x0004`. The exports therefore check the exporter code with the AEAD id as a
parameter; suite `0x0004` itself is checked by the export vectors of `vectors/pqc-v2.json`.

| | |
|---|---|
| Source | <https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.txt> |
| Fetched | 2026-12-09 |
| SHA-256 of the fetched text | `c3afa3981c7e2aacac4912a8b58eca14a92a10c66c4fd4e9ff078195a1ac9c5d` |
| Extracted with | `python3 -I tools/extract-hpke-pq-vectors.py draft-ietf-hpke-pq-05.txt A.6 > hpke-pq-05-a6.json` |
| SHA-256 of `hpke-pq-05-a6.json` | `913b44b8ba3ec3dc3a71b1e335ed11778b8ce5ad27c9ad3b2c0ffa9aae1b1eaf` |

The values are copied unchanged (hex strings joined across line and page breaks; the
integer fields as numbers). The extraction was compared field by field (setup fields, all
ten ciphertexts, all five exported values) with a second, independently written regex
extraction on 2026-12-09: identical. The draft is an Internet-Draft, not an RFC; later drafts
may renumber the appendix. draft-ietf-hpke-pq-05 cites draft-irtf-cfrg-concrete-hybrid-kems
for MLKEM1024-P384; this vector is the acceptance bar for the combiner, the key derivation
(`DeriveKeyPair` with SHAKE256) and the order of the 80 bytes of encapsulation randomness
(`ikmE`: 32 bytes ML-KEM-1024 `m`, then 48 bytes P-384 scalar seed).

Used by `crates/pqc/tests/hpke_pq.rs`: `skRm`→`pkRm` through `pqc::kem_public_key`, `enc`
through `pqc::hazmat::seal_with_encap_seed` with `ikmE` as the encapsulation seed and `info`
as the purpose, the draft's `key`/`base_nonce` on pqc's ciphertext, all ten encryptions and
the five exports through the `hpke` crate in pqc's configuration, the shared secret through
the test suite's independent combiner oracle (ML-KEM-1024 from `ml-kem`, P-384 ECDH from
`p384`, SHA3-256), and the test suite's independent RFC 9180 key-schedule oracle
(HKDF-SHA384, AES-256-GCM). The PHP and JavaScript test suites check the same file.

The draft's text is © IETF Trust and the persons identified as the document authors; code
components (including test vectors) are under the Revised BSD License (BCP 78, TLP §4).
