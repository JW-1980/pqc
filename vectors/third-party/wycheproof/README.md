# Wycheproof ML-KEM-1024, ML-DSA-87, P-384 and P-521 test vectors

| | |
|---|---|
| Origin | https://github.com/C2SP/wycheproof, directory `testvectors_v1/` |
| Version | commit `c0cfeee0654850a5f407628a00381e6e685227cd` (HEAD of `main` on the fetch date) |
| Fetched | 2026-12-09, from `https://raw.githubusercontent.com/C2SP/wycheproof/<commit>/testvectors_v1/<file>` |

Files (unmodified):

| File | SHA-256 |
|---|---|
| `mlkem_1024_test.json` | `17c5b764d78c05522f1980fcb41d82add573f11de5d13004ae0b83bf46d9c43a` |
| `mlkem_1024_encaps_test.json` | `da41e8daf57e40a6b334a722e3f56067817352f5583fdb2434da1a2cd611358e` |
| `mlkem_1024_keygen_seed_test.json` | `cd9241bf5d65a78e005866ea2c660615c17f50caa9afc2b96fd1573cc65617b5` |
| `mlkem_1024_semi_expanded_decaps_test.json` | `a4a7c88152df3d8d4b3f33aad584167dfaff67195cfde08aac4b981030b4d05c` |
| `mldsa_87_sign_seed_test.json` | `6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e` |
| `mldsa_87_verify_test.json` | `54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14` |
| `ecdsa_secp521r1_sha512_test.json` | `0fa3bb09a2319242253028b53d555fb8ec2081d891271321205cdaeabb3eef3e` |
| `ecdh_secp384r1_ecpoint_test.json` | `ffa7835fe1de359dff762c8f1272b98acebd5578e2f855d969051ff956c6dca3` |
| `ecdh_secp521r1_ecpoint_test.json` | `87aba8739c96de2bde8c75b60ffea09d0493192c4d9543d1d969e5e998931f35` |

Not vendored: `mldsa_87_sign_noseed_test.json` (expanded private keys; this library only
uses seeds, FD D7). Wycheproof has no MLKEM1024-P384 and no composite-signature file.

Used by `crates/pqc/tests/wycheproof.rs`:

* The ML-KEM-1024 and ML-DSA-87 files test the dependency crates (`ml-kem` 0.3.7,
  `ml-dsa` 0.1.3) through their public APIs, because the pqc API only exposes the hybrids.
  The ML-KEM encapsulation-key negative cases are additionally run through `pqc::seal`
  (embedded in an MLKEM1024-P384 public key), where they must give `InvalidKey`.
* `ecdsa_secp521r1_sha512_test.json` (DER `Ecdsa-Sig-Value` signatures, including BER and
  malformed encodings, `r`/`s` out of range, and valid high-S signatures; 542 tests, 232 valid,
  310 invalid, no `acceptable`) runs through pqc's strict DER reader (the `ecdsa` and `der`
  crates) and the `p521` verifier: every case must give exactly the file's `valid`/`invalid`
  result. The PHP package runs the same file through its own strict DER reader and ext-openssl.
  (The P-384 ECDSA file of the former suite `0x0103` is no longer vendored.)
* `ecdh_secp384r1_ecpoint_test.json` (raw SEC1 points): the 16 invalid-curve points must be
  refused by `check_kem_public_key` and as the P-384 part of `enc` in
  `open` (`OpenFailed`); the compressed and empty encodings are refused too (this library
  accepts only 97-byte uncompressed points, RFC 10073 §5.2, draft-ietf-hpke-pq); the shared
  secrets of the valid cases are checked against `p384` ECDH.
* `ecdh_secp521r1_ecpoint_test.json` (661 tests: 632 valid, 28 invalid, 1 acceptable): every
  point goes through `check_sig_public_key`-style P-521 validation in all signature
  operations (`checks.rs`, `wycheproof_p521_points_in_every_sig_operation`); only valid
  133-byte uncompressed points are accepted. PHP checks the same file against
  `P521::publicKey`.
