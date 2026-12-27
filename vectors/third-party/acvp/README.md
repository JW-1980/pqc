# NIST ACVP ML-KEM-1024 and ML-DSA-87 test vectors

| | |
|---|---|
| Origin | https://github.com/usnistgov/ACVP-Server, directory `gen-val/json-files/` (National Institute of Standards and Technology, NIST) |
| Version | commit `3adf0837732eab0f801b387692b2db2166687208` (HEAD of the default branch on the fetch date, committed 2026-12-21) |
| Fetched | 2026-12-27, from `https://raw.githubusercontent.com/usnistgov/ACVP-Server/<commit>/gen-val/json-files/<vector set>/<file>` |
| Licence | NIST notice, in full below |

These are NIST's published example vector sets. Passing them is not a CAVP/ACVP validation: no
validation was requested or obtained.

Source files (not vendored; they also hold the smaller parameter sets):

| Vector set, file `internalProjection.json` | SHA-256 |
|---|---|
| `ML-KEM-keyGen-FIPS203` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |
| `ML-KEM-encapDecap-FIPS203-tr1` | `3458d9c7418d450bda9a739453c3d2cfcb420998892d35dde1777ddcf2febbcd` |
| `ML-DSA-keyGen-FIPS204` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204-tr1` | `b2dc5c6a0659c5550385be95a711fbf324e42707dfc9dd7e048c0c322ad5421e` |
| `ML-DSA-sigVer-FIPS204` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

Vendored files, trimmed to one parameter set by `tools/extract-acvp-vectors.py`:

| File | From | Tests | SHA-256 |
|---|---|---|---|
| `ml-kem-1024-keygen.json` | `ML-KEM-keyGen-FIPS203` | 25: key pair (`ek`, expanded `dk`) from `d`, `z` | `3d73cb557086930bedb3efc4c6dec2d916ba7a91827c1e0652a43a24dd67f2cb` |
| `ml-kem-1024-encapdecap.json` | `ML-KEM-encapDecap-FIPS203` | 55: encapsulation 25, decapsulation 10 (5 modified ciphertexts), encapsulation-key check 10 (5 invalid), decapsulation-key check 10 (5 invalid) | `bbc0fb06473a5aadbdf5239bba1e6fd7a7c7437fd72bb907abc7e257f362f9dc` |
| `ml-kem-1024-encapdecap-tr1.json` | `ML-KEM-encapDecap-FIPS203-tr1` | 87: encapsulation 25, decapsulation 42 (15 with the seed form of the key; modified ciphertexts and `m'` mismatches), the same two key checks 10 + 10 | `58df5cc8bbe506008f43d991c067c12e4b6a884fb96097cc2bf83460d9464470` |
| `ml-dsa-87-keygen.json` | `ML-DSA-keyGen-FIPS204` | 25: key pair (`pk`, expanded `sk`) from `seed` | `0be336b8904d885a1c347caa1fd8854adbc7191d6d2022f5ef7c5142c2bd99fc` |
| `ml-dsa-87-siggen-tr1.json` | `ML-DSA-sigGen-FIPS204-tr1` | 90: 15 each of external (context), internal (`M'`) and external-mu signing, deterministic and hedged with the given `rnd` | `08e567be6709755b6e93182a246b9e25aa1d67883b8cffda4d9daa96b5115e07` |
| `ml-dsa-87-sigver.json` | `ML-DSA-sigVer-FIPS204` | 45: 15 each of external, internal and external-mu verification (3 valid and 12 invalid per group) | `cd11d2be89470b76b2700c5de9cd3d9166e89e2fee308ed7466689a31c5b3e52` |

To make them again, from the downloaded directories (each with `internalProjection.json`,
`prompt.json` and `expectedResults.json`):

```sh
python3 -I tools/extract-acvp-vectors.py ML-KEM-keyGen-FIPS203 ML-KEM-1024 > ml-kem-1024-keygen.json
python3 -I tools/extract-acvp-vectors.py ML-KEM-encapDecap-FIPS203 ML-KEM-1024 > ml-kem-1024-encapdecap.json
python3 -I tools/extract-acvp-vectors.py ML-KEM-encapDecap-FIPS203-tr1 ML-KEM-1024 > ml-kem-1024-encapdecap-tr1.json
python3 -I tools/extract-acvp-vectors.py ML-DSA-keyGen-FIPS204 ML-DSA-87 > ml-dsa-87-keygen.json
python3 -I tools/extract-acvp-vectors.py ML-DSA-sigGen-FIPS204-tr1 ML-DSA-87 \
    --where preHash=pure,none --where keyFormat=seed --drop sk > ml-dsa-87-siggen-tr1.json
python3 -I tools/extract-acvp-vectors.py ML-DSA-sigVer-FIPS204 ML-DSA-87 \
    --where preHash=pure,none --drop sk > ml-dsa-87-sigver.json
```

What the script changes: it leaves out test groups, leaves out the field `sk` where noted, adds
`numberOfTests` and writes the JSON with another indentation. No value is changed. It compares every
value of the kept tests with NIST's `prompt.json` and `expectedResults.json` (1820 values, all equal).

Not vendored:

* the other parameter sets (this library has only ML-KEM-1024 and ML-DSA-87, FD D12);
* the HashML-DSA groups (`preHash` = `preHash`): the library uses pure ML-DSA with a context, and
  the dependency has no HashML-DSA interface;
* ML-DSA signing from an expanded private key (the `keyFormat` = `expanded` groups, and the whole
  older `ML-DSA-sigGen-FIPS204`, which has no seeds): this library only uses seeds (FD D7). That is
  also why `sk` is left out of the signing and verification files.

ACVP has no MLKEM1024-P384 and no composite-signature vectors; for those see `../hpke-pq/` and
`../rfc10073/`.

Used by:

* `crates/pqc/tests/acvp.rs`: every vendored test, against the dependency crates (`ml-kem` 0.3.7,
  `ml-dsa` 0.1.3) through their public APIs, because the pqc API only exposes the hybrids. The
  encapsulation-key checks also run through `pqc::check_kem_public_key` and `pqc::seal` (embedded in
  an MLKEM1024-P384 public key), the ML-DSA public keys also through `pqc::sig_mldsa_public_key`.
* `packages/php/tests/AcvpTest.php`: the operations that package has, i.e. ML-DSA-87 verification
  (external and internal; not external mu, which `pqcrypto_compat` does not offer), ML-KEM-1024
  encapsulation, and the encapsulation-key check through `Pqc::checkKemPublicKey` and `Pqc::seal`.

## NIST notice

The files in this directory are modified works of NIST-developed software: on 2026-12-27 they were
trimmed as described above. The National Institute of Standards and Technology is the source. The
notice of the ACVP-Server repository (its `README.md`, section "License"), in full:

> NIST-developed software is provided by NIST as a public service. You may use, copy, and distribute copies of the software in any medium, provided that you keep intact this entire notice. You may improve, modify, and create derivative works of the software or any portion of the software, and you may copy and distribute such modifications or works. Modified works should carry a notice stating that you changed the software and should note the date and nature of any such change. Please explicitly acknowledge the National Institute of Standards and Technology as the source of the software. 
>
> NIST-developed software is expressly provided "AS IS." NIST MAKES NO WARRANTY OF ANY KIND, EXPRESS, IMPLIED, IN FACT, OR ARISING BY OPERATION OF LAW, INCLUDING, WITHOUT LIMITATION, THE IMPLIED WARRANTY OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, NON-INFRINGEMENT, AND DATA ACCURACY. NIST NEITHER REPRESENTS NOR WARRANTS THAT THE OPERATION OF THE SOFTWARE WILL BE UNINTERRUPTED OR ERROR-FREE, OR THAT ANY DEFECTS WILL BE CORRECTED. NIST DOES NOT WARRANT OR MAKE ANY REPRESENTATIONS REGARDING THE USE OF THE SOFTWARE OR THE RESULTS THEREOF, INCLUDING BUT NOT LIMITED TO THE CORRECTNESS, ACCURACY, RELIABILITY, OR USEFULNESS OF THE SOFTWARE.
>
> You are solely responsible for determining the appropriateness of using and distributing the software and you assume all risks associated with its use, including but not limited to the risks and costs of program errors, compliance with applicable laws, damage to or loss of data, programs or equipment, and the unavailability or interruption of operation. This software is not intended to be used in any situation where a failure could cause risk of injury or damage to property. The software developed by NIST employees is not subject to copyright protection within the United States.
