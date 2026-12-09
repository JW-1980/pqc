# X-Wing test vectors (draft-connolly-cfrg-xwing-kem-11, Appendix C)

| | |
|---|---|
| Origin | https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt (Appendix C) |
| Version | draft-11, 23 September 2026 |
| Fetched | 2026-12-09 |
| SHA-256 of the fetched draft text | `1353f61f0d706199d86b6802eab83cabbb5195b2d99fb35bca20f5e4f83db786` |
| File | `xwing-draft-11.json`, SHA-256 `4029f8b1ad74abf82ecee9ca2bd781a31bd3aa260973e474a32be606836d4647` |

The draft publishes its vectors only as wrapped text. `xwing-draft-11.json` was extracted
from that text with `tools/extract-xwing-vectors.py` (no values changed; page headers
removed, hex lines joined). Three vectors, each with `seed`, `sk`, `pk`, `eseed`, `ct`, `ss`
in lower-case hex.

Cross-check done on 2026-12-09: the extracted file is identical (same three vectors, same
bytes) to `tests/test-vectors.json` shipped in the `x-wing` crate 0.1.1, which that crate
labels as draft-06. The vectors therefore did not change between draft-06 and draft-11.

Used by `crates/pqc/tests/xwing_kat.rs`.
