# NIST ACVP vectors: SLH-DSA-SHA2-128s

`acvp_sha2_128s.txt` is derived **as data** from the NIST ACVP server repository:

- Repo: https://github.com/usnistgov/ACVP-Server
- Commit: `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (master on 2026-12-04)
- Files (fetched from raw.githubusercontent.com at that commit):
  - `gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json`
    sha256 `fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0`
  - `gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json`
    sha256 `88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347`

`convert_acvp.py` (our own, Python stdlib only) keeps the groups with
`parameterSet == "SLH-DSA-SHA2-128s"` and writes one line per case; the line
format is documented in the script. Regenerate with:

```sh
python -I convert_acvp.py <sigVer internalProjection.json> <sigGen internalProjection.json> .
```

Contents (94 cases):

| Source | Interface | preHash | Cases | Used by `tests/acvp.rs` |
|---|---|---|---|---|
| sigVer | external (Alg 24, with context) | pure | 14 (2 valid, 12 invalid) | yes |
| sigVer | internal (Alg 20) | none | 14 (2 valid, 12 invalid) | yes |
| sigVer | external | preHash | 14 | skipped (HashSLH-DSA, Alg 25, out of scope) |
| sigGen | external | pure | 14 (7 deterministic, 7 hedged) | yes, must verify |
| sigGen | internal | none | 14 (7 deterministic, 7 hedged) | yes, must verify |
| sigGen | external | preHash | 24 | skipped |

The invalid sigVer cases cover: signature too small (7,855 B) / too large
(7,857 B), modified message, modified R, modified SIG_FORS, modified SIG_HT.
