# qvault-solana

A post-quantum vault for Solana. Every action is authorized by an **SLH-DSA-SHA2-128s** signature (NIST **FIPS 205**, stateless hash-based), verified on-chain.

> **Status: research prototype. Not audited. Do not use with real funds.**

## Why SLH-DSA

Existing Solana PQ vaults use one-time hash signatures (WOTS / LM-OTS) so that a signature fits in one transaction. If a one-time key ever signs twice, forgery becomes possible.

SLH-DSA is NIST's standardized **many-time, stateless** hash-based scheme, and its security rests only on SHA-256. The 7,856-byte signature is uploaded to a buffer account over 2–3 transactions and then verified on-chain with the `sol_sha256` syscall.

## Layout

| Path | What |
|---|---|
| `crates/slhdsa-verify` | `no_std` SLH-DSA-SHA2-128s verifier. One module per FIPS 205 component, every function cites `FIPS 205, Algorithm N (§x.y, p. P)`. Tested against NIST ACVP vectors (56/56) and differentially against RustCrypto `slh-dsa`. |
| `programs/qvault` | The vault program (in progress). |
| `docs/SPEC-qvault-solana-v1.md` | Design spec: accounts, digest format, instructions. |
| `docs/solana-verifier.md` | Module → FIPS 205 mapping and test results. |
| `docs/standards/NIST.FIPS.205.pdf` | The standard (public domain, US Government work). sha256 `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d`, identical to https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf |

## Verify it yourself

```bash
cd crates/slhdsa-verify
cargo test --features solana-syscall -- --nocapture   # ACVP + differential + malformed-input tests
```

Official test vectors: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files (`SLH-DSA-*-FIPS205`).

## License

MIT, see [LICENSE](LICENSE).
