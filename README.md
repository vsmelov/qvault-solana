# qvault-solana

A post-quantum vault for Solana. Every action is authorized by an **SLH-DSA-SHA2-128s** signature (NIST **FIPS 205**, stateless hash-based), verified on-chain.

> **Status: research prototype. Not audited. Do not use with real funds.**

## Why SLH-DSA

Existing Solana PQ vaults use one-time hash signatures (WOTS / LM-OTS) so that a signature fits in one transaction. If a one-time key ever signs twice, forgery becomes possible.

SLH-DSA is NIST's standardized **many-time, stateless** hash-based scheme, and its security rests only on SHA-256. The 7,856-byte signature is uploaded to a buffer account in 8 transactions and then verified on-chain with the `sol_sha256` syscall, in about 0.36–0.41M CU (a whole `execute` stays under 0.43M of the 1.4M cap).

## Layout

| Path | What |
|---|---|
| `crates/slhdsa-verify` | `no_std` SLH-DSA-SHA2-128s verifier. One module per FIPS 205 component, every function cites `FIPS 205, Algorithm N (§x.y, p. P)`. Tested against NIST ACVP vectors (56/56) and differentially against RustCrypto `slh-dsa`. |
| `programs/qvault` | The vault program (Anchor 1.2.2): `init_vault`, signature buffer, `execute` (signed CPIs), `rotate`. Program id `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`. |
| `tests` | LiteSVM tests with real RustCrypto `slh-dsa` signatures (19 tests, CU measurements). |
| `scripts/demo-mainnet` | Mainnet demo client. It refuses to send anything unless the deployed program is the verified build. |
| `docs/SPEC-qvault-solana-v1.md` | Design spec: accounts, digest format, instructions. |
| `docs/solana-verifier.md` | Module → FIPS 205 mapping and test results. |
| `docs/solana-program.md` | Program accounts, digest, instructions, CU, verifiable build, tests. |
| `docs/RUNBOOK-mainnet.md` | Verified-build deployment to mainnet, step by step. |
| `docs/DEMO-mainnet.md` | Mainnet demo record, with raw values for an independent check. |
| `docs/standards/NIST.FIPS.205.pdf` | The standard (public domain, US Government work). sha256 `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d`, identical to https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf |

## Verify it yourself

```bash
cd crates/slhdsa-verify
cargo test --features solana-syscall -- --nocapture   # ACVP + differential + malformed-input tests
```

The program (see `docs/solana-program.md` §6):

```bash
solana-verify build --library-name qvault                  # reproducible build in Docker
solana-verify get-executable-hash target/deploy/qvault.so  # 5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8
cargo test -p qvault-tests --release -- --nocapture        # LiteSVM against target/deploy/qvault.so
```

Official test vectors: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files (`SLH-DSA-*-FIPS205`).

## License

MIT, see [LICENSE](LICENSE).
