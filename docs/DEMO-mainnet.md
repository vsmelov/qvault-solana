# qvault on mainnet: demo record

> **Status: not yet deployed.** Every `‹…›` below is filled in from the outputs of `docs/RUNBOOK-mainnet.md` after the run.
> Research prototype, not audited.

## 1. The program

| | |
|---|---|
| program id | [`7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`](https://solscan.io/account/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL) ([Explorer](https://explorer.solana.com/address/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL)) |
| verification | https://verify.osec.io/status/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL |
| source | https://github.com/vsmelov/qvault-solana/tree/‹COMMIT› |
| executable hash | `5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8` |
| size | 207,312 bytes (`--max-len 207312`) |
| build image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` |
| upgrade authority | `‹DEPLOYER›` (still upgradeable; to be made immutable after review) |
| deploy transaction | ‹solscan link› |
| verify PDA transaction | ‹solscan link› |

## 2. The vault

| | |
|---|---|
| algorithm | SLH-DSA-SHA2-128s (FIPS 205), id `0x0201` |
| vault public key | `0x‹PK›` (`docs/demo-mainnet/vault_pk.pem` as SPKI) |
| `state` PDA | `‹STATE›` |
| `authority` PDA | `‹AUTHORITY›` |

## 3. Transactions

The demo client writes this table to `docs/demo-mainnet/demo-log.md`. Every row links to Solscan.

| # | step | signature | CU | result |
|---|---|---|---|---|
| 1 | `init_vault` | ‹› | ‹› | success |
| 2 | deposit 0.01 SOL → authority PDA | ‹› | ‹› | success |
| 3 | `open_buffer` | ‹› | ‹› | success |
| 4–11 | `write_buffer` 1/8 … 8/8 (valid signature) | ‹› | ‹› | success |
| 12 | `execute`: 0.001 SOL authority → payer, verified by SLH-DSA on-chain | ‹› | ‹› | success |
| 13 | NEGATIVE: replay of the used signature | ‹› | ‹› | failed: `‹error›` |
| 14–21 | `write_buffer` 1/8 … 8/8 (signature with one bit flipped) | ‹› | ‹› | success |
| 22 | NEGATIVE: `execute` with the flipped signature | ‹› | ‹› | failed: `‹error›` |
| 23 | `close_buffer` | ‹› | ‹› | success |

Signed digest (nonce ‹0›, deadline ‹›): `0x‹DIGEST›`. See `docs/demo-mainnet/values.txt`.

## 4. Check it yourself

The raw values are in `docs/demo-mainnet/`:
- `vault_pk.bin`: 32 bytes;
- `vault_pk.pem`: SPKI, OID 2.16.840.1.101.3.4.3.20;
- `digest.bin`: 32 bytes;
- `sig.bin`: 7,856 bytes.

The signature is pure SLH-DSA (FIPS 205, Algorithm 22) with an empty context, over the 32-byte digest.

**OpenSSL 3.5 or newer** (which has SLH-DSA):

```bash
cd docs/demo-mainnet
openssl pkeyutl -verify -pubin -inkey vault_pk.pem -rawin -in digest.bin -sigfile sig.bin
# Signature Verified Successfully
```

**RustCrypto `slh-dsa`**, a different implementation from the on-chain verifier:

```bash
cd scripts/demo-mainnet && cargo run --release -- verify-files --dir ../../docs/demo-mainnet
# RustCrypto slh-dsa, pure SLH-DSA-SHA2-128s, empty context: VALID
# same signature with byte 4000 bit 0 flipped: INVALID
```

**The digest** can be recomputed from `docs/SPEC-qvault-solana-v1.md` §2:

```
digest = SHA-256("QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ 0x01 ‖ nonce u64 LE ‖ deadline i64 LE ‖ SHA-256(borsh(ixs)))
```

Here `ixs` holds one System `Transfer` of 1,000,000 lamports from the authority PDA to the payer.

**The on-chain verification** can be checked from the `execute` transaction's logs. The program logs the compute units around `verify_signature`; their difference is the SLH-DSA verify cost.
