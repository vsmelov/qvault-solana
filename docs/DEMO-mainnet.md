# qvault on Solana mainnet: demo record

> **Status:** deployed, OtterSec-verified, demo run on 2026-12-05 (UTC+3 night of 12-04/05). Research prototype, **not audited**.
> Known issue found by this run: withdrawing to the transaction's fee payer fails (see §5). A fixed version will be deployed as an upgrade and re-verified.

## 1. The program

| | |
|---|---|
| program id | [`7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`](https://solscan.io/account/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL) ([Explorer](https://explorer.solana.com/address/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL)) |
| verification | [verify.osec.io status](https://verify.osec.io/status/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL): `is_verified: true`, verified 2026-12-04T23:49:58Z |
| source | https://github.com/vsmelov/qvault-solana/tree/f27bf860477b879c8019ab5f1a9b9e6c009be478 |
| executable hash | `5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8` (on-chain = local build = OtterSec rebuild) |
| size | 207,312 bytes (`--max-len 207312`) |
| build image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (Solana 4.3.0) |
| upgrade authority | [`2Pc3bvucyccAHaetBP9rwNQm9L8PFJyZgMs6Z3Z1hNgw`](https://solscan.io/account/2Pc3bvucyccAHaetBP9rwNQm9L8PFJyZgMs6Z3Z1hNgw) (still upgradeable; to be made immutable after the review fixes) |
| deploy transaction | [`24yr94hG…gaEpii`](https://solscan.io/tx/24yr94hGaXbMeRieFeCw5TD3eR9M8i6Aeg3xgbjycFk2bXSftoYm3cXbhjyuABaaXedjFKqAxsrqu9ttPTgaEpii) |
| verify PDA transactions | [`34JjeGBF…cQqVC5`](https://solscan.io/tx/34JjeGBFucJ9bHoRYHg1Yaearp1KnMDE9CwZUfRxv6PDgSTKAU6gDrc9NHcNRURQ9pU3d8EF5BHXedyUuYcQqVC5) (first), [`3zFDHwwP…x91ESQML`](https://solscan.io/tx/3zFDHwwPbvPxxx6Sw2iWNpbPh4TBMQMasMPbCEuYQMCBoAos7iiLNTDKAodyyZvMnbAK5WxwggHnQcoCx91ESQML) (update with the pinned `--base-image`, which OtterSec needs for Solana 4.3.0) |

## 2. The vault

| | |
|---|---|
| algorithm | SLH-DSA-SHA2-128s (FIPS 205), id `0x0201` |
| vault public key | `0x950179b84f60b5ffb23a9bc8537e1ceb4d3557836d8b63ba52cb8682014012cd` (PK.seed ‖ PK.root; `docs/demo-mainnet/vault_pk.pem` as SPKI) |
| `state` PDA | [`6r4z3oSzc8PeYXi4fx3xhWa9SedQWz8qziujr1K7EBk1`](https://solscan.io/account/6r4z3oSzc8PeYXi4fx3xhWa9SedQWz8qziujr1K7EBk1) |
| `authority` PDA (holds the SOL) | [`3SFPXoAGDm5X6nfxnJNamMb8FSPsnvU8irXRwgYtYT9f`](https://solscan.io/account/3SFPXoAGDm5X6nfxnJNamMb8FSPsnvU8irXRwgYtYT9f) |
| fee payer / relayer | `2Pc3bvucyccAHaetBP9rwNQm9L8PFJyZgMs6Z3Z1hNgw` (Ed25519; pays fees only, cannot move vault funds) |
| withdrawal recipient | [`CTM2vZ1vie49Akwr47jxFpoiwnqAPv9E2VTs1QNrC2r5`](https://solscan.io/account/CTM2vZ1vie49Akwr47jxFpoiwnqAPv9E2VTs1QNrC2r5) (ours; separate from the payer because of §5) |

## 3. Transactions

All signatures below were cross-checked with `getSignaturesForAddress` on the program, `state`, `authority` and recipient accounts.

### Run 1 (vault setup; the withdrawal was rejected in preflight, never sent)

| # | step | transaction | CU | result |
|---|---|---|---|---|
| 1 | `init_vault` | [`7QWtS14i…FjNbQiZ`](https://solscan.io/tx/7QWtS14iumSKwWcNqTpJutNbhcxVCp3WNYdEkiWC4rxrDE7YYuwX9xYy237vJUSZpau3TLX1t71NqovjFjNbQiZ) | 8,341 | success |
| 2 | deposit 0.01 SOL → authority PDA | [`E1YZXzeF…FBMPase`](https://solscan.io/tx/E1YZXzeFRCfSTfipRJ3vowMG1YFU9C4Y5r5btYvRLfRdNyf2PTa227G56zwPjYbCUz6bqbf7WuT8YwsnFBMPase) | 450 | success |
| 3 | `open_buffer` | [`3Tt9XHii…JY5W52EUM`](https://solscan.io/tx/3Tt9XHiiqSCSHfpstDEDDAzy5bvGKyY1hgcQRdyxHPdi8uuRtcYyK1C1vBJn1FoGTa9bbuc4AuJGShSJY5W52EUM) | 6,701 | success |
| 4–12 | `write_buffer` 1/9 … 9/9 (signature for a withdrawal to the payer) | see `docs/demo-mainnet/demo-log.md` | 1,606 each | success |
| – | `execute` to the payer | not sent: preflight `AccountFlagsMismatch` (0x177c) **after** the SLH-DSA verify passed (see §5) | – | – |

### Run 2 (the demo)

Full table with every signature: [`docs/demo-mainnet/demo-log-1796429070.md`](demo-mainnet/demo-log-1796429070.md).

| # | step | transaction | CU | result |
|---|---|---|---|---|
| 1–9 | `write_buffer` 1/9 … 9/9 (valid signature, 7,856 B in chunks of 950 B) | first: [`FP9ypQwu…qBt7N`](https://solscan.io/tx/FP9ypQwujafAXq12E4TgUFMzuy7oamyFiH7Ug2ipThNVTg9ptMHMQ57FbTa2Jgwf1Ls2AY4g5VFH2UNWKcqBt7N) | 1,605 each | success |
| 10 | **`execute`: 0.001 SOL authority → recipient, authorized only by the SLH-DSA signature verified on-chain** | [**`aTL5Cd4q…5rx7zY`**](https://solscan.io/tx/aTL5Cd4qzd7sFRqo3YUWBJ7yHdPKs4vHQe8fd3aTGziEKBsf3HebNFyTTRxLi1bVoubf66U389Rg866qV5rx7zY) | 394,737 | **success** |
| 11 | NEGATIVE: replay of the same signature | [`45nEvVEU…5EdhpQG`](https://solscan.io/tx/45nEvVEUrV1gKzDb4oDAoxMEDerueTLHouvuMMhrvTk7QhEhFwQUvLYHD1zcDhFXB8MajY7xhkUdixEEU5EdhpQG) | 408,926 | **failed**: `Custom(6002)` = `BadSignature` (nonce moved, so the digest changed) |
| 12–20 | `write_buffer` 1/9 … 9/9 (signature for nonce 1 with one bit flipped) | first: [`4HbUv6Dn…n81Fzw2f`](https://solscan.io/tx/4HbUv6Dn63LJGz8j7WCoTui69E6bcKgSQmDvyUrcAGfuxvCtws7ej4ZJzeG15oZgwTYtF7gvDL2rXEa6n81Fzw2f) | 1,605 each | success |
| 21 | NEGATIVE: `execute` with the flipped signature | [`V7EfZMR6…uDtn8KS9`](https://solscan.io/tx/V7EfZMR6Kv7xAhp8aNecmQHu8MtxjC9yXPTzVwp7JBzpzL3zctswVR6YfTQ9Tmihv2B8phVH58bq3K9uDtn8KS9) | 393,561 | **failed**: `Custom(6002)` = `BadSignature` |
| 22 | `close_buffer` (rent back) | [`bBHs1623…AzH3FawU`](https://solscan.io/tx/bBHs1623o36Z8qcso5L5YPbnyXt8X7Eaf235z82QmstuBUQhGkn1kEuK9DcNkNXhoPFPZenQz6n1rn3AzH3FawU) | 1,412 | success |

After the run: vault nonce 1, authority PDA holds 9,000,000 lamports (0.009 SOL), recipient holds 0.001 SOL.

Signed digest of the successful `execute` (nonce 0, deadline 1796432670):
`0xca5cce0ccbac3f6ffcc684bb7d2fcf5ecc393299c6db07921636c52776ef409e`. See `docs/demo-mainnet/values.txt`.

The SLH-DSA verify inside `execute` costs about 376k CU (program log: 792,703 → 416,100 units remaining around `verify begin`/`verify end`).

## 4. Check it yourself

The raw values are in `docs/demo-mainnet/`:
- `vault_pk.bin`: 32 bytes; `vault_pk.pem`: SPKI, OID 2.16.840.1.101.3.4.3.20;
- `digest.bin`: 32 bytes;
- `sig.bin`: 7,856 bytes, sha256 `8ef80774d3b58fd971aecaca762de74aa6c6ab59a6c783e38e5e44819b4b339a`.

Checks already done (2026-12-05):
- `sig.bin` equals the bytes re-assembled from the `data` of the 9 on-chain `write_buffer` transactions of run 2 (fetched with `getTransaction`).
- The FIPS 205 Python reference in the parent repo (`tools/slhdsa_py`, passes all NIST ACVP SHA2 vectors) verifies it: valid.
- RustCrypto `slh-dsa` (`verify-files` below) verifies it, and rejects the same signature with one flipped bit.

The signature is pure SLH-DSA (FIPS 205, Algorithm 22 to sign, Algorithm 24 to verify) with an empty context, over the 32-byte digest.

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

Here `ixs` holds one System `Transfer` of 1,000,000 lamports from the authority PDA to the recipient.

## 5. Known issue found by this run

`execute` rejected a withdrawal **to the fee payer itself** with `AccountFlagsMismatch` (0x177c), after the SLH-DSA verify had passed.
`dispatch.rs` required the outer account flags to *equal* the signed `CpiAccountMeta`; the fee payer is always a signer in the outer transaction, while the signed System-transfer meta marks the recipient as a non-signer.
The CPI is built only from the signed metas, so the right rule is "the outer account grants at least the signed privileges".
The LiteSVM tests missed it because they always used a separate fee payer. The fix, with tests for "withdraw to my own wallet", ships as a program upgrade followed by re-verification.

## 6. Demo funds: returned (2026-12-05)

Before the upgrade, a second SLH-DSA-signed `execute` (nonce 1) emptied the vault to the recipient, and the recipient sent everything back to the payer.

| step | transaction |
|---|---|
| `execute` withdraw-all 0.009 SOL, authority PDA → recipient (402,281 CU; signature in a 9-chunk buffer) | [`jNDT38Qq…KfNRJuF`](https://solscan.io/tx/jNDT38Qq4jiJnA3tFQgfye43X7x3aWuJ4pSpJ88ew34TCxVpS4dTTXxWBqhQ3rHihxgHffipXYE1DccAKfNRJuF) |
| recipient → payer | [`2pDdXpz7…BCUJRf2XCyZi`](https://solscan.io/tx/2pDdXpz7P1oKcXe5bYJ3qdMXJ9hbH1ssJVTdj2qp6243ip4gzXvxLsSswS5bk35VZaL96aPZV4NtBCUJRf2XCyZi) |

The authority PDA `3SFPXoAG…YtYT9f` now holds 0 lamports. Still locked: the `state` PDA rent (~0.0009 SOL, while the vault exists) and the ProgramData rent (only back if the program is closed through governance).

## 7. Upgrade: §5 fix + PQ governance (2026-12-05)

The new build fixes §5 (the outer account must grant **at least** the signed privileges; see `docs/solana-program.md` §4) and adds governance: from now on the program can be upgraded, closed, or have its authority rotated only by a proposal signed with an SLH-DSA-SHA2-128s key, executed after a timelock (60 s in this prototype; planned 180 days for production). Runbook: `scripts/gov/RUNBOOK-governance.md`.

| | |
|---|---|
| source | https://github.com/vsmelov/qvault-solana/tree/44458d837b17d3789fd9d9651d5f7a35edd23b45 |
| executable hash | `43fb0ade9fbca4e0c2581a75f0debee3e6def0bdc35720b80de596093b32cdc6` (367,856 bytes, verifiable build) |
| extend ProgramData | [`3VVpEdKb…faUR4B3F`](https://solscan.io/tx/3VVpEdKbKdLskxQxBnhgtWBbt2vknUZ2vvTQLSCt1EwSBgt5uqW9XhQhegdPTUHEDMVJqyY6Y3V92qFfaUR4B3F) |
| upgrade | [`DkySxBob…Sjc9513CPw`](https://solscan.io/tx/DkySxBobPuSiWVxxMxm7exJPUtMwmGv11a4Q8TrTYwPkEGLXstGMYtrzG7XBAbhLYttSUwUNXPP5VjSc9513CPw) |
| `gov_init` (proof of possession of the SLH-DSA key, 9-chunk signature buffer) | [`4A9AXbhB…1xAkv5JCXpDp`](https://solscan.io/tx/4A9AXbhBasrzd3SgcvKcBaP4YFVszk4Jz2RjtHAbg6tDxrKJsJRPTrREyQuTwMmbv3W3aoNYHKMH1xAkv5JCXpDp) |
| governance PDA `gov` | [`CT8Dze5q…n54dqT4H`](https://solscan.io/account/CT8Dze5qfHdWBJLUEPf3hWVWnk2SsiKVHWVhn54dqT4H), pk `0x203cf1865acadb0c35d4f3278b4e51e756e914b420bddb5a30e5a973088720a5` |
| upgrade authority → governance PDA `EGHnz2HW…YUwPdjwWsezy` (the Ed25519 deployer key can no longer upgrade) | [`5jKGMMLT…ra2MrX71X1Gx`](https://solscan.io/tx/5jKGMMLTABNcW2ijqTueUyAHXVECN4bPmfYkNCmnYndCADTjxJvHN2JvM9dqyNyMpEdrFzsEujbvra2MrX71X1Gx) |
| `gov_propose_verify` (SLH-DSA-signed, nonce 2) | [`2oKsVbgz…9jF9agKdEuc5`](https://solscan.io/tx/2oKsVbgzQqhBWn3jR34woNKbAzUexAWFw5B2vVdhftURRWYwr6FXkhpc1kLfjjUdQhAzZY9PzPQ79jF9agKdEuc5) |
| `gov_execute_verify` after the 60 s timelock: governance PDA writes the OtterSec verify PDA `CsosXZZ8…QxugicbJmfyQJWh` | [`29v218K9…c59QHK5AQG`](https://solscan.io/tx/29v218K9EpKDricj73RM5RnV9WigcYxqQdPUK4jG5Hv1MPs2GBKijUz1jY1NFhw3kNSWoqjjFFfyKrc59QHK5AQG) |
| OtterSec status | `is_verified: true`, `on_chain_hash` = `executable_hash` = `43fb0ade…32cdc6`, commit `44458d8`: https://verify.osec.io/status/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL |

Cost of the whole run (withdraw, extend, upgrade, governance, OtterSec): payer 4.240 → 3.419 SOL, of which 0.816 SOL is the extra ProgramData rent.
