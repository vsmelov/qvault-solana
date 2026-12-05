# QVault Solana program (`programs/qvault`)

A Solana vault where every action is authorized by an **SLH-DSA-SHA2-128s** (NIST FIPS 205) signature, verified on-chain. It implements `docs/SPEC-qvault-solana-v1.md` §2. This is a prototype and has **not been audited**.

The signature scheme is stateless and many-time: the same key signs every action, and a nonce prevents replay. A 7,856-byte signature does not fit in one transaction, so it is uploaded to a buffer account first and then consumed by `execute` or `rotate`.

## 1. Code map

| Path | Content | Spec |
|---|---|---|
| `programs/qvault/src/lib.rs` | `#[program]` entry points | §2 Instructions |
| `src/constants.rs` | seeds, digest domain, algorithm id `0x0201`, `SIG_LEN` = 7,856 | §2 |
| `src/state.rs` | `VaultState`, `SigBuffer` layouts | §2 Accounts |
| `src/action.rs` | `CpiInstruction`, `CpiAccountMeta` (the signed Execute payload) | §2 Signed message |
| `src/digest.rs` | digest and `action_hash` computation | §2 Signed message |
| `src/verify.rs` | binding to `slhdsa_verify::verify_sha2_128s` (FIPS 205 Alg. 24), or `mock-verify` | §1, §2 |
| `src/auth.rs` | execute steps 1–4 (deadline, verify, nonce), shared with `rotate` | §2 execute |
| `src/dispatch.rs` | execute step 5: matching `remaining_accounts` to the signed metas, then `invoke_signed` | §2 execute |
| `src/instructions/*.rs` | one module per instruction | §2 |
| `src/errors.rs` | error codes (Anchor custom errors from 6000) | |
| `tests/` | LiteSVM integration tests (crate `qvault-tests`) | §2 Tests |

The verifier itself is stream 4's crate `crates/slhdsa-verify`, a path dependency. See `docs/solana-verifier.md`.

## 2. Accounts

| Account | Seeds | Owner | Data |
|---|---|---|---|
| `state` | `["qvault", sha256(initial_pk)]` | qvault | 8-byte Anchor discriminator, then Borsh `version u8 ‖ algorithm u16 ‖ pk [u8;32] ‖ nonce u64 ‖ bump u8 ‖ auth_bump u8` (53 bytes in total) |
| `authority` | `["qvault-auth", state]` | **System Program** | **none (0 bytes)**. It is never initialized. |
| `sig_buffer` | `["qvault-sig", state, writer]` | qvault | 8-byte discriminator, then zero-copy `writer [u8;32] ‖ len u16 ‖ bump u8 ‖ _reserved u8 ‖ sig [u8;7856]` (7,900 bytes in total) |

- **`state`** is derived from the *initial* key, so nobody can create a vault at that address for a different key. The address does not change when the key is rotated. Because only `0x0201` is accepted, a front-runner of `init_vault` can only create the exact vault the owner wanted.
- **`authority`** holds the SOL, owns the token accounts and signs every CPI through `invoke_signed`. It stays owned by the System Program with zero data. That is the shape pump.fun accepts as a paying `user`: the System Program can debit it, which it cannot do for a program-owned account that holds data. Its address depends only on `state`, so it never changes on rotation, and neither do the ATAs or volume accumulators derived from it. While it holds lamports, it must stay rent-exempt (≥ 890,880 lamports) or be emptied to exactly 0.
- **`sig_buffer`**
  - Writes must be contiguous (`offset <= len`). As a result, bytes `[0, len)` have always been written, and the buffer is complete exactly when `len == 7856`.
  - Only `writer` may write to or close the buffer. Anyone may use a complete buffer in `execute`/`rotate`, because the signature itself is the authorization.
  - The buffer is not cleared after use: the writer can overwrite it for the next signature, or close it to get the rent back (about 0.056 SOL).
  - **Deviation from the spec header:** `bump` and one padding byte were added. With `bump` stored, the PDA can be checked with `create_program_address`. The padding byte keeps the `repr(C)` struct `Pod`. Both changes are marked `DEVIATION` in `state.rs`.

## 3. Signed message

The PQ key signs a **32-byte digest** with pure SLH-DSA and an empty context. On-chain this is checked by `slh_verify(M = digest, SIG, ctx = "", PK)` (FIPS 205, Algorithm 24, §10.3, p. 41). The convention is the same as on EVM (`qvault_keys.py sign --digest`).

```
digest = SHA-256( "QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ tag u8 ‖ nonce u64 LE ‖ deadline i64 LE ‖ action_hash )

tag 1  Execute  action_hash = SHA-256( borsh(Vec<CpiInstruction>) )
tag 2  Rotate   action_hash = SHA-256( new_algorithm u16 LE ‖ new_pk )

CpiInstruction { program_id: Pubkey, accounts: Vec<CpiAccountMeta>, data: Vec<u8> }
CpiAccountMeta { pubkey: Pubkey, is_signer: bool, is_writable: bool }   // = (Pubkey, bool, bool) in Borsh
```

Borsh encodes `Vec<T>` as a `u32` LE count followed by the items. `CpiAccountMeta` encodes byte-for-byte like the spec's tuple `(Pubkey, bool, bool)`; a unit test in `action.rs` checks this. `deadline` is a unix timestamp and is **inclusive**: an action is valid while `Clock::unix_timestamp <= deadline`.

## 4. Instructions

| Instruction | Args | Accounts (in order) | Effect |
|---|---|---|---|
| `init_vault` | `algorithm u16, initial_pk [u8;32]` | `payer` (S, W), `state` (W, init), `system_program` | Permissionless. Requires `algorithm == 0x0201`. Stores `nonce = 0` and both bumps. |
| `open_buffer` | – | `writer` (S, W, pays rent), `state`, `sig_buffer` (W, init), `system_program` | Creates an empty buffer with `len = 0`. |
| `write_buffer` | `offset u16, chunk Vec<u8>` | `writer` (S), `sig_buffer` (W) | `writer` must match the stored writer. Requires `offset <= len` and `offset + chunk.len() <= 7856`. |
| `close_buffer` | – | `writer` (S, W), `sig_buffer` (W) | Only the writer. The rent goes back to the writer. |
| `execute` | `deadline i64, ixs Vec<CpiInstruction>` | `state` (W), `authority`, `sig_buffer`, then `remaining_accounts` | See below. |
| `rotate` | `deadline i64, new_algorithm u16, new_pk [u8;32]` | `state` (W), `sig_buffer` | Steps 1–4 below with tag 2, then sets `algorithm` and `pk`. `new_algorithm` must be supported. |

`write_buffer` and `close_buffer` take no `state` account. The buffer is authenticated by Anchor (owner and discriminator) and by its stored `writer`; the PDA seeds were already checked at `open_buffer`. Leaving `state` out saves 33 bytes per transaction, and that is what lets the signature fit into **8** legacy transactions of 982 bytes each (≤ 1,232 bytes per transaction, asserted in the tests) instead of 9.

**`execute` steps:**

1. Check the deadline.
2. Recompute the digest with the current nonce.
3. Check that the buffer is the `["qvault-sig", state, writer]` PDA and is complete, then verify SLH-DSA over its contents.
4. `nonce += 1`, and write the state back **before** any CPI.
5. Validate every signed instruction against `remaining_accounts`, then `invoke_signed` each one with the `authority` seeds.

**`remaining_accounts` layout for step 5:** one group per signed instruction, in order: `[program, meta_0, …, meta_{n-1}]`. The callee program account must be present, because the runtime only lets a program invoke programs that are among its own instruction accounts.

**Step 5 rules:**
- No CPI into the qvault program itself (`SelfCpiForbidden`).
- The group's first account is the signed `program_id` (`ProgramMismatch`).
- Every account has the signed pubkey at the signed position (`AccountMismatch`).
- The outer account grants **at least** the signed privileges (`AccountFlagsMismatch`):
  - writable: a signed writable meta needs a writable outer account; a signed read-only meta accepts either;
  - signer: the `authority` PDA is **never** an outer signer (`invoke_signed` grants its signature). For any other account, a signed signer meta needs an outer signer, so the only PDA that can ever sign is `authority`. A signed non-signer meta accepts either.
- Nothing may be left over (`ExtraAccounts`) or missing (`MissingAccounts`).
- The CPI is built from the **signed** metas, never from the flags the relayer supplies.
- A key has one set of outer flags per transaction. If it is used several times, the outer flags must cover its strongest signed use. Mixed signed flags for one key are fine.

**Why "at least" and not "equal" (fixed 2026-12-05).** The fee payer is always a writable signer. Version 1 compared the flags exactly, so a signed System transfer to the fee payer (recipient meta: writable, non-signer) failed on mainnet with `AccountFlagsMismatch` (0x177c), even though verify had passed (about 376k CU). That made "withdraw to my own wallet" impossible.

Accepting extra outer privileges is safe. The callee only gets the privileges listed in the CPI's own `AccountMeta`s, plus `authority`'s signature from `invoke_signed`; the runtime lets a CPI demote the caller's privileges but never escalate them. qvault copies those metas from the signed payload, so the callee sees exactly what the PQ key signed, whatever extra flags the relayer adds. The check only has to make sure that the signed privileges are actually available. Unit tests in `dispatch.rs` cover the full truth table of the rule.

**Failure semantics:** if any CPI fails, the whole transaction aborts, including the nonce bump, as on EVM. Because SLH-DSA is stateless, the same signed action can simply be retried; the `failing_cpi_reverts_nonce` test covers this. Re-entrancy into qvault is impossible on Solana (A→B→A is forbidden), and the nonce is persisted before any CPI anyway.

**Signing a dangerous action:** the key can authorize *any* CPI as `authority`. That includes System `Assign` or `Allocate` on `authority`, which would take it away from the System Program and lock its funds. Wallet software should refuse to sign those.

**Large actions (branch `feat/exec-from-buffer`, not deployed):** `open_action_buffer`, `write_action_buffer`, `close_action_buffer` and `execute_from_buffer(deadline)` read the signed action from an action buffer PDA `["qvault-act", state, writer]` instead of the instruction data (tag 3, `action_hash = SHA-256(executor ‖ payload)`), so the final transaction can take its CPI accounts from lookup tables. Payloads up to 10,188 bytes; real Jupiter routes run. Design, limits, security analysis and the upgrade plan: [EXEC-FROM-BUFFER.md](EXEC-FROM-BUFFER.md); wallet side: [EXEC-FROM-BUFFER-client.md](EXEC-FROM-BUFFER-client.md).

## 5. Compute units (measured, real verifier)

Measured on LiteSVM 0.18.3 with the `anchor build --no-idl` binary (`target/deploy/qvault.so`, 192,168 bytes) and the real `slhdsa-verify`. "verify" is the CU between the two `sol_log_compute_units` calls that bracket `verify_signature` in `auth.rs`, minus the 100 CU of the second syscall.

| Measurement (20 random digests unless noted) | min | max |
|---|---|---|
| SLH-DSA-SHA2-128s verify (`slhdsa_verify::verify_sha2_128s`) | 364,208 | 407,888 |
| full `execute` with 1 System transfer CPI (whole transaction, incl. ComputeBudget ix) | 374,543 | 418,233 |
| `execute` + SPL Token `TransferChecked` (1 sample) | 398,600 | |
| `execute` + Token-2022 `TransferChecked` (1 sample) | 384,898 | |
| `rotate` (1 sample) | 395,067 | |
| qvault overhead outside verify (deserialize, digest, checks, CPI) | ~10–14k | |

**Decision: no `verify_buffer`/`execute` split.**
- A whole `execute` uses about 0.42M of the 1.4M CU transaction cap, which leaves about 1M CU for the signed CPIs. A pump.fun trade costs 50–120k CU.
- The spread in verify cost comes from the WOTS+ chain lengths, which depend on the digest. Even in the theoretical worst case, where every chain in all 7 hypertree layers has maximal length (about 2× the average number of `F` calls), verify stays at roughly 0.75M CU.
- Neither the signer nor a relayer can steer the chain lengths: they are fixed by `H_msg` of a digest that already binds the nonce.
- Transactions must request a higher CU limit (`SetComputeUnitLimit`, for example 1,400,000), because the default per-instruction limit is 200k CU.

## 6. Build and test

Toolchain (installed for this prototype in WSL Ubuntu-22.04, because Windows-native `agave-install` requires administrator rights):

- Agave CLI 4.4.2 (stable, from release.anza.xyz): `cargo-build-sbf` 4.5.0, platform-tools v1.57, SBF Rust 1.95.0
- Anchor CLI 1.2.2 (via `avm`, built from source), `anchor-lang` 1.2.2
- host Rust 1.100.1 (rustup stable); LiteSVM 0.18.3; RustCrypto `slh-dsa` 0.2.0 (test-only)

```bash
cd solana
# real build (slhdsa-verify): writes target/deploy/qvault.so
anchor build --no-idl
#   (equivalent: cd programs/qvault && cargo build-sbf --sbf-out-dir ../../target/deploy)

# mock build, development only: target/deploy/qvault_mock.so
(cd programs/qvault && cargo build-sbf --features mock-verify --sbf-out-dir ../../target/mock)   && cp target/mock/qvault.so target/deploy/qvault_mock.so

cargo test -p qvault --lib                                                   # host unit tests (Borsh layout)
cargo test -p qvault-tests --release -- --nocapture                          # LiteSVM, real verifier
cargo test -p qvault-tests --release --features mock-verify -- --nocapture   # LiteSVM, mock build
```

### Verifiable build (the binary that goes to mainnet)

The mainnet binary is built reproducibly with `solana-verify` 0.6.1 in Docker. The image is selected by `[workspace.metadata.cli] solana = "4.3.0"` in `Cargo.toml`, which resolves to `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (cargo-build-sbf 4.3.0, platform-tools v1.57, SBF Rust 1.95.0). The image is the newest one `solana-verify` knows; it uses the same platform-tools as the local toolchain.

```bash
cd solana
solana-verify build --library-name qvault -b solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd   # target/deploy/qvault.so
solana-verify get-executable-hash target/deploy/qvault.so
```

| | |
|---|---|
| `qvault.so` size | 207,216 bytes |
| executable hash (`solana-verify get-executable-hash`) | `3b9270aa9c2c413258683c71e38953debcdcce59d321c59e2845678f62cebc27` |
| plain `sha256sum qvault.so` | `fbc6691f857f9959cdf5014348dd26ff0bf1c5b2aaa822621cc137d0dcb462a8` |
| LiteSVM suite against this exact `.so` | 22/22 passed |

This is the build with the flag fix of 2026-12-05 (§4). The first mainnet deployment (commit `f27bf86`) was 207,312 bytes with hash `5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8`; its ProgramData keeps 207,312 bytes reserved, so the upgrade needs no `extend`.

The executable hash is what `solana-verify get-program-hash` and verify.osec.io report for the deployed program. It is SHA-256 of the program bytes with trailing zero bytes stripped, so it equals the hash of the file whenever the file ends in a non-zero byte. The verifiable build differs from the local `anchor build` binary (192,168 bytes, `cargo-build-sbf` 4.5.0). Only the verifiable build is deployed. Its CU on the test suite (for example a System-transfer `execute` at 399,620 CU, verify 389,266 CU) lies inside the ranges above.

`anchor build` without `--no-idl` fails in the IDL step: Anchor 1.2.2 cannot express the `state` seed `sha256(initial_pk)`, which is a function of an instruction argument. The program itself builds either way.

The program id is `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`, the same on localnet and mainnet. Its keypair is kept outside the repo. The mainnet build and deployment are described in `docs/RUNBOOK-mainnet.md`. For local work, `anchor build` creates a throwaway `target/deploy/qvault-keypair.json`; it is git-ignored and is **not** the program-id key.

**`mock-verify`** replaces the verifier with `sig[..32] == SHA-256("QVAULT-MOCK-SIG" ‖ pk ‖ digest)`. Anyone can forge this. A mock build logs a warning on every verification and must never be deployed.

## 7. Tests

The harness in `tests/src/lib.rs` deliberately **does not import the program crate**. It recomputes the following from the spec:
- the Anchor discriminators,
- the PDAs,
- the Borsh payload,
- the digest.

Real signatures come from RustCrypto `slh-dsa` (`slh_keygen_internal` with test-only seeds labelled as such, then `try_sign_with_context(digest, ctx = [], deterministic)`). An independent signer and an independent digest implementation are therefore checked against the on-chain verifier.

| Test | Spec case |
|---|---|
| `init_and_deterministic_addresses`, `init_rejects_wrong_state_address` | init, deterministic addresses, unsupported algorithm |
| `sol_deposit_and_withdrawal`, `execute_multiple_instructions` | SOL deposit and withdrawal via a System transfer CPI |
| `spl_token_transfer`, `token_2022_transfer` | `TransferChecked` from an authority-owned token account (SPL Token and Token-2022) |
| `replay_fails` | the same nonce is replayed |
| `expired_deadline_fails` | `deadline + 1` fails, `deadline` passes |
| `flipped_bit_and_wrong_key_signatures_fail` | bit flips in R, FORS and the last HT layer; another key; another action; the buffer can be reused |
| `incomplete_buffer_fails` | an incomplete buffer is refused |
| `wrong_account_order_or_flags_fail` | swapped order, dropped writable flag, substituted account, wrong program, missing or extra accounts, a signed co-signer that does not sign the transaction |
| `withdraw_to_fee_payer` | SOL to the fee payer itself (the mainnet bug); an outer signer where the meta is a non-signer; an outer writable where the meta is read-only |
| `withdraw_tokens_and_sol_to_fee_payer_ata` | one action: the vault funds the fee payer's ATA (`CreateIdempotent`), `TransferChecked` into it, SOL to the fee payer |
| `authority_as_outer_signer_fails` | the `authority` PDA as an outer signer is refused (the transaction cannot even be signed; the program rule is unit-tested) |
| `only_authority_pda_may_sign` | another PDA marked as signer is refused |
| `cpi_into_self_rejected` | a CPI into qvault is refused |
| `failing_cpi_reverts_nonce` | a failing CPI does not bump the nonce, and a retry works |
| `buffer_ownership_and_bounds` | another writer can neither write nor close the buffer; gap and overflow writes are refused; a relayer uses another writer's buffer; close refunds the rent |
| `buffer_bound_to_its_vault` | vault A's buffer cannot be used for vault B |
| `upload_transaction_count` | 8 write transactions, each ≤ 1,232 bytes |
| `rotate_then_old_key_fails` | rotate; the old key fails; an Execute signature does not pass as a Rotate; the new key works; the authority is unchanged |
| `compute_units` | the CU of verify and of a full execute over 20 digests |

Results (2026-12-05, after the flag fix):
- real verifier: **22/22 passed**;
- `mock-verify` build: 22/22 passed (with the mock, the bit-flip case only flips byte 0, the only part the mock checks);
- host unit tests: 4/4 passed (Borsh layout; the flag rule's truth table, including `authority`);
- against the previously deployed binary (hash `5cd7f6ca…66b8`), `withdraw_to_fee_payer` and `withdraw_tokens_and_sol_to_fee_payer_ata` fail with `AccountFlagsMismatch` (0x177c). This reproduces the mainnet bug.

## 8. Open risks / notes

- **Not audited.** The verifier (stream 4) and this program both need an independent review.
- **Transaction count:** one action takes 1 `open_buffer` (only the first time), 8 `write_buffer` transactions and 1 `execute`. With legacy or v0 transactions this is 9–10 transactions. The spec's "2–3 transactions" needs a larger transaction format (v1), which has not been tested here.
- **Write transactions on mainnet:** the 982-byte chunk (8 transactions) fits only without ComputeBudget instructions. With `SetComputeUnitLimit` and `SetComputeUnitPrice` the demo client uses 950-byte chunks, which makes 9 write transactions.
- **`init_vault` seed covers only `sha256(pk)`.** That is fine while only one algorithm exists. If more algorithms are added, the algorithm id should go into the seed, so that a vault cannot be created for the same key bytes under another algorithm.
- **Signing hazards:** a signer can authorize `Assign`/`Allocate` of `authority`, or drop it below the rent minimum (which the runtime rejects). The CPI payload is fully trusted once it is signed.
- **No IDL yet** (see §6); clients encode instructions by hand, as `tests/src/lib.rs` does.
- **Tested on LiteSVM only.** The flow has not yet run on `solana-test-validator` together with the Python signer (§4 of the spec, coordinator).
- **pump.fun:** a third-party System-owned PDA acting as `user` has not been tested yet (it is out of scope here; the pump.fun CPI demo is next).

## 8. Governance (quantum-safe, timelocked upgrades)

Spec: `docs/SPEC-qvault-solana-v1.md` §6. Runbook: `scripts/gov/RUNBOOK-governance.md`. Client: `scripts/gov` (`qvault_gov`). Nothing in §1–§7 changed; the governance instructions are additions (`gov_init`, `gov_open_buffer`, `gov_propose_upgrade`, `gov_execute_upgrade`, `gov_cancel`, `gov_propose_rotate`, `gov_execute_rotate`, `gov_propose_close`, `gov_execute_close`, `gov_propose_verify`, `gov_execute_verify`).

Measured on LiteSVM 0.18.3 with the **verifiable build** (367,856 bytes; the local `cargo build-sbf` 4.5.0 binary is 344,312 bytes, SBPF v3) and the real verifier, 2026-12-05. SLH-DSA verify itself costs 0.37M to 0.42M CU depending on the digest, as for vaults. The worst case (`gov_propose_upgrade` with the slowest verify and a 368 KB buffer) is about 0.62M CU: more than 2x headroom under the 1.4M transaction limit.

| transaction | CU |
|---|---|
| `gov_propose_upgrade` (verify + SHA-256 of a 336 KB buffer) | 567,561 |
| `gov_execute_upgrade` (SHA-256 of the buffer + loader `Upgrade` CPI) | 189,106 |
| `gov_cancel` of an upgrade (verify + loader `Close` of the buffer) | 390,774 |
| `gov_propose_close` | 404,028 |
| `gov_execute_close` | 17,898 |
| `gov_propose_verify` (verify + SHA-256 of the 269,648-byte OtterSec program) | 536,638 |
| `gov_execute_verify` (`initialize`: SHA-256 of that program + CPI) | 166,447 |

Tests need both builds, then run:

```bash
(cd programs/qvault && cargo build-sbf --sbf-out-dir ../../target/deploy)
(cd programs/qvault && cargo build-sbf --features mock-verify --sbf-out-dir ../../target/mock) && cp target/mock/qvault.so target/deploy/qvault_mock.so
cargo test --release --workspace -- --test-threads=1     # 4 unit + 22 vault + 12 governance tests (the OtterSec test needs `target/deploy/otter_verify.so`: `solana program dump -um verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC target/deploy/otter_verify.so`; it prints SKIPPED without it)
```
