# QVault Solana v1: prototype spec (approved 2026-12-04)

A Solana program vault where every action is authorized by **SLH-DSA-SHA2-128s (NIST FIPS 205)**, verified on-chain. This is a prototype, not audited.

Our differentiator: the existing Solana PQ vaults (Blueshift Winterwallet with WOTS, qanary-solana with LM-OTS) use **one-time** keys so that the signature fits in one transaction. We use the NIST **stateless, many-time** scheme and upload the 7,856-byte signature over 2–3 transactions.

## 0. Hard rules

These are the same as the parent project's EVM spec §0 (no third-party code execution beyond the allowed list, standard-library Python, no committed secrets), with these adjustments:
- The owner allows using existing open-source implementations. Allowed sources:
  - mainstream crates from crates.io: `solana-*`/`agave` crates, `anchor-lang`, `litesvm`, `sha2`, `hmac`, `borsh`, RustCrypto `slh-dsa`;
  - official toolchains: Anza Agave CLI from release.anza.xyz, Anchor via `avm` from the solana-foundation/anchor repo.
  - Nothing from unknown authors. Pin versions in Cargo.lock.
- Never generate or use a funded mainnet keypair. Local test validator / LiteSVM only. Never print or commit private keys or seeds.
- Do not commit; the coordinator commits. Respect file ownership (section 5).
- Algorithm source of truth: `docs/standards/NIST.FIPS.205.pdf`.
- Code structure and traceability rules (binding): One Rust module per FIPS 205 component (`params`, `utils`, `adrs`, `hash_sha2`, `wots`, `xmss`, `hypertree`, `fors`, `slhdsa`). Every fn carries a doc citation `FIPS 205, Algorithm N (§x.y, p. P)`, plus `// Alg N, line k` and `// DEVIATION:` comments.

## 1. Verifier crate (stream 4): `solana/crates/slhdsa-verify`

- `#![no_std]`, no allocation on the verify path if feasible (fixed-size arrays).
- Public API:

  ```rust
  pub fn verify_sha2_128s(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool // pure FIPS 205 slh_verify, EMPTY context, never panics
  pub fn verify_sha2_128s_internal(pk: &[u8; 32], m: &[u8], sig: &[u8]) -> bool
  ```

- SHA-256 behind a small trait: `Sha256Backend { fn hash(parts: &[&[u8]]) -> [u8; 32]; }` (plus HMAC/MGF1 built on top). Two backends:
  - **native**: the `sha2` crate, for host tests;
  - **solana**: the `sol_sha256` syscall via `solana_program::hash::hashv` or the `solana-sha256-hasher` crate, under `target_os = "solana"` or a feature flag.
- Tests (host, `cargo test`):
  - **NIST ACVP** sigVer (and sigGen through verify) vectors for SHA2-128s, fetched as data into `solana/crates/slhdsa-verify/tests/vectors/`. All must pass.
  - **Differential** tests against RustCrypto `slh-dsa` (dev-dependency) as an independent implementation: random keys and messages signed by RustCrypto must verify with ours; mutations must fail.
  - Malformed input never panics (proptest or a hand-rolled fuzz).
- Deliver `docs/solana-verifier.md`: the module→FIPS mapping and the test results.

## 2. Program (stream 5): `solana/programs/qvault` (Anchor preferred; native `solana-program`/pinocchio allowed if Anchor tooling fails)

Accounts:
- `state` PDA, seeds `["qvault", sha256(initial_pk)]`. Data: `version u8, algorithm u16 (0x0201), pk [u8;32], nonce u64, bump u8, auth_bump u8`. The address is unhijackable: it is derived from the initial key.
- `authority` PDA, seeds `["qvault-auth", state]`.
  - **System-owned, zero data.** It holds SOL, owns the token accounts and signs CPIs via `invoke_signed`.
  - This matches our pump.fun research (a System-owned zero-data PDA works as `user`), see our (private) pump.fun research notes; the summary is in docs/solana-program.md.
  - The authority's address must never change on key rotation.
- `sig_buffer` PDA, seeds `["qvault-sig", state, writer]`.
  - Header: `writer Pubkey, len u16`, followed by 7,856 bytes.
  - Only `writer` may write. Anyone may use a complete buffer in `execute`, since the signature itself is the authorization. It is closable by the writer (rent back).

Signed message:
- The PQ key signs a **32-byte digest**, pure SLH-DSA with an empty context. This is the same CLI as EVM (`tools/slhdsa_py/qvault_keys.py sign --digest`).
- `digest = SHA-256("QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ tag u8 ‖ nonce u64 LE ‖ deadline i64 LE (unix ts) ‖ action_hash)`
  - `tag` 1 = Execute: `action_hash = SHA-256(borsh(Vec<CpiInstruction>))`, where `CpiInstruction { program_id: Pubkey, accounts: Vec<(Pubkey, is_signer: bool, is_writable: bool)>, data: Vec<u8> }`.
  - `tag` 2 = Rotate: `action_hash = SHA-256(new_algorithm u16 LE ‖ new_pk)`.

Instructions:
- `init_vault(algorithm, initial_pk)`: permissionless; creates `state`; the authority needs no init.
- `open_buffer`, `write_buffer(offset u16, chunk)`, `close_buffer`.
- `execute(deadline, ixs: Vec<CpiInstruction>)`:
  1. Check the deadline.
  2. Recompute the digest with the current nonce.
  3. Verify SLH-DSA over the buffer contents.
  4. `nonce += 1`.
  5. For each ix, check `remaining_accounts` against the signed metas: the same pubkeys in the same order, and outer flags that grant **at least** the signed privileges (signed writable ⇒ outer writable; signed signer ⇒ outer signer, except `authority`, which is never an outer signer). Nothing may be left over. Then `invoke_signed` with the authority seeds, building every CPI from the signed metas only. Extra outer privileges are therefore never passed on. They must be accepted, because the fee payer is always a writable signer, also when the signed action names it as a plain recipient ("withdraw to my own wallet"). (Revised 2026-12-05; v1 required exactly equal flags, which made that flow fail with `AccountFlagsMismatch`.)
  - Forbid CPI into the qvault program itself.
  - The only PDA that may be a signer is `authority`.
  - The buffer stays reusable or is closed by the writer.
  - **If verify exceeds the compute budget** (1.4M CU max per tx, minus CPI headroom), split it into `verify_buffer(...)`, which stores `verified_digest` in the buffer, and then `execute`, which requires `buffer.verified_digest == digest` and clears it. Measure first and document the decision with CU numbers.
- `rotate(deadline, new_algorithm, new_pk)`: the same verification flow; it bumps the nonce.

Tests (LiteSVM or solana-program-test; the program is built with `cargo build-sbf` / `anchor build`):
- init and deterministic addresses; SOL deposit and withdrawal through a System transfer CPI; an SPL Token (and ideally Token-2022) transfer from an authority-owned token account;
- replay (same nonce) fails, an expired deadline fails, a bad or flipped-bit signature fails, a wrong account order or missing privileges fail;
- withdrawal to the fee payer itself (SOL, and tokens to its associated token account) succeeds;
- a CPI into self is rejected; another writer cannot write my buffer;
- rotate, after which the old key fails;
- the measured **CU** for verify and for a full execute.

During development the program may use a `mock-verify` cargo feature. The final build must use `slhdsa-verify` (stream 4) via a path dependency. Test signatures come from RustCrypto `slh-dsa` (dev-dependency) or from fixtures produced by our Python signer.

Toolchain: install the official Agave CLI (stable) and Anchor (via avm) on Windows natively if `cargo build-sbf` works there. Otherwise use the WSL distro `Ubuntu-22.04` and say so in the report. Report the exact versions installed.

Deliver `docs/solana-program.md`: accounts, instructions, digest format, CU numbers, and how to build and test.

## 3. Out of scope now

Wallet UI, pump.fun CPI demo (next), Token-2022 extensions edge cases, mainnet deploy, verified build (later: `solana-verify`).

## 4. Integration (coordinator)

Wire `slhdsa-verify` into the program, run the end-to-end flow on a local validator with the Python signer, and run a fresh-agent security review.

## 5. File ownership

| Path | Owner |
|---|---|
| `docs/SPEC-qvault-solana-v1.md` | coordinator |
| `solana/crates/slhdsa-verify/**`, `docs/solana-verifier.md` | stream 4 |
| `solana/programs/qvault/**`, `solana/Anchor.toml`, `solana/Cargo.toml` (workspace), `solana/tests/**`, `docs/solana-program.md` | stream 5. Stream 4 asks stream 5 (via the coordinator) if the workspace needs changes; until then, stream 4's crate builds standalone with its own Cargo.toml. |

## 6. Program governance: quantum-safe, timelocked upgrades (added 2026-12-05)

**Why.** The deployed program (`7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`) was upgradeable by an ordinary Ed25519 key. A quantum computer that recovers that key can replace the code and take every vault, so the vaults' SLH-DSA signatures would protect nothing. From this release on, the upgrade authority is a PDA of the program itself, and changing the program needs a **SLH-DSA (FIPS 205) signature by a separate governance key** plus a **public delay**.

**Owner's decisions (binding):** upgrades require an SLH-DSA signature by a separate governance key; every upgrade waits a public delay (prototype 60 s, production target 180 days). Everything else below is design that implements them; each deviation from the brief is marked `DEVIATION`.

### 6.1 Accounts

| Account | Seeds | Owner / data | Role |
|---|---|---|---|
| `gov` | `["qvault-gov"]` | this program; `GovState`, 256 bytes | governance key, nonce, cluster id, the one pending action |
| `gov_authority` | `["qvault-gov-auth"]` | **System-owned, zero data** | the program's upgrade authority; authority of every upgrade buffer; signs the loader CPIs with `invoke_signed` |
| `sig_buffer` | `["qvault-sig", gov, writer]` | this program; `SigBuffer` | governance signature upload; `write_buffer` / `close_buffer` are reused unchanged |

One governance instance per program (no seed other than the constant). The vault accounts of §2 are untouched.

### 6.2 State and the pending action

`GovState` (Borsh after the 8-byte Anchor discriminator; byte offsets in `programs/qvault/src/gov/state.rs`): `version u8, algorithm u16, pk [u8;32], nonce u64, cluster_id [u8;32], bump u8, auth_bump u8, pending`.

`pending = { kind u8, eta i64, proposal_digest [u8;32], buffer Pubkey, buffer_sha256 [u8;32], spill Pubkey, new_algorithm u16, new_pk [u8;32] }`; `kind` 0 = none, 1 = upgrade, 2 = rotate, 3 = close, 6 = OtterSec verify-PDA write (§6.13). Unused fields are zero. `spill` is the rent refund of the upgrade buffer, or the recipient of a close. For kind 6, `buffer` = the verify program id, `buffer_sha256` = its code hash, `new_pk` = SHA-256 of the instruction data.

- **One action at a time.** Every `propose` requires `pending.kind == 0` (`PendingExists`).
- **Public.** `GovState` is a plain account anyone can read. Wallets should read it and show `kind`, `eta`, `buffer_sha256` before any user moves funds. The program also emits Anchor events `GovProposed`, `GovExecuted`, `GovCancelled`. `scripts/gov` (`qvault_gov status`) prints the same.
- **No expiry.** A proposal stays executable after `eta` until executed or cancelled. Rationale: an expiry would let the delay lapse silently; cancel is the remedy.
- **Executing is permissionless** (anyone pays the fee) and consumes no nonce, because it carries no signature.

### 6.3 Signed message

Every signed action uses the §2 transport: the 7,856-byte signature is uploaded through `gov_open_buffer` + `write_buffer` and consumed by the action. The key signs a 32-byte digest with pure SLH-DSA, empty context (FIPS 205, Algorithm 24 (§10.3, p. 41)), verified by the same on-chain `slhdsa-verify` as the vaults.

```text
digest = SHA-256("QVAULT-SOL-GOV-v1" ‖ program_id ‖ cluster_id ‖ gov ‖ kind u8 ‖ nonce u64 LE ‖ deadline i64 LE ‖ action_hash)
```

| kind | action | `action_hash` |
|---|---|---|
| 1 | propose upgrade | `SHA-256(buffer ‖ buffer_sha256 ‖ spill)` |
| 2 | propose rotate | `SHA-256(new_algorithm u16 LE ‖ new_pk)` |
| 3 | propose close | `SHA-256(recipient)` |
| 4 | cancel | `SHA-256(proposal_digest of the pending action)` |
| 5 | init (proof of possession) | `SHA-256(algorithm u16 LE ‖ pk ‖ init_authority)`, with `cluster_id` = 32 zero bytes |
| 6 | propose OtterSec verify-PDA write (§6.13) | `SHA-256(OTTER_VERIFY_ID ‖ verify_code_sha256 ‖ SHA-256(ix data))` |

The domain differs from the vault domain (`QVAULT-SOLANA-V1`), so a vault signature can never be read as a governance signature, even under the same key. `kind` separates actions, `nonce` stops replay (every signed action bumps it), `deadline` (inclusive, unix seconds) lets a leaked signature go stale, `action_hash` binds every parameter. Failed transactions consume nothing.

### 6.4 Cross-cluster replay (mainnet and devnet share a program id)

The same program id, the same `gov` PDA address and the same governance key can exist on devnet and mainnet, with equal nonces. Binding only `program_id` would therefore let a signature made on one cluster be replayed on the other.

**Mechanism: `cluster_id`, stored in `GovState` at `gov_init`.** `cluster_id = SHA-256("QVAULT-SOL-GOV-CLUSTER-v1" ‖ program_id ‖ slot u64 LE ‖ slot_hash)` for the newest entry of the SlotHashes sysvar when `gov_init` runs. It is bound in every digest from kind 1 to 4. A cluster's slot hashes come from its own PoH chain, so the value differs on every cluster without anyone choosing it; signers read it from the public account.

Considered and rejected:
- *Genesis hash*: programs cannot read it.
- *A salt supplied to `gov_init`*: the program cannot check it, and reusing the same salt on two clusters would silently reopen the hole.
- *Cluster compiled into the binary*: the devnet and mainnet verified builds would differ, which breaks OtterSec verification of the mainnet binary against a reproducible source.
- *Only separate keys per cluster*: a policy, not a mechanism. The runbook requires it anyway, as a second layer.

The init proof of possession uses a zero `cluster_id` because the signer cannot know the newest slot hash in advance. That is harmless: it only proves that the key exists, it is bound to the program, `gov`, the key and the init authority, and it is dead once `gov` exists.

### 6.5 Upgrade

`gov_propose_upgrade(deadline, buffer_sha256, spill)` with accounts `gov, gov_authority, program_data, upgrade_buffer, sig_buffer`:
1. no pending action; ProgramData's `upgrade_authority_address == gov_authority` (`AuthorityNotGovernance`: governance means nothing before the authority moved);
2. `upgrade_buffer` is a loader Buffer owned by the upgradeable loader whose **authority is `gov_authority`**, and `SHA-256(buffer data[37..]) == buffer_sha256` (`BufferHashMismatch`). Bytes `[37..]` are exactly what the loader's `Upgrade` copies into ProgramData;
3. the signature over `(buffer, buffer_sha256, spill)` verifies; the nonce is bumped;
4. `pending = {kind 1, eta = now + GOV_DELAY_SECS, proposal_digest, buffer, buffer_sha256, spill}`.

DEVIATION (from the brief's `gov_propose_upgrade(buffer)`): the signature also covers `buffer_sha256`, so the key approves *content*, not just an address, and a buffer rewritten between signing and proposing is rejected instead of being recorded.

`gov_execute_upgrade` (permissionless, accounts `gov, gov_authority, program_data, program, upgrade_buffer, spill, rent, clock, loader`): requires `kind == 1`, `now >= eta` (`TimelockActive`), `upgrade_buffer == pending.buffer`, `spill == pending.spill` (`PendingAccountMismatch`); **re-hashes** the buffer and requires the recorded hash (`BufferHashMismatch`) and the governance authority; clears `pending`; then CPIs the loader's `Upgrade` (variant 3) with `gov_authority` signing through `invoke_signed(["qvault-gov-auth", auth_bump])`. The buffer's lamports go to `spill`.

Because the governance PDA is the buffer authority, nobody can change the buffer after it has been handed over; the re-hash is defence in depth (and covers a hand-over mistake such as a buffer that was modified before the proposal).

**The program upgrades itself through this CPI.** The running instruction ends on the old code; the new code is used by the next slot's transactions (the loader's one-slot visibility delay: the first transactions after the upgrade can fail with "Program is not deployed"). Verified twice: in LiteSVM (`happy_path_upgrade_new_code_takes_effect`) and on a real `solana-test-validator` 4.4.2 (`scripts/gov/rehearsal.sh`), in both cases by upgrading to the `mock-verify` build, which rejects a real signature with `BadSignature` and logs its warning.

**The CPI rule of §2 still holds.** `dispatch.rs` forbids a vault `execute` from calling the qvault program, so no vault signature can reach any `gov_*` instruction. Governance instructions CPI only into the upgradeable loader.

**Size.** The new code must fit in the ProgramData account (`solana program extend` first; `Upgrade` fails otherwise). See the runbook.

### 6.6 `gov_init`

`gov_init(deadline, algorithm, pk)` runs once. Accounts: `authority (signer, payer), gov (init), program_data, sig_buffer, slot_hashes, system_program`.
- **Only the current upgrade authority can call it**: the ProgramData account (its address is derived from the program id, its owner checked) must name the signer as `upgrade_authority_address` (`NotUpgradeAuthority`). Nobody can front-run it and plant their own key. After the authority has moved to the PDA, nobody can call it at all, because the PDA cannot sign a top-level transaction. The runbook therefore runs `gov_init` **before** `set-upgrade-authority`.
- **Proof of possession** (DEVIATION from the brief, which has no such step): a valid SLH-DSA signature by `pk` over the kind-5 digest. Without it, one wrong byte in `pk` would be irreversible as soon as the authority moves, and the program could never be changed again.
- Stores `pk`, `cluster_id` (§6.4), `nonce = 1` (nonce 0 was the proof of possession), empty `pending`.
- Only algorithm `0x0201` is accepted (as for `rotate`): governance can never be locked under a key the program cannot verify.

### 6.7 Cancel and rotate

`gov_cancel(deadline)`: signed over `SHA-256(pending.proposal_digest)`, so it cancels exactly the pending proposal and a cancel signature cannot be reused for another one. Valid before and after `eta`. `NoPending` if nothing is pending.

Cancelling an **upgrade** also closes the proposed loader buffer (loader `Close`, signed by `gov_authority`) and sends its rent to the recorded `spill`. Accounts: `gov, sig_buffer, gov_authority` and the optional `upgrade_buffer, spill, loader` (Anchor optional accounts; the program id stands for "none"), which must equal `pending.buffer` / `pending.spill` (`CancelAccountsMissing`, `PendingAccountMismatch`). Reason (review fix, 2026-12-05): the buffer's authority is the governance PDA and no other instruction ever closes a buffer, so the rent of a cancelled proposal (about 1.9 SOL for the 368 KB build) was locked for good. A buffer handed to `gov_authority` but never proposed is reclaimed the same way: propose it, then cancel. For the same reason `gov_propose_upgrade` refuses `spill == buffer` (`SpillIsBuffer`).

`gov_propose_rotate(deadline, new_algorithm, new_pk)` + `gov_execute_rotate()`: signed by the current key; timelocked like an upgrade; `execute` installs the key (permissionless after `eta`). DEVIATION (from the brief's single `gov_rotate_key`): split into propose and execute, because an action that is signed now and takes effect later has to be stored, and the pending action is exactly that store. After the rotation the old key no longer verifies.

### 6.8 Close (reclaiming the program rent), irreversible

`gov_propose_close(deadline, recipient)` + `gov_execute_close()`, signed and timelocked like an upgrade. `execute` CPIs the loader's `Close` (variant 5) for ProgramData with the governance authority as signer; the ProgramData rent goes to `recipient`.

> **WARNING: closing the program makes every vault's funds unreachable, forever.**
> Once ProgramData is closed the program cannot be invoked, so no vault can ever `execute` or `rotate` again. All SOL and tokens held by every vault `authority` PDA are permanently locked, and the program id cannot be redeployed. The program cannot check that vaults are empty. **Every vault must be emptied first.** The proposal is public and delayed so that users can withdraw during the delay. Use it only for the prototype, to reclaim the ProgramData rent.

### 6.9 Timelock

```rust
// PROTOTYPE: 60 s. Production target: 180 days (users get an exit window to migrate).
pub const GOV_DELAY_SECS: i64 = 60;
```

`eta = proposal time + GOV_DELAY_SECS`, from the Clock sysvar's `unix_timestamp`. Executable when `now >= eta`. The delay is a constant of the code, so changing it is itself an upgrade and waits out the *old* delay.

### 6.10 Errors

Appended after the v1 codes (6000..=6015 unchanged): `NotUpgradeAuthority` 6016, `AuthorityNotGovernance`, `BadProgramData`, `ClusterIdUnavailable`, `PendingExists`, `NoPending`, `WrongPendingKind`, `TimelockActive`, `BadUpgradeBuffer`, `BufferAuthorityMismatch`, `BufferHashMismatch`, `PendingAccountMismatch` 6027, then `VerifyCodeMismatch` 6028, `VerifyInstructionMismatch` 6029, `CancelAccountsMissing` 6030, `SpillIsBuffer` 6031. Signature, deadline and buffer errors reuse `BadSignature`, `Expired`, `BufferIncomplete`, `BufferVaultMismatch` (6002, 6001, 6003, 6007).

### 6.11 Residual risks and non-goals

- **Governance key loss = frozen program.** There is no recovery path; that is the price of removing the classical key. Back the key up like a wallet seed.
- **Governance key compromise.** The attacker can propose a malicious upgrade and also cancel the owner's counter-proposal. The only defence is the public delay: users see `kind/eta/buffer_sha256` and exit. That is why the production delay is 180 days and why the prototype's 60 s is not a security delay.
- **Clock.** `eta` uses the cluster's stake-weighted timestamp, accurate to seconds, not a hard bound.
- **The verifier is part of the program.** An upgrade can replace `slhdsa-verify` (that is what the timelock protects), and a bug in it breaks both vaults and governance.
- **Binary size.** The verifiable build is 367,856 bytes (executable hash `43fb0ade…32cdc6`; mainnet today: 207,312 bytes). The owner chose to extend ProgramData instead of shrinking: +160,544 bytes, 0.8156 SOL of rent at 5,080 lamports per byte (runbook step 2). `ExtendProgram` stays permissionless after the authority moves (Agave 4.3/4.4 has no `ExtendProgramChecked`; its feature id is a "will be deleted" placeholder), so a later, larger governed upgrade can be extended for by any payer (SIMD-0431: at least 10 KiB per extension).
- **OtterSec trust (§6.13).** The verify-PDA action makes `gov_authority` sign a CPI into OtterSec's upgradeable program. Pinning its code hash means a changed OtterSec program is refused rather than trusted; it also means every OtterSec redeploy makes pending verify proposals unexecutable (cancel and re-propose).
- **Not audited.** Same status as the rest of the program.

### 6.12 Tests

`tests/tests/gov.rs` (12 LiteSVM tests, real verifier, real upgradeable loader): happy path with self-upgrade, buffer modified or swapped, wrong key / replay / expired, cancel (returns the buffer rent), cancel account checks and `spill != buffer`, the OtterSec verify-PDA action against the mainnet dump of `otter-verify` (initialize, update, close; wrong code hash, other data, unknown instruction, verify program changed between propose and execute), rotate, close after a vault was emptied, `gov_init` by a non-authority and after the authority moved, old Ed25519 key rejected after the move, cross-cluster replay. The existing 22 vault tests run unchanged against the new binary. `scripts/gov/rehearsal-full.sh` runs the whole mainnet runbook (from the old mainnet binary through extend, Ed25519 upgrade, init, authority move, governed no-op upgrade, cancel, OtterSec PDA) against a real validator; `scripts/gov/rehearsal.sh` is the shorter governance-only version.

### 6.13 OtterSec verified-build badge under a governance authority

**Problem.** verify.osec.io trusts the verify PDA `["otter_verify", upgrade_authority, program]` of the OtterSec verify program `verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC` (the id hard-coded as `OTTER_VERIFY_PROGRAM_ID` in `solana-verify` 0.6.1, `src/solana_program.rs`). The PDA can only be written with the upgrade authority's signature. Once the authority is `gov_authority`, nobody can sign for it except this program.

**How `solana-verify` builds the PDA write for a PDA authority.** `solana-verify export-pda-tx <repo> --program-id P --uploader U --commit-hash C [-b IMAGE --library-name L] --encoding base58` (the Squads/multisig path) does not sign or send anything. It reads P's last-deployed slot, clones the repo at C to compute the build arguments, derives `pda = find_program_address(["otter_verify", U, P], OTTER)`, and picks `initialize` if the PDA is missing or empty, `update` otherwise. It prints a legacy transaction (fee payer U, unsigned) with one instruction (plus a ComputeBudget price if `--compute-unit-price > 0`):

```text
program  verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC
accounts [pda (w), U (signer), P, System program]          (close: no System program)
data     disc ‖ borsh InputParams { version: String, git_url: String, commit: String, args: Vec<String>, deployed_slot: u64 }
disc     initialize af af 6d 1f 0d 98 9b ed | update db c8 58 b0 9e 3f fd 7f | close 62 a5 c9 b1 6c 41 ce 60
```

The on-chain program (Anchor) creates the PDA with `payer = authority` (`init`), grows it with `realloc::payer = authority` (`update`), and refunds it to the authority (`close`). So the authority must be a writable signer that holds lamports.

**How the governance action wraps it.**

1. `gov_propose_verify(deadline, verify_code_sha256, data_sha256)`, accounts `gov, verify_program_data, sig_buffer`, signed (kind 6) over `SHA-256(OTTER_VERIFY_ID ‖ verify_code_sha256 ‖ SHA-256(data))`. The program hashes the verify program's ProgramData after its 45-byte header (exactly the file `solana program dump` writes) and requires `verify_code_sha256` (`VerifyCodeMismatch`). Records kind 6 with `eta = now + GOV_DELAY_SECS`.
2. `gov_execute_verify(data)` (permissionless after `eta`), accounts `gov, gov_authority (w), build_params (w), program, verify_program, verify_program_data, system_program`. Requires `SHA-256(data)` = the recorded hash and a known discriminator (`VerifyInstructionMismatch`), **re-hashes the verify program's code** (`VerifyCodeMismatch`), clears `pending`, then `invoke_signed(["qvault-gov-auth", auth_bump])` of the instruction above, with the account list **built by the program**: `build_params` is derived as `["otter_verify", gov_authority, crate::ID]` under the pinned verify program id, `gov_authority` is a writable signer, the program is this program.

The client (`qvault_gov propose-verify|execute-verify --pda-tx <base58>`) decodes the `export-pda-tx` output, checks that its only verify instruction has exactly that account list, and uses only its data.

**Why the code hash is pinned.** Signer privileges travel through a CPI. The verify program is upgradeable by OtterSec (`9VWiUUhg…AqU` today). A changed verify program receiving `gov_authority` as signer could CPI the loader's `Upgrade`, `SetAuthority` or `Close` of this program. With its code hash signed by the governance key and re-checked at execute, only the reviewed code (mainnet slot 294017967, SHA-256 `b501789b…506307a`, 269,648 bytes) ever runs with that signature. If OtterSec redeploys, pending verify proposals fail with `VerifyCodeMismatch`; cancel and re-propose against the new hash after looking at it.

**Nothing generic.** The program id, the three discriminators and the account list are constants of this program; there is no "sign any instruction" path. Rent: `gov_authority` pays the PDA (about 0.004 SOL for typical arguments); fund it with a small amount first. A System account with a balance must stay rent-exempt (≥ 890,880 lamports), so 0.01 SOL is the runbook amount.

**OtterSec side.** After the PDA write, `solana-verify remote submit-job --program-id P --uploader <gov_authority>` queues the rebuild; OtterSec reads the PDA of the uploader that is the program's upgrade authority.

**Order in the runbook.** The first re-verify after the upgrade is done with the Ed25519 key while it is still the authority (one plain `verify-from-repo`). The governed path is for every later upgrade. After the authority moves, OtterSec looks for the PDA of `gov_authority`, so the badge needs one governed write before (or soon after) the next status refresh.
