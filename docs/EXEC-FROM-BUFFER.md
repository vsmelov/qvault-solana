# Execute from a buffer (`execute_from_buffer`)

Status: implemented and tested on branch `feat/exec-from-buffer` (LiteSVM). **Not deployed.** Not audited.
The mainnet program is not changed by this branch until the owner runs a governed upgrade (§11).

Client side (wallet): [EXEC-FROM-BUFFER-client.md](EXEC-FROM-BUFFER-client.md).

## 1. Why

`execute(deadline, ixs)` carries the signed action, `borsh(Vec<CpiInstruction>)`, in its own
instruction data. Every CPI account is listed twice: as 34 bytes in the data (`pubkey ‖ is_signer ‖
is_writable`) and once more as an account of the transaction. Lookup tables can only shorten the
second list. With a 1,232-byte packet, inline `execute` stops at roughly 20 accounts. A Jupiter
multi-hop route has 30 to 60.

`execute_from_buffer(deadline)` reads the same bytes from an **action buffer** account that the wallet
uploaded beforehand, the same way the 7,856-byte SLH-DSA signature already reaches the program through
a signature buffer. The final transaction then carries only the deadline and the account list, and that
list can come from address lookup tables (ALTs).

Nothing else changes. The digest domain, nonce, replay rules, deadline, rent-exemption rule for the
authority, and the account-matching rules are the same. `execute` stays as it is.

## 2. The action buffer

### 2.1 Address and layout

PDA `["qvault-act", state, writer]` owned by qvault. There is one action buffer per (vault, writer).
`writer` is the wallet's fee payer.

```text
offset  size  field
0       8     Anchor discriminator  sha256("account:ActionBuffer")[..8] = 4c026024e633c3f1
8       1     version               = 1 (ACTION_BUFFER_VERSION)
9       1     bump                  PDA bump, stored at open
10      2     _reserved             = 0
12      4     payload_len  u32 LE   declared at open, fixed afterwards
16      4     written      u32 LE   high-water mark of contiguous writes
20      32    writer                the only key that may write or close
52      n     payload               payload_len bytes = borsh(Vec<CpiInstruction>)
```

The header is a `#[account(zero_copy)] #[repr(C)]` struct of 44 bytes. The account is exactly
`52 + payload_len` bytes. Compile-time assertions pin the header size (44) and the largest payload
(10,188).

**Versioning.** `version` is checked on every write and on execute (`ActionBufferVersion`, 6036).
A future layout uses a new version number and, if the header grows, the same discriminator with a
larger header. Version-1 buffers are short-lived (they are closed in the final transaction), so no
migration path is needed. A program that does not know a version refuses the buffer.

### 2.2 Instructions

| instruction | args | accounts | rules |
|---|---|---|---|
| `open_action_buffer` | `payload_len: u32` | `writer (S,W)`, `state`, `action_buffer (W)`, `system_program` | `init` at the PDA, rent paid by `writer`. `4 ≤ payload_len ≤ 10,188`, else `ActionLengthInvalid` (6032). Header: version 1, bump, `written = 0`, `writer`. `state` must be a qvault `VaultState`. |
| `write_action_buffer` | `offset: u32, chunk: Vec<u8>` | `writer (S)`, `action_buffer (W)` | `writer` must equal the stored writer (`WrongWriter`). Version checked. **Contiguous:** `offset ≤ written` (else `ActionBufferGap`, 6035). `offset + len ≤ payload_len` (else `ActionBufferOverflow`, 6034). Copies the bytes and raises `written` to `offset + len` if that is higher. Overwriting bytes already written is allowed (the wallet can retry or fix a chunk). |
| `close_action_buffer` | none | `writer (S,W)`, `action_buffer (W)` | Only the stored writer (`WrongWriter`). Anchor `close = writer`: lamports go back to the writer, the data is zeroed and the account goes back to the System program. |

Discriminators (`sha256("global:<name>")[..8]`):
`open_action_buffer a1030b92c2d7886f`, `write_action_buffer 02e52243d3b88e37`,
`close_action_buffer 75081aaf48738d57`, `execute_from_buffer df6e4d549df65c84`.

Because writes are contiguous, `written == payload_len` means every payload byte was written at least
once. A buffer with a hole can never look complete.

`write_action_buffer` and `close_action_buffer` take no `state` account. Anchor authenticates the
buffer by owner and discriminator, and the stored `writer` must sign. The PDA seeds are checked at open
and again at execute (§4). The signature buffer works the same way.

### 2.3 Rent

Rent is about `(52 + payload_len + 128) × 5,080` lamports at the current mainnet rate. The writer pays
it at open and gets it all back at close:

| payload | account | rent (lamports) | SOL |
|---:|---:|---:|---:|
| 106 B (one System transfer) | 158 B | 1,452,880 | 0.0015 |
| 1,893 B (Jupiter, 1 hop) | 1,945 B | 10,530,840 | 0.0105 |
| 2,993 B (Jupiter, 3 hops) | 3,045 B | 16,118,840 | 0.0161 |
| 10,188 B (maximum) | 10,240 B | 52,669,440 | 0.0527 |

The normal flow closes the buffer in the final transaction itself, right after `execute_from_buffer`
(§4.3), so the rent is held for only a few seconds.

## 3. Payload encoding

The payload is byte-for-byte the inline `execute` argument:

```text
u32 LE n_ix
n_ix × ( program_id [32] ‖ u32 LE n_acc ‖ n_acc × ( pubkey [32] ‖ is_signer u8 ‖ is_writable u8 )
         ‖ u32 LE data_len ‖ data [data_len] )
```

`execute_from_buffer` parses it **in place** (`payload.rs`) instead of deserializing it into
`Vec<CpiInstruction>`. The program heap is a fixed 32 KiB bump allocator that never frees. A
10 KB payload deserialized, plus the copy `invoke_signed` makes of every instruction, would use most of
it. In place, the heap cost is one reusable `Instruction` (its vectors keep their capacity) plus the
runtime's per-CPI copy. The 10,188-byte payload runs without heap trouble (§6).

The parser is **strict**, so the signed bytes have exactly one meaning:

- every length and count is bounds-checked, with checked arithmetic (`u32::MAX` accounts cannot overflow);
- boolean bytes must be 0 or 1, as Borsh requires (`ActionPayloadMalformed`, 6037);
- the payload must be consumed exactly, with no trailing bytes.

A payload that passes is therefore exactly `borsh::to_vec` of the instructions it decodes to. The unit
tests `reader_matches_borsh` and `reader_rejects_non_canonical` check this both ways, including every
truncation and a bool byte of 2, which Borsh rejects as well.

## 4. `execute_from_buffer(deadline: i64)`

### 4.1 Accounts

```text
0  state          (W)   VaultState of the vault
1  authority            ["qvault-auth", state], the CPI signer (seeds + stored bump)
2  sig_buffer           complete SigBuffer of this vault (any writer), as for execute
3  action_buffer        complete ActionBuffer of this vault (any writer)
4  executor       (S)   the key the signature names; must sign the transaction
5… remaining_accounts   for each signed instruction: program id, then its accounts in signed order
```

The `remaining_accounts` layout and its rules are the same as for `execute` (`dispatch.rs`):
each group starts with the signed program; every account has the signed pubkey at the signed position;
the outer flags must grant at least the signed flags; the authority PDA must never be an outer signer;
every remaining account must be used. The outer accounts can be static keys or ALT entries. The
runtime resolves them before the program runs, so the program sees no difference.

### 4.2 Steps

1. `check_deadline(deadline)`: `now ≤ deadline`, else `DeadlineExpired`.
2. Action buffer: `version == 1`. The address must equal
   `create_program_address(["qvault-act", state, header.writer, header.bump])`, else
   `BufferVaultMismatch`. This rejects another vault's buffer and any qvault-owned account at a non-PDA
   address. `written == payload_len`, else `ActionBufferIncomplete` (6033).
3. `validate(payload, remaining_accounts, authority)`: the strict parse (§3) plus the account rules
   above. `SelfCpiForbidden` if a signed instruction targets qvault. Nothing has run yet.
4. `action_hash = SHA-256(executor ‖ payload)` and the digest with tag 3 (§5).
5. `verify_and_bump_nonce`: the same function `execute` uses. It checks the signature buffer (this
   vault, complete), verifies SLH-DSA-SHA2-128s over the digest with the vault key, then sets
   `nonce += 1`.
6. `state.exit()`: the new nonce is persisted **before** any CPI (checks-effects-interactions).
7. For each instruction, re-borrow the buffer, decode the instruction into the reused `Instruction`,
   **drop the borrow**, then `invoke_signed` with the authority seeds. The CPI uses the signed metas,
   never the outer flags. No Rust borrow of qvault account data is held while another program runs.
8. Post-check: the payload must still hash to `action_hash`, else `ActionBufferModified` (6038). Only
   qvault can write the buffer, and self-CPI is forbidden, so this cannot fail today. It is a guard
   against future changes.
9. Log `qvault: executed from buffer nonce N`.

The rent-exemption rule for the authority (it keeps ≥ 890,880 lamports or is emptied) is the
runtime's own check at the end of the transaction. It applies the same way as for `execute`.

### 4.3 The final transaction

```text
ComputeBudget SetComputeUnitLimit, SetComputeUnitPrice
qvault execute_from_buffer(deadline)       [state, authority, sig_buffer, action_buffer, executor, …CPI accounts]
qvault close_action_buffer                 [writer, action_buffer]              (rent back, same tx)
qvault close_buffer (optional)             [writer, sig_buffer]
```

The transaction is v0 when the accounts need ALTs. Only the invoked top-level programs (ComputeBudget
and qvault) must be static keys. The CPI programs (Jupiter, the AMMs, Token) can come from tables.
`executor` is a signer and therefore static. In the normal flow it is the fee payer, so it costs no
extra key.

Closing in the same transaction is safe. The close runs after `execute_from_buffer` has finished, and
if the execute fails, the whole transaction fails and the buffer stays.

## 5. Digest and domain separation

All vault actions sign the same envelope (SPEC §3):

```text
digest = SHA-256( "QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ tag u8 ‖ nonce u64 LE ‖ deadline i64 LE ‖ action_hash )
```

| tag | instruction | action_hash |
|---:|---|---|
| 1 | `execute` (inline) | `SHA-256(borsh(Vec<CpiInstruction>))` |
| 2 | `rotate` | unchanged |
| **3** | **`execute_from_buffer`** | **`SHA-256(executor [32] ‖ payload)`**, where `payload` is the buffer bytes exactly as stored |

There is no inline-or-buffered ambiguity. The tag is part of the hashed message, so an inline
signature (tag 1) can never verify on the buffered path, and a tag-3 signature can never verify on the
inline path, even when the CPIs are byte-identical (test `replay_and_cross_mode_rejected`). The two
`action_hash` preimages also differ in shape: tag 3 has the 32-byte executor first.

The payload is hashed as stored, not re-encoded. Because the parser accepts only canonical Borsh (§3),
"the bytes that were hashed" and "the instructions that run" are the same thing.

Nonce and replay: both paths read and bump the **same** `state.nonce`. A signature covers exactly one
nonce, so any successful action, inline or buffered, makes every other signature for that nonce
useless. The nonce bump is persisted before the CPIs. Deadline: same `deadline` field and check as
inline.

Governance digests use their own domain (`QVAULT-SOL-GOV-v1`) and are not affected.

## 6. Limits (measured)

| limit | value | what decides it |
|---|---|---|
| payload | **10,188 bytes** (tested: one Memo CPI with 10,110 bytes of data, 433,958 CU) | the buffer is created by CPI from `open_action_buffer`, so its size is capped by `MAX_PERMITTED_DATA_INCREASE` (10,240) minus the 52-byte header |
| signed metas in one action | Σ(1 + n_accounts) ≤ **250** | the outer instruction can list at most 255 accounts: 5 named + 250. 1 CPI with 249 metas passes, 250 fails (`MaxAccountsExceeded`) |
| distinct accounts in the final tx | ≤ **64** | the per-transaction account-lock limit (mainnet feature set) |
| CPIs per action | no program limit. **40** System transfers passed (522,017 CU). 60 hit the 64-account lock limit, not CU | tx account limit, CU |
| CPI depth | qvault adds one level | the runtime's invoke-depth limit. qvault → Jupiter → AMM → Token passed. Token-2022 transfer hooks behind a router could hit it |
| heap | fine at the maximum payload | in-place parse (§3) |
| upload | first tx opens the buffer and writes **877 B**, then **960 B** per tx | 1,232-byte packet, with SetComputeUnitLimit + SetComputeUnitPrice in every tx |

Upload transaction counts (`upload_transaction_counts`):

| payload | action-upload txs |
|---:|---:|
| 106 B | 1 |
| 1,000 B | 2 |
| 2,500 B | 3 |
| 4,000 B | 5 |
| 10,188 B | 11 |

General formula: `1 + ceil(max(0, P − 877) / 960)`.

### 6.1 Compute units

Measured on LiteSVM 0.18.3 (mainnet feature set) with the real SLH-DSA verifier, using the
**verifiable build** (the `solana-verify` binary that would go to mainnet, §10). The whole suite ran
against it on 2026-12-05: 22 vault + 12 governance + 11 buffered + 1 Jupiter tests, all passing (plus 6 unit tests in the
program crate). The
verify share differs between runs because each run signs a different digest: 361k–412k over 20
digests (`compute_units`). The "outside verify" column (total − verify) is the stable number.

| case | total CU | verify | outside verify | notes |
|---|---:|---:|---:|---|
| inline `execute`, System transfer | 386,886 | 376,479 | 10,407 | baseline |
| buffered System transfer + `close_action_buffer` in the same tx | 390,959 | 376,547 | 14,412 | final legacy tx 450 B |
| large action: 4 CPIs, 51 metas, 2,497 B payload, + close | 468,001 | 402,023 | 65,978 | final v0 tx 491 B with 1 ALT (legacy 1,974 B; inline 4,413 B) |
| 4,078 / 8,078 / 10,188 B payload (1 Memo CPI) | 414,069 / 432,330 / 433,958 | | | the maximum payload runs |
| 1 CPI with 64 / 128 / 200 / 249 metas | 438,605 / 454,154 / 474,616 / 478,245 | | | 250 metas: refused by the runtime |
| 10 / 20 / 40 System-transfer CPIs | 411,568 / 457,806 / 522,017 | | | 60: `TooManyAccountLocks` |
| **Jupiter, Meteora DLMM SOL→JUP** | 485,844 | 376,562 | 109,282 | Jupiter CPI 40,656 |
| **Jupiter, 3 hops Whirlpool / DLMM / Whirlpool** | 602,348 | 399,456 | 202,892 | Jupiter CPI 114,809 |

The local `cargo build-sbf` 4.5.0 binary gives the same picture (e.g. 401,725 for the buffered
transfer, 432,618 for the large action, 592,691 for the 3-hop route; the differences are mostly the
verify share).

The buffered path costs about **+4k CU** more than inline for the same System transfer (14.4k versus
10.4k outside verify). That covers the extra accounts, the PDA check, two SHA-256 passes over the
payload, and `close_action_buffer`. For the 3-hop route, everything except verify and the router
(qvault's parse, validation, hashing and CPI set-up for 6 instructions and 79 metas, plus the setup
CPIs for ATA, wrap and close) is about 88k CU.

**CU budget for the final transaction:** SLH-DSA verify up to ~0.42M + ~0.1M for qvault and the setup
CPIs + the route's own CU. The 3-hop route used 0.60M. A limit of `min(1.4M, 450k + 120k + route)`
leaves margin. The 1.4M transaction cap allows routes up to roughly 0.8M CU of their own.

## 7. Security analysis

### 7.1 Who may write

Only the `writer` stored at open can write or close an action buffer. That is the key that paid its
rent, and in the wallet it is the fee payer. The address is derived from `(state, writer)`, so nobody
can create or squat another writer's buffer. Anyone can open their **own** buffer for any vault. That
is harmless: execution needs a valid PQ signature over the exact bytes plus the executor's signature.
Test `wrong_buffer_owner_rejected` covers these: another key cannot write or close; a look-alike owned
by another program fails (Anchor `AccountOwnedByWrongProgram`); a qvault-owned account at a non-PDA
address fails the stored-bump PDA check; another vault's buffer fails (`BufferVaultMismatch`); and a
signature buffer and an action buffer swapped between their slots fail on the discriminator.

### 7.2 Front-running and executor binding

Once uploaded, the signature and the action are public. Without a binding, anyone who sees the uploads
could submit `execute_from_buffer` first. The action would be exactly the signed one, but the
front-runner would choose when it lands (before the wallet's own preparation transactions or setup,
or in a sandwich), and the wallet's final transaction would then fail.

The digest therefore commits to `executor`, and `executor` must sign the final transaction
(`action_hash = SHA-256(executor ‖ payload)`). Only the wallet's chosen key can trigger the action
(test `executor_is_bound`).

This binding is **classical** (Ed25519 signature of the fee payer). A quantum attacker who can forge
the fee payer's Ed25519 signature gains only the power to **trigger, at a time it chooses, an action
the vault key already signed** before its deadline. It cannot change the action, the amounts, or the
recipients; those stay under SLH-DSA. Inline `execute` has the same exposure today: the final
transaction is public in the mempool and can be re-sent or reordered by any relayer, since inline has
no executor binding at all. Buffered mode is strictly no weaker. Slippage limits in the signed route
(Jupiter's `minOut`) and a short deadline bound what a timing attack can gain.

### 7.3 Buffer swaps and tampering

The program never trusts which buffer the transaction names. It hashes the bytes it reads and verifies
the PQ signature over that hash. A different buffer, or changed bytes, produce a different digest, and
verification fails (test `tampered_action_buffer_rejected`: a changed amount, a changed recipient with
matching outer accounts, a relayer's own buffer holding another payload). A non-canonical byte is
refused before verify. Restoring the original bytes makes the same signature work again, which shows
that the signature covers exactly the bytes and nothing else.

The writer can overwrite its own buffer between upload and execute. That is no attack: the result must
still hash to what the vault key signed.

### 7.4 Partial writes

Writes are contiguous, so `written == payload_len` only when every byte was written. An incomplete
buffer fails with `ActionBufferIncomplete` before any hashing, and a gap fails with `ActionBufferGap`
at write time (test `action_buffer_bounds_and_deadline`). A stale chunk left from an earlier upload
cannot pass, because the hash would differ. The payload length is fixed at open, so a truncated or
extended payload is impossible without close and reopen, and the result must hash to the signed value.

### 7.5 Reuse and replay

- Same transaction twice: the nonce has moved, so the digest differs (`replay_and_cross_mode_rejected`).
- The same buffers for a second action: they need a new signature for the new nonce.
- Cross-mode: tag 1 versus tag 3 (§5).
- Cross-vault: `state` is in the digest and in the buffer PDA.
- Cross-program or cross-cluster: `program_id` is in the digest, as before.
- Inline and buffered actions interleave on one nonce (`inline_and_buffered_share_the_nonce`).

### 7.6 Account substitution

The same rules as `execute` apply: the pubkey must sit at the signed position, the flags must grant at
least the signed ones, the authority must never be an outer signer, and no CPI into qvault is allowed.
ALTs change only how the transaction encodes keys. The program sees the resolved keys and matches them
against the signed payload. A malicious ALT can only make the match fail.

### 7.7 Re-entrancy and modification during CPIs

Self-CPI is forbidden, so no inner program can reach `write_action_buffer` or `close_action_buffer`
during the action. Only qvault can write the buffer (it owns it). No borrow of qvault data is held
across `invoke_signed`. The post-check (step 8) asserts that the bytes are unchanged anyway. The nonce
is persisted before the CPIs, so a CPI that somehow re-entered could not replay the action.

### 7.8 Griefing and denial of service

A writer can only grief itself (its own rent). Abandoned buffers keep rent locked until the writer
closes them. The wallet closes leftovers on the next action (client doc). An attacker cannot make a
victim's buffer incomplete or stale. If the PQ key signs an action but it is never executed, the
signature stays valid until `deadline` and can be used only by the bound executor. A later action with
the same nonce, inline or buffered, cancels it.

### 7.9 What is not covered

- **No audit.** This is new code on the path that moves funds. It needs an external review before
  mainnet.
- Executor binding is classical (§7.2). It is not a regression.
- Wallet-side display: the user must see the decoded payload. The wallet already decodes inline
  actions, and the buffered payload is the same encoding, so the same decoder applies (client doc).

## 8. Back-compat

- `execute`, `rotate`, the signature buffer instructions, all account layouts, all digests for tags 1
  and 2, and the governance instructions are unchanged. Existing vaults need no migration.
- New error codes are appended after `SpillIsBuffer` (6031): 6032 `ActionLengthInvalid`,
  6033 `ActionBufferIncomplete`, 6034 `ActionBufferOverflow`, 6035 `ActionBufferGap`,
  6036 `ActionBufferVersion`, 6037 `ActionPayloadMalformed`, 6038 `ActionBufferModified`.
  Existing codes keep their numbers.
- `dispatch::grants` now delegates to `grants_flags`, with the same behaviour. The whole inline suite
  (`tests/tests/qvault.rs`, 22 tests) and the governance suite (12) pass against the new binary.
- Old wallets keep working: they never call the new instructions. A new wallet talking to the old
  program gets "unknown instruction" (Anchor `InstructionFallbackNotFound`) for the new instructions
  and should fall back to inline, or refuse large actions until the upgrade is live (client doc).

## 9. Tests

`tests/tests/exec_buffer.rs` (11 tests) plus `tests/tests/jupiter_route.rs`, on LiteSVM 0.18.3 with
the mainnet feature set, the real verifier, and real SPL Token / ATA / Memo programs:

| test | what it shows |
|---|---|
| `buffered_withdraw_and_close_in_final_tx` | buffered System transfer, the buffer closed in the same tx, rent back. CU compared with inline |
| `buffered_large_action_40_accounts` | 4 CPIs (System with 38 extra accounts, SPL TransferChecked, ATA, Memo), 51 metas, 2.5 KB. Inline cannot fit (4,413 B). Buffered final v0 tx is 491 B |
| `tampered_action_buffer_rejected` | changed amount, changed recipient, non-canonical byte, relayer's own buffer: all refused. Restored bytes work |
| `wrong_buffer_owner_rejected` | foreign writer, foreign owner program, forged non-PDA, other vault, swapped buffer kinds |
| `replay_and_cross_mode_rejected` | same tx twice; tag 1 on the buffered path; tag 3 on the inline path |
| `executor_is_bound` | another fee payer cannot trigger. The named executor must sign |
| `action_buffer_bounds_and_deadline` | length limits, gap, overflow, incomplete, double open, expired deadline |
| `inline_and_buffered_share_the_nonce` | inline `execute` still works, interleaved with buffered actions |
| `limits_max_payload_metas_and_cpis` | 10,188 B payload; 249 / 250 metas; 10 / 20 / 40 / 60 CPIs |
| `upload_transaction_counts` | upload tx counts and rent per payload size |
| `digest_test_vector` | a fixed vector (payload bytes, tag-3 action hash and digest, tag-1 digest of the same instructions, action buffer PDA) for the wallet's TypeScript implementation (client doc §2) |
| `jupiter_routes_from_mainnet_snapshots` | real Jupiter v6 routes (below) |

### 9.1 Jupiter routes from mainnet (read-only snapshot)

`scripts/capture-jupiter-route.py` (stdlib Python, read-only: it sends no transaction and holds no key)
does three things:

1. It asks the Jupiter quote and swap-instructions API for a route built for the test vault's
   authority PDA. Routes are restricted to open AMMs (Whirlpool, Raydium, Meteora); proprietary market
   makers with off-chain-signed quotes are excluded.
2. It snapshots every account, the program ELFs (from ProgramData), and Jupiter's ALTs with
   `getMultipleAccounts`.
3. It writes `tests/fixtures/mainnet/jupiter-route*.txt` plus a `.manifest` with SHA-256s.

The fixtures are large (program ELFs) and git-ignored. Without them the test prints `SKIPPED`.

```bash
python3 scripts/capture-jupiter-route.py --user 74nRZS5fbDTRaDkwA5ufH1AjVthPQGVh9ngWwwmZPpsn          # 1 hop SOL→JUP
python3 scripts/capture-jupiter-route.py --user 74nRZS5fbDTRaDkwA5ufH1AjVthPQGVh9ngWwwmZPpsn \
  --out jtojTTmfjxJHLKqTi5DkxmAXzQnUfDS7sB4A3tC4w2d --amount 500000000,1000000000 --min-hops 3 \
  --max-accounts 64 --fixture tests/fixtures/mainnet/jupiter-route-3hop.txt                     # multi-hop
```

The route's own instructions (ATA creation, SOL wrap, the Jupiter swap, the wSOL close) become the
signed CPIs. The vault signs tag 3 with the wallet as executor. Both buffers are uploaded. The final
v0 transaction uses Jupiter's own ALTs. The test asserts `out ≥ minOut`, `nonce == 1`, and that the
action buffer was closed.

| route (snapshot slot) | CPIs / metas | payload | uploads | final tx | CU | out |
|---|---|---:|---|---|---:|---|
| Meteora DLMM SOL→JUP (477,903,042) | 6 / 47 (swap 29) | 1,893 B | 9 sig + 3 action | v0 801 B, 17 static + 9 ALT = 26 accounts | 485,844 | = quote, 30,562,943 |
| Whirlpool SOL→jupSOL · DLMM jupSOL→JitoSOL · Whirlpool JitoSOL→JTO (477,903,558) | 6 / 79 (swap 61) | 2,993 B | 9 sig + 4 action | v0 1,048 B, 21 static + 28 ALT = 49 accounts | 602,348 | = quote, 110,056,446,451 |

Inline `execute` would need 2,879 bytes for the 1-hop route and 4,747 bytes for the 3-hop route
(legacy), so neither can run inline. CU is with the verifiable build. "9 sig" is the test harness
(open + 8 writes of 982 B, no price instruction). The wallet sends open + 9 writes of 950 B (client doc).

**Transaction size is the next limit.** The 3-hop final transaction is 1,048 of 1,232 bytes, because
21 keys are static: the qvault accounts plus route accounts that are not in Jupiter's tables. A
per-vault wallet ALT holding `state`, `authority`, the two buffer PDAs, the vault's ATAs, and the
common programs (Token, ATA, System, wSOL mint) moves about 10 more keys into tables, roughly −300 bytes.
Requesting routes with `maxAccounts ≈ 50` keeps the account count under the 64 lock limit with margin.

## 10. Verifiable build (OtterSec)

The binary that would go to mainnet is the `solana-verify` build in the same pinned image the current
mainnet program was built with (docs/solana-program.md §6):

```bash
git clone https://github.com/vsmelov/qvault-solana && cd qvault-solana && git checkout <commit>
solana-verify build --library-name qvault \
  -b solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd
ls -l target/deploy/qvault.so && sha256sum target/deploy/qvault.so
solana-verify get-executable-hash target/deploy/qvault.so
```

Result for commit `7b4c82c` (built on the VPS, solana-verify 0.6.1, Solana v4.3.0 in the image,
2026-12-05). Any later commit with the same `programs/` and `Cargo.lock` gives the same binary:

| | value |
|---|---|
| size | **414,728 bytes** (current mainnet: 367,856) |
| file SHA-256 | `a3711e3cd350ec5610dc08ef6adf781e37397812bc36b3d445b1026258be4134` |
| executable hash (`solana-verify get-executable-hash`, which is what OtterSec and `get-program-hash` compare) | **`a92040be9afc8fb6f3edfb08c662d838561b54d34f81d67629c13caca0223950`** |

The new binary is 46,872 bytes larger than the reserved ProgramData, so the upgrade needs
`solana program extend 7cU6… 46872` first (§11, ≈ 0.238 SOL of rent, locked in ProgramData).

After the upgrade, `solana-verify get-program-hash -um 7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`
must print `a92040be…3950`. OtterSec then rebuilds from GitHub at the commit recorded in the verify PDA.
Under governance, that PDA belongs to the gov authority `EGHnz2…`, so the PDA update is itself a
governed action (`qv-gov-11-ottersec-gov.sh`, §11 step 8).

The local `cargo build-sbf` 4.5.0 binary (388,224 bytes, SBPF v3) is used only for the tests. It is
not the mainnet binary and has a different hash.

## 11. Upgrade plan (through governance; the owner runs it, later)

Nothing here was run. The program's upgrade authority is the PQ governance PDA
`EGHnz2HWxQVVtedQ79ojNcNscMhc84S1YUwPdjwWsezy`, with a 60-second delay. The steps follow
scripts/gov/RUNBOOK-governance.md "After the move". The VPS holds the scripts, and the governance key
stays where it is today.

0. **Preconditions.**
   - The branch is reviewed (ideally audited) and the release commit is pushed to
     github.com/vsmelov/qvault-solana. OtterSec rebuilds from GitHub.
   - SBPF v0 deploys are still allowed on mainnet:
     `solana feature status -um B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g` must be inactive.
     SIMD-0500 would refuse the v0 binary that this pinned image produces (see §12).
1. **Build and pin.** In `/root/qvault-gov.env`, set `GOV_COMMIT=<release commit>`, `NEW_LEN=414728`,
   `NEW_HASH=a92040be9afc8fb6f3edfb08c662d838561b54d34f81d67629c13caca0223950`, and keep
   `OLD_HASH=43fb0ade…` as the current one. Run `bash /root/qv-gov-0-build.sh` and expect
   `BUILD MATCH OK`. This builds both the governance client and the program from the clean clone.
2. **Extend** (permissionless; the deployer pays):
   `solana program extend -u "$HELIUS_RPC_URL" -k <deployer> 7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL 46872`.
   This costs ≈ 238,109,760 lamports (0.238 SOL), which stays in ProgramData. `qv-gov-2-extend.sh`
   cannot be used as-is because it requires the deployer to be the upgrade authority. Afterwards,
   `solana program show 7cU6…` must print `Data Length: 414728`.
3. **Buffer:** `solana program write-buffer /root/qvault-gov-release/target/deploy/qvault.so -k <deployer> -u "$HELIUS_RPC_URL"`.
   Buffer rent ≈ 2.108 SOL comes back at execute (spill). Check the buffer with
   `solana program dump <BUF> /tmp/b.so && cmp -n 414728 /tmp/b.so target/deploy/qvault.so`.
4. **Hand the buffer to governance:**
   `solana program set-buffer-authority <BUF> --new-buffer-authority EGHnz2HWxQVVtedQ79ojNcNscMhc84S1YUwPdjwWsezy -k <deployer>`.
5. **Propose** (PQ-signed; the program hashes the buffer and pins it):
   `qvault_gov propose-upgrade --payer <deployer.json> --gov-key <gov key> --buffer <BUF> --spill <deployer pubkey> --rpc "$HELIUS_RPC_URL" --program-id 7cU6… --cu-price <µlamports>`.
   Check the printed buffer hash and `eta`. Any mistake can be fixed with `qvault_gov cancel`, which
   returns the buffer rent to the spill.
6. **Execute** after 60 s (any fee payer):
   `qvault_gov execute-upgrade --payer <deployer.json> --rpc … --program-id 7cU6…`.
7. **Check:** `solana-verify get-program-hash -um 7cU6…` must equal `a92040be…3950`. Then run
   `bash /root/qv-gov-10-show.sh` (with the new `NEW_HASH`), which checks the authority is still
   `EGHnz2…`, the hash is `NEW_HASH`, and governance is idle.
8. **OtterSec badge:** `bash /root/qv-gov-11-ottersec-gov.sh` with the new `GOV_COMMIT`. It runs
   export-pda-tx `--uploader EGHnz2…`, propose-verify, waits the delay, runs execute-verify, then
   `remote submit-job`. Cost ≈ 13 fees.
9. **Smoke test on mainnet** with a tiny vault: a buffered System transfer of a few lamports, then a
   small Jupiter swap, both through the wallet, before announcing the feature.
10. **Wallet release** with the client changes (client doc). It must detect the program version
    (executable hash) and offer buffered mode only after step 7.

Rollback: propose an upgrade back to the old verified build (`43fb0ade…`, commit `353c436`) the same
way. The old program has no action-buffer instructions, so close every open action buffer **before**
rolling back: an action buffer left open under the old program keeps its rent locked until a later
upgrade brings `close_action_buffer` back. Action buffers never hold funds, so nothing else is at risk.

## 12. Open risks

1. **Not audited.** New parsing and CPI code on the fund-moving path.
2. **SIMD-0500 (SBPF v0 deploy disable).** The pinned verifiable image produces an SBPF v0 binary. If
   feature `B8JJXCy5…o83g` activates on mainnet before the upgrade, the upgrade is refused, and a new
   verifiable build pipeline (newer image, SBPF v1+) is needed, with a new hash and new CU
   measurements.
3. **Binary growth.** +46,872 bytes need `extend` (0.238 SOL, locked while the program exists).
   `gov_propose_upgrade` hashes the whole buffer. With a 380,168-byte buffer it measured 599,667 CU
   (verify 394,347; `happy_path_upgrade_new_code_takes_effect`, run on the new program). SHA-256 costs
   about 0.5 CU per byte, so the 414,728-byte buffer adds roughly 17k CU, for about 0.62M at most. That
   is well under 1.4M, and the propose runs on the *current* mainnet program anyway.
4. **Executor binding is classical** (§7.2). It is not weaker than inline, but it is not PQ.
5. **Transaction size for big routes.** The 3-hop route's final transaction is 1,048 of 1,232 bytes.
   Routes with more hops or more static keys need a wallet ALT and `maxAccounts` limits.
6. **CPI depth.** qvault adds one level. Router → AMM → Token-2022 with a transfer hook can exceed the
   runtime's depth limit. Such routes fail cleanly (nothing moves) but cannot run through the vault.
7. **CU variance.** SLH-DSA verify varies 0.36M–0.42M per digest. The wallet must budget for the
   upper end (§6.1). If a final transaction still runs out of CU, nothing happens (the nonce does not
   move), and the same signature and buffers can be resent with a higher limit before `deadline`:
   the CU limit is not part of the signed digest.
8. **Mock build and governance tests.** `--features mock-verify` breaks the governance suite, because
   the gov harness always loads the real `qvault.so`. This was already the case before this branch.
   The vault and buffered suites pass under mock.
