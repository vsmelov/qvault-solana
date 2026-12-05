# Execute from a buffer: wallet client spec

For the Q Wallet TypeScript client (`vsmelov/q-wallet`, `core/src`). Program side:
[EXEC-FROM-BUFFER.md](EXEC-FROM-BUFFER.md). This is a spec only. No wallet code was changed on this
branch.

References are to the wallet at `dbf769c` (Q Wallet 0.3.4): `solana.ts` (builders, digest),
`solana-exec.ts` (`compileExecuteTx`, `buildExecuteBundleV0`, `sendExecuteBundleV0`,
`uploadSignatureOnly`, `runVaultAction`), `solana-rewrite.ts` (`rewriteDappTx`, `fits`,
`executeUnitLimit`), and `extension/src/solana-dapp/handler.ts`.

## 1. What changes, in one paragraph

Today an action is one of two shapes. It runs inline when the `execute` transaction fits in 1,232
bytes; otherwise the wallet throws `TxTooLargeError` (or hoists ATA creations first). With the new
program the wallet gets a third shape, **buffered**. The action bytes (`borshCpiInstructions(ixs)`)
are uploaded to an action buffer PDA, the vault key signs a **tag-3** digest that also names the
executor (the wallet's fee payer), and the final transaction is a small v0 transaction:
`execute_from_buffer` + `close_action_buffer`, whose CPI accounts come from the dapp's ALTs and a
wallet ALT. The approval screen, the analysis, the decoder, and the nonce handling stay the same. The
mode must be chosen **before** the SLH-DSA signature, because the digest differs.

## 2. New builders (`solana.ts`)

```ts
export const TAG_EXECUTE_FROM_BUFFER = 3;
export const ACTION_BUFFER_SEED = "qvault-act";
export const ACTION_HEADER = 44, ACTION_PAYLOAD_OFFSET = 52, MAX_ACTION_PAYLOAD = 10_188;
export const ACTION_FIRST_CHUNK = 877, ACTION_CHUNK = 960;   // measured with limit + price ixs in every tx

findActionBuffer(programId, state, writer)  // PDA ["qvault-act", state, writer]

// sha256("global:<name>")[..8]
openActionBufferIx(programId, writer, state, buffer, payloadLen)
  // data a1030b92c2d7886f ‖ u32 LE payloadLen; accounts [writer (S,W), state, buffer (W), System]
writeActionBufferIx(programId, writer, buffer, offset, chunk)
  // data 02e52243d3b88e37 ‖ u32 LE offset ‖ u32 LE chunk.length ‖ chunk; accounts [writer (S), buffer (W)]
closeActionBufferIx(programId, writer, buffer)
  // data 75081aaf48738d57; accounts [writer (S,W), buffer (W)]
executeFromBufferIx(programId, state, authority, sigBuffer, actionBuffer, executor, deadline, ixs)
  // data df6e4d549df65c84 ‖ i64 LE deadline
  // accounts [state (W), authority, sigBuffer, actionBuffer, executor (S)] ++ the same remaining accounts
  //          as executeIx (program id, then each meta; authority never an outer signer)

executeFromBufferDigest(programId, state, nonce, deadline, executor, payload) =
  signedDigest(programId, state, TAG_EXECUTE_FROM_BUFFER, nonce, deadline, sha256(concat(addr2bytes(executor), payload)))
```

`payload` must be exactly `borshCpiInstructions(ixs)`, the same bytes that get uploaded. Never
re-encode between hashing and uploading.

**Test vector** (pinned by the program test `digest_test_vector`; the wallet should add the same
test). Program id `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL`, state = 32 × `0x11`,
executor = 32 × `0x22`, nonce 5, deadline 1,800,000,000. One instruction: program id 32 × `0x00`;
metas (32 × `0x44`, signer, writable) and (32 × `0x55`, not signer, writable); data
`02000000 40420f0000000000` (System transfer of 1,000,000).

```text
payload (124 B)  0100000000000000000000000000000000000000000000000000000000000000000000000200000044444444444444444444444444444444444444444444444444444444444444440101555555555555555555555555555555555555555555555555555555555555555500010c0000000200000040420f0000000000
action_hash      bc8a1fdfce4328cc6be36eef1fe6138dc79f3c59859663cc4e096792b8211561   sha256(executor ‖ payload)
digest (tag 3)   a4cfc96f114339128caf03687d4bdc7865cc09e24dd5455ee476b291706d1e45
digest (tag 1)   76c03618ae7e1b5cca1772eee405eecb5538a06f1f2ee9dc0a16006daaadf276   executeDigest of the same ixs: must differ
action buffer    FJ9o4k8pmSLPpqfrKT1nUcxTzbT2sqBRqpTtojcezJTL (bump 254)            PDA for (state, executor as writer)
```

Errors to map for the UI (custom program error codes): 6032 `ActionLengthInvalid`,
6033 `ActionBufferIncomplete`, 6034 `ActionBufferOverflow`, 6035 `ActionBufferGap`,
6036 `ActionBufferVersion`, 6037 `ActionPayloadMalformed`, 6038 `ActionBufferModified`.

## 3. Choosing the mode (`runVaultAction`)

```ts
interface RunActionOpts { …; mode?: "auto" | "inline" | "buffered" }   // default "auto"
```

1. `payload = borshCpiInstructions(o.ixs)`.
2. `auto`: try `compileExecuteTx(...)` exactly as today (legacy, else v0 with `o.tables`). If it fits,
   use **inline**: nothing changes, same digest, same 11-transaction bundle. Otherwise use
   **buffered**, if the program supports it (§9). If it does not, throw `TxTooLargeError` as today.
3. Buffered pre-checks, which fail before signing with a clear message:
   - `payload.length ≤ 10,188`;
   - `Σ(1 + accounts.length) ≤ 250` (the outer instruction's 255-account limit);
   - the final transaction compiles to ≤ 1,232 bytes with ≤ 64 distinct accounts
     (`compileExecuteFromBufferTx`, §5). Compile it with a placeholder blockhash, exactly like `fits()`.
4. Sign:
   `o.signDigest(executeFromBufferDigest(programId, state, st.nonce, deadline, feePayer, payload))`.
   The executor is the fee payer, the same key that writes both buffers and signs every transaction.
5. Run the buffered bundle (§4).

Deadline: keep 600 s for transfers. For swaps, use about 120 s. The route's `minOut` protects the
price, and a short deadline limits how long a signed-but-unsent route stays usable. It is usable only
by our fee payer, but there is no reason to keep it alive.

## 4. The buffered bundle (`sendExecuteFromBufferBundle`)

Steps, all signed by the fee payer only:

| # | transaction | CU limit | notes |
|---|---|---:|---|
| S0 | `open_buffer` (signature) | 20,000 | skipped if the sig buffer exists (same as today) |
| S1–S9 | `write_buffer` × 9 (950 B) | 10,000 each | parallel after S0 confirms (same as today) |
| A0 | `open_action_buffer(P)` + `write_action_buffer(0, payload[0..877])` | 40,000 | |
| A1…Ak | `write_action_buffer(off, ≤ 960 B)` | 10,000 each | **in order**: writes must be contiguous (`offset ≤ written`) |
| F | budget + `execute_from_buffer` + `close_action_buffer` (+ `close_buffer` if `closeBuffer`) | §6 | v0 with ALTs, sent last |

`k = ceil(max(0, P − 877) / 960)`. The S-chain and the A-chain touch different accounts, so they can
run **in parallel**. Within the A-chain, send `A(i+1)` only after `A(i)` is processed. Out-of-order
writes fail with `ActionBufferGap` (6035), harmlessly; the resume loop just resends them. Wall time is
about `max(S0 + one parallel round, 1 + k sequential rounds) + F`.

**Resume** (extend the `sendExecuteBundleV0` loop):

- Nonce check as today. If `st.nonce > nonce` after F might have been sent, the action is done.
- Read the action buffer at `findActionBuffer(state, feePayer)`:
  - missing: start at A0;
  - `writer ≠ feePayer`: impossible for a PDA derived from `feePayer`, but treat it as an error;
  - `payload_len ≠ P`, or `version ≠ 1`: a leftover from another action. Send `close_action_buffer`
    in its own transaction, then A0. Do not combine close and open of the same PDA in one
    transaction; that case is not tested;
  - `payload_len == P`: skip every chunk whose bytes already match in `[0, written)`, and resume at the
    first mismatch or at `written`.
- F is sendable once `written == P` and the sig buffer is complete.
- After success, the action buffer is already closed by F. Nothing is left except the sig buffer,
  which is kept or closed by the existing `closeBuffer` option.

Leftovers: on wallet start or before any action, if an action buffer exists for this fee payer and no
action is in progress, close it to recover the rent (one transaction, about 0.01 SOL back).

The handler's `serial()` already ensures one action at a time per wallet. That matters here too:
there is one action buffer per (vault, fee payer).

## 5. The final transaction (`compileExecuteFromBufferTx`)

```ts
ixs = [ setComputeUnitLimit(cu), setComputeUnitPrice(p)?,
        executeFromBufferIx(programId, state, authority, sigBuffer, actionBuffer, feePayer, deadline, o.ixs),
        closeActionBufferIx(programId, feePayer, actionBuffer),
        ...(closeBuffer ? [closeBufferIx(programId, feePayer, sigBuffer)] : []) ]
v0, payer = feePayer, tables = [...dappTables, walletTable]
```

- **ALTs.** Pass through the dapp's own lookup tables. `rewriteDappTx` already resolves them with
  `loadTable`, so `Rewrite` should also return them as `tables`. Add the wallet's own per-vault table
  (§7). The compiler puts every non-signer, non-invoked account that appears in a table into the
  lookups. Only ComputeBudget, qvault, and the fee payer must be static.
- **Size.** Measured: 801 B for a 1-hop Jupiter route (26 accounts) and 1,048 B for a 3-hop route
  (49 accounts) with Jupiter's tables only. The wallet table saves about 300 B more.
- `executor` = `feePayer`, which signs anyway, so it costs no extra key or signature.

## 6. Compute budget and fees

**CU limit of F.** Verify is 0.36M–0.42M depending on the digest; qvault plus the setup CPIs add up to
~0.1M; then the route itself:

```ts
export function executeFromBufferUnitLimit(requested?: number): number {
  return Math.min(MAX_TX_CU, Math.max(700_000, 450_000 + 120_000 + (requested ?? 200_000)));
}
```

Measured totals (verifiable build): 390,959 for a buffered SOL transfer, 485,844 for Jupiter 1-hop
(router 40,656), 602,348 for Jupiter 3-hop (router 114,809). Today's
`executeUnitLimit = max(600k, 436k + requested)` is too tight for routes, because the verify share
alone can reach 0.41M. If F fails for CU, nothing moves and the nonce does not change. Resend F with a
higher limit. The signature stays valid because the CU limit is not signed.

**Priority.** Use `matchPriorityMicroLamports` for F as today. Uploads can use the same price or a
lower one; they are not time-critical, apart from the blockhash.

**Transaction count per action:**

| action | inline today | buffered |
|---|---:|---:|
| fits inline (e.g. SOL/SPL transfer) | 11 (S0 + 9 + F) | not used |
| Jupiter 1-hop, 1,893 B payload | does not fit (2,879 B) | 11 + 3 = **14** |
| Jupiter 3-hop, 2,993 B payload | does not fit (4,747 B) | 11 + 4 = **15** |
| 4,000 B payload | does not fit | 11 + 5 = 16 |
| 10,188 B payload (maximum) | does not fit | 11 + 11 = 22 |

Subtract 1 if the sig buffer already exists. Add 1 for `closeBuffer` if it is not folded into F.
Add 1 for a hoisted-ATA prelude, if any.

**Fees** (5,000 lamports per signature, one signature per transaction; priority = CU limit × price):

| | Jupiter 1-hop (14 tx) | Jupiter 3-hop (15 tx) |
|---|---:|---:|
| base fees | 70,000 lamports | 75,000 lamports |
| priority at 10,000 µlamports/CU (CU limits: 20k + 9×10k + 40k + k×10k + 700k) | 8,700 | 8,800 |
| priority at 100,000 µlamports/CU | 87,000 | 88,000 |
| **total, non-refundable** | **≈ 0.00008–0.00016 SOL** | **≈ 0.00008–0.00016 SOL** |
| sig buffer rent (7,900 B), refundable, kept between actions | 40,782,240 | 40,782,240 |
| action buffer rent, refunded in F | 10,530,840 | 16,118,840 |

The fee payer therefore needs about 0.06 SOL of float for the rents. It is returned (the action buffer
at once, the sig buffer whenever the wallet closes it). The actual cost per swap is about 14–15 base
fees plus priority. A plain Jupiter swap from an Ed25519 wallet costs one base fee plus priority.

## 7. Wallet lookup table (per vault, optional but recommended)

Create it once per vault, with the fee payer as authority. Contents: `state`, `authority`, sig buffer
PDA, action buffer PDA, the vault's ATAs for SOL (wSOL), USDC, USDT, JUP and other held mints, Token,
Token-2022, the ATA program, the System program, and the wSOL mint. Rent is about
`(56 + 32·n + 128) × 5,080` lamports, refundable after deactivate and close. Extend the table when a new
token account appears. A table is usable from the slot after its last extension, so do not extend it
in the same flow that needs it.

Creating the table is a new persistent account. Ask the user once, in settings ("Large transactions:
create a lookup table, refundable ≈ 0.01 SOL").

## 8. Dapp flow (`rewriteDappTx`, `handler.ts`)

- `rewriteDappTx` keeps its checks (fee payer = authority, no extra signers, no qvault CPI, no
  ComputeBudget in the body). Change the `"auto"` strategy:
  1. vault-paid ATAs: if `fits`, use inline;
  2. hoisted ATAs: if `fits`, use inline (today's fallback);
  3. otherwise, if the program supports buffered mode, set `out.mode = "buffered"` with the
     **un-hoisted** instructions. Buffered mode does not need hoisting, and keeping the ATAs
     vault-paid avoids the prelude transaction;
  4. otherwise, throw `RewriteError("too-large")` with the §3 numbers (payload, metas, final size).
- Return the dapp's resolved tables in `Rewrite.tables`, and `computeUnits` from
  `executeFromBufferUnitLimit` for buffered mode.
- The approval screen shows the same analysis (it is computed from `ixs`, not from the transport).
  Add "N transactions, about X SOL in fees, Y SOL rent returned after the action".
- `run(rw, {uploadOnly})` passes `rw.mode` and `rw.tables` through to `runVaultAction`.

**`uploadOnly` (`solana:signTransaction`)**: the dapp broadcasts F. Today `uploadSignatureOnly` signs
the uploads and F in one signer call with one blockhash. With 14–15 transactions, F could then expire
before the dapp sends it. In buffered mode:

1. run S and A to completion (resumable as in §4);
2. only then fetch a fresh blockhash, sign F (with `close_action_buffer` inside), and return its wire.

If the dapp never broadcasts F, the action buffer stays open. Close it on the next action (§4
leftovers). The signature expires at `deadline`.

**Jupiter specifics** (when the wallet builds the swap itself rather than through a dapp): request
`swap-instructions` with `userPublicKey = authority`, `wrapAndUnwrapSol = true`,
`dynamicComputeUnitLimit = false`, `maxAccounts ≈ 50`, and the route's ALTs from
`addressLookupTableAddresses`. Exclude market makers whose quotes are signed for a fee payer that must
co-sign: the vault cannot provide extra signers, and `rewriteDappTx` already refuses them. Quotes go
stale in seconds while SLH-DSA signing takes 2.5–4 s and the upload a few more. Use the route's slippage
for `minOut`, and on a slippage failure in F re-quote and re-sign. The old signature for the same nonce
expires at its deadline and is usable only by this fee payer.

## 9. Feature detection

The new instructions exist only after the governed upgrade. Old program: an unknown discriminator gives
Anchor `InstructionFallbackNotFound` (101). Free and reliable check, cached per session: simulate
`close_action_buffer` with the fee payer and its (non-existent) action buffer PDA.

- old program: error 101 → inline only;
- new program: any other error (an Anchor account error for the missing buffer, expected 3012
  `AccountNotInitialized`) → buffered is available.

Alternatively, compare `solana-verify get-program-hash` with the release hash
(`a92040be…3950`), but the simulation also covers later upgrades.

## 10. Tests the wallet should add

- The test vector of §2 (digest, payload bytes, PDA).
- Mode choice: inline when it fits; buffered when it does not; `TxTooLargeError` when the program is
  old.
- Resume: crash after A0, after A2, after F was sent (nonce moved), with a leftover buffer of a
  different length.
- An out-of-order action write is retried, not fatal.
- `uploadOnly` signs F after the uploads, with a fresh blockhash.
- Against `solana-test-validator` with the new `.so` and a Jupiter-like v0 transaction with ALTs: the
  program side of this is already covered by `tests/tests/jupiter_route.rs` (LiteSVM, mainnet
  snapshot).
