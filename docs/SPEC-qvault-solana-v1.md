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
