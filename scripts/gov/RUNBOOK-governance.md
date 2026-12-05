# qvault governance: MAINNET runbook (owner-run)

This hands the mainnet program's upgrade authority from the Ed25519 deployer key to a PDA that only a **SLH-DSA governance signature plus a public delay** can use (`docs/SPEC-qvault-solana-v1.md` §6). **The owner runs every step.** Each step is one WSL script:

```text
wsl -d Ubuntu-22.04 --exec bash /root/qv-gov-<N>-<name>.sh          # DRY_RUN=1 in front = read-only pre-flight
```

Do not start a step before the previous step's check printed OK. Research prototype, **not audited**. Step 9 cannot be undone with the old key.

## Fixed values (2026-12-05)

| | |
|---|---|
| program id | `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL` |
| on mainnet now | executable hash `5cd7f6ca…b266b8` (OtterSec-verified), ProgramData 207,312 bytes, authority `2Pc3bvuc…hNgw` (Ed25519 deployer) |
| new build | **367,856 bytes, executable hash `43fb0ade9fbca4e0c2581a75f0debee3e6def0bdc35720b80de596093b32cdc6`** (file SHA-256 `049cdf1a…a9b3c0`), `solana-verify build` 0.6.1 with `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (the mainnet image), commit `353c436` of `feat/pq-upgrade-gov` (any later commit with the same `programs/` builds the same) |
| governance state PDA | `CT8Dze5qfHdWBJLUEPf3hWVWnk2SsiKVHWVhn54dqT4H` (`["qvault-gov"]`) |
| governance authority PDA | **`EGHnz2HWxQVVtedQ79ojNcNscMhc84S1YUwPdjwWsezy`** (`["qvault-gov-auth"]`): the future upgrade authority |
| OtterSec verify PDA under governance | `CsosXZZ83ajKFkbDZ1nchUQ4E7gADQxugicbJmfyQJWh` (`["otter_verify", gov authority, program]`) |
| delay | 60 s (prototype; production target 180 days) |
| rent | 5,080 lamports per byte (`solana rent -um`, 2026-12-05) |
| extension | **160,544 bytes = 367,856 − 207,312, rent 815,563,520 lamports = 0.8156 SOL** |
| tools (WSL) | Agave CLI, `solana-verify` 0.6.1, Docker, `/root/qvault.env`, Helius RPC in `secrets/helius.env`, CU price 200,000 micro-lamports |

**Deadline risk: SIMD-0500.** The pinned image builds SBPF v0 (like the deployed binary). Feature `B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g` ("disable SBPF v0/v1/v2 deployment") is **active on devnet** (epoch 1224) and **inactive on mainnet** today. Once it activates on mainnet, steps 3-4 fail and the build must be redone with an image that emits SBPF v3 (new hash). Check before step 3: `solana feature status -um B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g` must say `inactive`.

**Balance needed:** at least **2.8 SOL** on the deployer at step 2 (0.82 kept as rent, 1.87 buffer rent returned at step 4, 0.04 signature-buffer rent returned at step 8, fees).

## Setup (once)

1. Push `feat/pq-upgrade-gov` to `github.com/vsmelov/qvault-solana` (OtterSec rebuilds from GitHub).
2. Copy `scripts/gov/mainnet/qv-gov-*.sh` to `/root/` and `qvault-gov.env.example` to `/root/qvault-gov.env`; set `GOV_COMMIT` to the pushed commit. The other values are already filled in. `/root/qvault.env` (from the first deployment) stays as it is.
3. `bash /root/qv-gov-0-build.sh` (no SOL): clones `GOV_COMMIT` from GitHub, builds the client `qvault_gov` (host build, 3 jobs, `--locked`) and the program in the pinned Docker image. **Check:** `BUILD MATCH OK` (367,856 bytes, hash `43fb0ade…`). It also checks that the client derives `GOV_AUTH`.

## Steps

| # | script | what | costs | check |
|---|---|---|---|---|
| 1 | `qv-gov-1-withdraw.sh` | **optional, owner decides.** SLH-DSA-signed `withdraw-all` of the demo vault (0.009 SOL) to `RECIPIENT` with the old program (it cannot pay the fee payer itself), then `RECIPIENT` → deployer | 2 fees (< 0.0003 SOL) | vault authority PDA `3SFPXoAG…YtYT9f` shows 0 SOL; deployer up by ~0.009 |
| 2 | `qv-gov-2-extend.sh` | `solana program extend 7cU6… 160544` | **0.8156 SOL** rent (kept in ProgramData) + 1 fee; the script prints the exact figure from the current rent before sending | `reserved now : 367856 bytes` |
| 3 | `qv-gov-3-buffer.sh` | closes leftover buffers, `solana program write-buffer` of the verified `.so`, dumps the buffer back and compares | **1.8695 SOL** buffer rent (returned in step 4) + ~370 write fees (≈ 0.002–0.02 SOL) | `BUFFER … HOLDS THE VERIFIED BUILD`; address in `/root/qvault-gov-buffer.txt` |
| 4 | `qv-gov-4-upgrade.sh` | `solana program upgrade <buffer> 7cU6… --upgrade-authority <deployer>` (Ed25519, last time) | 1 fee; +1.8695 SOL back | then step 5 |
| 5 | `qv-gov-5-check.sh` | read-only: `solana program show`, on-chain hash, `qvault_gov status` | free | `HASH MATCH OK`; `governance : not initialised` |
| 6 | `qv-gov-6-reverify.sh` | OtterSec re-verify **while the deployer is still the authority**: `verify-from-repo --skip-build -b <image> --commit-hash GOV_COMMIT`, then `remote submit-job --uploader <deployer>` | 1 fee (+ a few lamports if the PDA grows) | `VERIFIED OK`, or later `curl -s https://verify.osec.io/status/7cU6…` shows `is_verified: true`, `on_chain_hash: 43fb0ade…` |
| 7 | `qv-gov-7-keygen.sh` | governance SLH-DSA key from a **new** 32-byte OS-RNG seed into `secrets/qvault-gov-key-mainnet.json`; nothing secret is printed (keygen output discarded; only `qvault_gov pubkey` runs); refuses to overwrite | free | prints `gov pk (32 B) : 0x…`; write it down; back the file up offline twice. **Losing it freezes the program** |
| 8 | `qv-gov-8-init.sh` | `qvault_gov init`: proof-of-possession signature (9 write txs), `gov_init` by the deployer (the only account allowed), signature buffer closed | 0.00195 SOL state rent (kept) + ~11 fees; 0.04 SOL buffer rent returned | `governance pk : 0x<your pk>`, `nonce : 1`, `pending action : none` |
| 9 | `qv-gov-9-move-authority.sh` | checks the on-chain gov pk = key file's pk, nothing pending, PDA = `EGHnz2…ezy`; asks you to type `MOVE`; `solana program set-upgrade-authority 7cU6… --new-upgrade-authority EGHnz2… --skip-new-upgrade-authority-signer-check` | 1 fee | then step 10 |
| 10 | `qv-gov-10-show.sh` | read-only: `solana program show`, hash, `qvault_gov status`, OtterSec status | free | `AUTHORITY = GOVERNANCE PDA OK`, `HASH MATCH OK`, `upgrade authority : EGHnz2… (governance PDA)` |

After step 9 the deployer key can no longer upgrade, close or re-authorise the program (rehearsed: all three are refused). It remains a plain fee payer.

### After the move

- **OtterSec badge.** verify.osec.io looks up the PDA of the *current* upgrade authority. After step 9 that is `EGHnz2…`, whose PDA does not exist yet, so the badge needs one governed write: `qv-gov-11-ottersec-gov.sh` (sends 0.01 SOL to `EGHnz2…` for the PDA rent, `export-pda-tx --uploader EGHnz2…`, `propose-verify`, waits 60 s, `execute-verify`, `remote submit-job --uploader EGHnz2…`; ≈ 0.01 SOL + 13 fees). Repeat it after every governed upgrade. Design and the exact instruction: SPEC §6.13.
- **Governed upgrade** (also a good mainnet smoke test with the same binary, ≈ 1.87 SOL buffer rent that comes back): `solana program write-buffer <so>`; `solana program set-buffer-authority <buf> --new-buffer-authority EGHnz2…`; `qvault_gov propose-upgrade --buffer <buf> --spill <deployer>`; after 60 s `qvault_gov execute-upgrade` (any fee payer). If the new binary is larger than 367,856 bytes, `solana program extend` first (still permissionless; at least 10 KiB per call).
- **Cancel** (any time, PQ-signed): `qvault_gov cancel`. Cancelling an upgrade closes the proposed buffer and returns its rent to the recorded spill. A buffer handed to `EGHnz2…` by mistake is recovered by proposing it and cancelling.
- **Close** (`propose-close` / `execute-close`) locks every vault's funds forever; read SPEC §6.8 first.

## Part A. Rehearsal that was run (2026-12-05)

Devnet was not usable: the faucet answered every airdrop from the VPS with "rate limit reached", and the program id `7cU6…` is compiled into the binary, so a devnet deployment would need the real program keypair (it never leaves the laptop). Devnet has SIMD-0500 active as well, so it would refuse the v0 build. The rehearsal therefore ran on a **`solana-test-validator` 4.4.2 with the mainnet feature set** (`--clone-feature-set`), the **byte-exact mainnet binary** (`solana program dump -um`) at the real program id with ProgramData of 207,312 bytes and a throwaway Ed25519 authority, and the **OtterSec program cloned from mainnet**:

```bash
solana-test-validator --reset --upgradeable-program 7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL qvault_mainnet.so <throwaway pubkey> \
  --url https://api.mainnet-beta.solana.com --clone-upgradeable-program verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC --clone-feature-set
RPC=http://127.0.0.1:8899 PROGRAM_ID=7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL AUTH_KP=<throwaway> GOV_KEY=<throwaway gov key> \
  NEW_SO=<verifiable build> GOV_BIN=<qvault_gov> VERIFY_COMMIT=02fa0ca2127e66aa34e29a9a90b7683086570c40 bash scripts/gov/rehearsal-full.sh
```

`rehearsal-full.sh` runs: extend → write buffer → Ed25519 upgrade → hash check → `gov_init` → authority to the PDA → old key refused for upgrade, set-authority and close → governed no-op upgrade with the 60 s delay → cancel returns a proposed buffer's rent → OtterSec PDA written by governance (`export-pda-tx --uploader <gov authority>`, propose, delay, execute, read back with `solana-verify get-program-pda`). Result: `REHEARSAL DONE` (local validator, so the signatures exist only in that ledger):

| step | result |
|---|---|
| extend 160,544 bytes | ProgramData 207,312 → 367,856 bytes |
| Ed25519 upgrade | `3cpQf8Kr…1SyDHi`; on-chain hash `43fb0ade…32cdc6` = the verifiable build |
| `gov_init` | `2Mv2yevu…Z6x5mau` (after 9 signature writes); nonce 1 |
| authority → `EGHnz2…ezy` | `solana program show`: `Authority: EGHnz2HWxQVVtedQ79ojNcNscMhc84S1YUwPdjwWsezy` |
| old key | upgrade "Incorrect authority"; set-upgrade-authority and close refused |
| governed no-op upgrade | propose `RXorLYna…uV8B7`, execute before `eta` refused, execute `3TK1HQoT…CjKXjEHd` after 60 s; hash unchanged; buffer rent back |
| cancel of a proposed upgrade | propose `3nMXAjzy…NTr1iUT`, cancel `qnhteVKE…SUHv34k`: buffer closed, its rent back to the spill |
| OtterSec PDA | export-pda-tx (277-byte `initialize`), propose-verify `rqPTKWVE…qSSm6D6` (code hash `b501789b…`), execute-verify `27Xbg9AB…PumwCL5` after 60 s; `solana-verify get-program-pda --signer EGHnz2…` reads it back (`Signer: EGHnz2…`, commit, args with the pinned image) |

## If something fails

| symptom | cause / fix |
|---|---|
| `Detected sbpf_version required by the executable which are not enabled` at step 4 | SIMD-0500 is now active on mainnet: rebuild with an SBPF v3 image (new hash), redo steps 0-5 |
| upgrade fails with "account data too small" | step 2 skipped, or a larger binary: `solana program extend` (anyone can pay) |
| `BadSignature` (0x1772) in `init` | the key file's pk is not the one being registered; use the same `GOV_KEY` |
| `NotUpgradeAuthority` (0x1780) | `gov_init` is not signed by the current upgrade authority |
| `AuthorityNotGovernance` (0x1781) | a proposal before step 9 |
| `TimelockActive` (0x1787) | execute before `eta`; the client prints how many seconds remain |
| `VerifyCodeMismatch` (0x178c) | OtterSec redeployed its verify program; `cancel`, inspect, re-propose |
| first transactions after an upgrade: "Program is not deployed" | the new code becomes visible one slot later; retry after a few seconds |
| a write-buffer run died half-way | the next `qv-gov-3-buffer.sh` closes leftover buffers first (rent back) |
