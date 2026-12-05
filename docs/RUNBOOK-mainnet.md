# qvault on mainnet: runbook

This runbook deploys `programs/qvault` to Solana mainnet as a **verified build** and then runs the demo (`scripts/demo-mainnet`, results in `docs/DEMO-mainnet.md`).

> Research prototype, **not audited**. The demo moves 0.01 SOL. Do not put real funds into a qvault.

The person who owns the deployer key runs every command that moves SOL. Run the steps in order. Do not start a step until the previous step's check passes.

## Fixed values

| | |
|---|---|
| program id | `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL` (`declare_id!` in `programs/qvault/src/lib.rs`, `Anchor.toml`) |
| `qvault.so` size | 207,312 bytes (`--max-len 207312`, no spare room) |
| expected executable hash | `5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8` (first deployment, commit `f27bf86`; the fixed build is in §6) |
| build image | `solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` (Solana 4.3.0, chosen by `[workspace.metadata.cli]` in `Cargo.toml`) |
| tools | Agave CLI 4.4.2, `solana-verify` 0.6.1, Docker Engine, all inside WSL `Ubuntu-22.04` |
| priority fee | 10,000 micro-lamports per CU everywhere (`solana-verify` defaults to 100,000) |
| RPC | `-um` (`https://api.mainnet-beta.solana.com`) |

## 0. One-time setup: `~/qvault.env` in WSL

Every command below starts with `source ~/qvault.env`. The file stays outside the repository, because it holds local paths. Template:

```bash
# ~/qvault.env  (WSL, not committed)
export PATH=$HOME/.local/share/solana/install/active_release/bin:$HOME/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export SECRETS=/mnt/c/<path-to>/secrets             # folder with the keypair files
export QV=/mnt/c/<path-to>/quantum-lab/solana        # this repository
export DEPLOYER=$SECRETS/<deployer-keypair>.json      # pays, and becomes the upgrade authority
export PROGRAM_KP=$SECRETS/<qvault-program-id-keypair>.json
export VAULT_KEY=$SECRETS/<vault-slhdsa-key>.json
export PROGRAM_ID=7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL
export HASH=5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8
export COMMIT=<commit of vsmelov/qvault-solana that holds the program sources>
export SO=$HOME/qvault-release/target/deploy/qvault.so   # verifiable build of $COMMIT
export DEMO=$HOME/qvault-demo-target/release/demo_mainnet
```

All commands are PowerShell lines. Each one runs a single `bash -lc '…'` in WSL. The single quotes keep PowerShell from expanding `$VAR`.

## 1. Pre-flight (free, read-only)

The commit must already be pushed to `https://github.com/vsmelov/qvault-solana`. Step 3 clones it from there, and so does OtterSec in step 4.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && git ls-remote https://github.com/vsmelov/qvault-solana | grep $COMMIT'
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana-keygen pubkey $PROGRAM_KP && solana address -k $DEPLOYER && solana balance -um -k $DEPLOYER'
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana account -um $PROGRAM_ID; stat -c %s $SO; solana-verify get-executable-hash $SO; echo expected $HASH'
```

Expected output:
- `git ls-remote` prints the commit;
- the program keypair's pubkey is `$PROGRAM_ID`;
- `solana account` reports `AccountNotFound`;
- the size is `207312`;
- the executable hash equals `$HASH`.

If any of these fails, stop.

Building `$SO` yourself is optional; it takes about 3 minutes and needs about 5 GB of disk for the image. Build from a clean clone of `$COMMIT`. In another WSL shell, limit the container to 3 CPUs and 3 GB RAM with `docker update --cpus 3 --memory 3g --memory-swap 4g <container>` once it starts:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && rm -rf ~/qvault-release && git clone -q https://github.com/vsmelov/qvault-solana ~/qvault-release && cd ~/qvault-release && git checkout -q $COMMIT && solana-verify build --library-name qvault && solana-verify get-executable-hash target/deploy/qvault.so'
```

## 2. Deploy (moves SOL)

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana program deploy -um --use-rpc -k $DEPLOYER --program-id $PROGRAM_KP --max-len 207312 --with-compute-unit-price 10000 --max-sign-attempts 50 $SO'
```

What happens:
1. The CLI creates a buffer account. Its rent of **1.05398 SOL** is temporary.
2. It writes the `.so` in about 210 transactions.
3. `DeployWithMaxDataLen` creates the programdata account (rent **1.05402 SOL**, held while the program exists) and the program account (**0.00083 SOL**). The buffer's lamports come back to the deployer.
4. Fees are about 210 × 5,000 lamports plus a small priority fee, so ≤ 0.0015 SOL.

The upgrade authority is the deployer. It stays upgradeable for now, because review fixes are still expected. It is made immutable later with `solana program set-upgrade-authority -um -k $DEPLOYER $PROGRAM_ID --final`; after that, the programdata rent can no longer be recovered.

**Check (free):**

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana program show -um $PROGRAM_ID && solana-verify -um get-program-hash $PROGRAM_ID && echo expected $HASH && solana balance -um -k $DEPLOYER'
```

`get-program-hash` must print `$HASH`. If it does not, stop, and do not run step 4.

**If the deploy fails midway:**
- Do not start a second deploy with a new buffer.
- List the leftover buffer and close it; this refunds its 1.054 SOL:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana program show -um --buffers -k $DEPLOYER'
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana program close -um -k $DEPLOYER --buffers'
```

Then repeat step 2.

The CLI prints a 12-word seed phrase for the buffer keypair on failure. It is only needed to resume into the same buffer (`--buffer`). Do not paste it anywhere.

## 3. Upload the verification PDA (moves SOL)

This writes OtterSec's verify PDA. The PDA holds the repo URL, `$COMMIT` and the build arguments, and is signed by the upgrade authority.

`--skip-build` skips a second local Docker build: step 2 already compared the on-chain hash. OtterSec rebuilds the program from the repository in step 4.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana-verify -um --compute-unit-price 10000 verify-from-repo --skip-build -k $DEPLOYER --program-id $PROGRAM_ID --library-name qvault --commit-hash $COMMIT https://github.com/vsmelov/qvault-solana'
```

The tool shows the PDA contents and asks for confirmation; answer `y`. The cost is the PDA rent, about 0.002–0.004 SOL, plus the fee. `solana-verify close` refunds it later.

## 4. Remote verification (free, HTTP only)

`solana-verify` 0.6.1 removed `verify-from-repo --remote`. The remote job is now queued separately:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana-verify -um remote submit-job --program-id $PROGRAM_ID --uploader $(solana address -k $DEPLOYER)'
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && solana-verify -um remote get-status --program-id $PROGRAM_ID; curl -s https://verify.osec.io/status/$PROGRAM_ID; echo'
```

The job rebuilds the program in the same image and takes a few minutes. Done means:
- `is_verified` is `true`;
- `on_chain_hash` equals `executable_hash`, which equals `$HASH`;
- `commit` equals `$COMMIT`.

The program then shows as verified on https://verify.osec.io/status/7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL and on Solscan / Solana Explorer.

## 5. Demo

Build the client once. This is a host build, limited to 3 jobs:

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && cd $QV/scripts/demo-mainnet && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=$HOME/qvault-demo-target cargo build --release && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=$HOME/qvault-demo-target cargo test --release'
```

**Gate (free).** `check` sends nothing. It passes only if:
- the on-chain executable hash equals `$HASH`;
- verify.osec.io reports `is_verified: true`;
- verify.osec.io's `on_chain_hash` also equals `$HASH`.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && $DEMO check --program-id $PROGRAM_ID --expected-hash $HASH'
```

**Run (moves SOL).** `run` repeats the same gate first and sends nothing if it fails.

```powershell
wsl -d Ubuntu-22.04 -- bash -lc 'source ~/qvault.env && $DEMO run --program-id $PROGRAM_ID --expected-hash $HASH --payer $DEPLOYER --vault-key $VAULT_KEY --cu-price 10000 --out $QV/docs/demo-mainnet'
```

The demo runs about 23 transactions, in this order:

| step | what happens | SOL |
|---|---|---|
| `init_vault` | creates the vault state (53 bytes) | −0.00092 rent, kept |
| deposit | 0.01 SOL to the `authority` PDA | −0.01 |
| `open_buffer` + 8 × `write_buffer` | uploads the SLH-DSA signature | −0.04078 rent, refunded at `close_buffer` |
| `execute` | signed transfer of 0.001 SOL, authority → deployer | +0.001 |
| replay | the same `execute` again; must fail on-chain | fee only |
| flipped bit | 8 more writes, then `execute` with one bit flipped; must fail | fee only |
| `close_buffer` | closes the signature buffer | +0.04078 |

Fees total about 0.00015 SOL. The net cost is about 0.0101 SOL. Of that, 0.009 SOL stays in the vault's authority PDA and 0.00092 in the state rent.

The outputs go to `$QV/docs/demo-mainnet/`: `demo-log.md` (transaction table with Solscan links and CU), `vault_pk.bin`, `vault_pk.pem`, `digest.bin`, `sig.bin` and `values.txt`. These are public data. Copy them into `docs/DEMO-mainnet.md`.

## Lessons from the first mainnet run (2026-12-05)

These apply to every step above and below.

- **RPC.** The public RPC silently dropped most of the ~210 deploy write transactions. Use a dedicated RPC; we used Helius. Keep its URL in a local env file (`HELIUS_RPC_URL=`) and never print it: the scripts mask `api-key=` in every output line.
- **Priority fee.** 10,000 micro-lamports/CU was too low to land the writes reliably; the scripts use **200,000**. The fees stay small: deploy, both verify PDA writes and the demo cost about 0.005 SOL in fees together.
- **PowerShell 5.1.** `wsl -d Ubuntu-22.04 -- bash -lc '…'` mangles quoting and expands `$VARS` too early. Put the commands into a bash script inside WSL and run it with `wsl -d Ubuntu-22.04 --exec bash /root/<script>.sh`.
- **OtterSec image.** The remote verifier answers "No compatible Docker image found for Solana version 4.3.0" unless the verify PDA carries the image explicitly. Pass `-b solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd` to `verify-from-repo`.
- **Buffers.** After a failed deploy or upgrade, close the half-written buffer (`solana program close --buffers`) before starting a new one; it refunds the buffer rent.
- **Write chunk.** With `SetComputeUnitLimit` + `SetComputeUnitPrice` in every transaction, a 982-byte signature chunk overflows the 1,232-byte packet. The demo client uses 950 bytes (9 writes).

## 6. Upgrade to the fixed program (2026-12-05)

The first deployment (`f27bf86`, hash `5cd7f6ca…66b8`) rejected a withdrawal to the fee payer itself with `AccountFlagsMismatch` (0x177c); see `docs/DEMO-mainnet.md` §5 and `docs/solana-program.md` §4. The fix is deployed as an upgrade of the same program id and then re-verified.

| | |
|---|---|
| new commit | `02fa0ca2127e66aa34e29a9a90b7683086570c40` (`NEW_COMMIT`) |
| new executable hash | `3b9270aa9c2c413258683c71e38953debcdcce59d321c59e2845678f62cebc27` |
| new `qvault.so` size | 207,216 bytes (reserved: 207,312) |
| extend needed | no: 207,216 ≤ 207,312 reserved (the script checks and extends only if needed) |

The scripts live in WSL under `/root` (they hold local paths, so they are not in this repository):

| script | what it does | moves SOL |
|---|---|---|
| `/root/qv-common.sh` | sourced by the others: `~/qvault.env`, `/root/qvault-upgrade.env` (`NEW_COMMIT`, `NEW_HASH`, `NEW_LEN`, `NEW_SO`), the Helius URL, masking | – |
| `/root/qv-upgrade.sh` | checks the new `.so` hash and the upgrade authority; closes leftover buffers; extends ProgramData if needed; `solana program deploy` to the same program id (writes a buffer, then `Upgrade`); stops unless the on-chain hash equals `NEW_HASH` | yes |
| `/root/qv-reverify.sh` | stops unless the on-chain hash is `NEW_HASH` and the commit is on GitHub; `verify-from-repo --skip-build -y -b <image>` with the new commit (updates the verify PDA); `remote submit-job`; prints the OtterSec status | yes (fee) |
| `/root/qv-withdraw-all.sh` | `demo_mainnet withdraw-all`: passes the gate with `NEW_HASH`, then one SLH-DSA-signed `execute` moves the whole authority PDA balance to the fee payer itself (the flow the fix enables), and closes the buffer | yes |

Order (PowerShell, one line each; check each step's last line before the next):

```powershell
wsl -d Ubuntu-22.04 --exec bash /root/qv-upgrade.sh        # ends with HASH MATCH OK
wsl -d Ubuntu-22.04 --exec bash /root/qv-reverify.sh       # ends with VERIFIED OK (or re-check the status URL a few minutes later)
wsl -d Ubuntu-22.04 --exec bash /root/qv-withdraw-all.sh   # ends with WITHDRAW-ALL OK
```

`qv-reverify.sh` needs the new commit on `github.com/vsmelov/qvault-solana`.

**Expected SOL** (deployer balance before the upgrade: 2.437455 SOL):

| step | SOL | note |
|---|---|---|
| upgrade: buffer | −1.0535 temporarily | the upgrade buffer (207,216 + 37 bytes) is closed by `Upgrade` and its rent returns to the deployer |
| upgrade: extend | 0 | not needed; it would cost 5,080 lamports per extra byte, kept as ProgramData rent |
| upgrade: fees | ≈ −0.001 to −0.003 | about 210 writes × 5,000 lamports plus the priority fee (the CLI sets each write's CU limit by simulation) |
| re-verify | ≈ −0.0001 | PDA update fee; the PDA already holds the `-b` image argument, so it does not grow |
| withdraw-all | +0.009 − ≈ 0.0003 | 0.009 SOL comes back from the authority PDA; the signature buffer (0.0408) is refunded at `close_buffer`; 12 transactions: 0.00006 base + ≈ 0.0002 priority (mostly the 800k-CU `execute`) |

Expected balances: ≈ 2.435 after the upgrade (≈ 1.38 at the lowest point, while the buffer is open), ≈ 2.435 after re-verification, ≈ 2.443 after the withdrawal.

## Expected deployer balance (first deployment)

Starting balance: 3.50779426 SOL.

| after | balance (SOL) | note |
|---|---|---|
| step 1 | 3.50779 | read-only |
| step 2, during the upload | ≈ 2.4527 | buffer 1.05398 locked |
| step 2, deployed | ≈ 2.452 (2.451–2.453) | programdata 1.05402 + program 0.00083 locked, buffer refunded |
| step 3 | ≈ 2.449 | verify PDA rent + fee |
| step 4 | ≈ 2.449 | HTTP only |
| step 5, during the demo | ≈ 2.40 at the lowest | signature buffer open |
| step 5, done | ≈ 2.439 | 0.009 in the vault, 0.00092 state rent |

Rent figures are `solana rent` on mainnet at the time of writing (5,080 lamports per byte, including the 128-byte overhead). If the balance after a step differs by more than about 0.01 SOL from this table, stop and look before the next step.
