# qvault governance: devnet rehearsal and MAINNET runbook

This moves the program's upgrade authority from the Ed25519 deployer key to a PDA that only a **SLH-DSA governance signature plus a public delay** can use (`docs/SPEC-qvault-solana-v1.md` §6). **The owner runs every command that moves SOL or changes the authority.** Do not start a step before the previous step's check passes.

> Research prototype, not audited. Step 4 (set the upgrade authority) cannot be undone with the old key. Rehearse on devnet first (part A).

## Fixed values

| | |
|---|---|
| program id | `7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL` (the same on every cluster) |
| governance state PDA | `["qvault-gov"]`; run `qvault_gov pubkey` to print it |
| governance authority PDA | `["qvault-gov-auth"]`; this becomes the upgrade authority |
| delay | 60 s (prototype). Production target: 180 days, a constant in `programs/qvault/src/constants.rs` |
| mainnet ProgramData capacity today | 207,312 bytes (`--max-len 207312`, no spare room) |
| new `qvault.so` | about 304,928 bytes (local build; the verifiable build differs by a few bytes), so ProgramData **must be extended first** (step 2) |
| tools | the ones in `docs/RUNBOOK-mainnet.md`: Agave CLI 4.4.2, `solana-verify` 0.6.1, Docker, WSL `Ubuntu-22.04`, a dedicated RPC (Helius), priority fee 200,000 micro-lamports |

Lessons of the first mainnet run still apply (`docs/RUNBOOK-mainnet.md` "Lessons"): dedicated RPC, put commands in a script file inside WSL instead of long `bash -lc '…'` lines, close leftover buffers before retrying.

## 0. One-time setup

### 0.1 Environment file `~/qvault-gov.env` (WSL, not committed)

```bash
source ~/qvault.env                      # PATH, SECRETS, QV, DEPLOYER, PROGRAM_KP, PROGRAM_ID (see RUNBOOK-mainnet.md §0)
export QL=/mnt/c/<path-to>/quantum-lab   # the repository with tools/slhdsa_py
export GOV_KEY=$SECRETS/qvault-gov-key.json          # the NEW governance key file (step 0.2)
export GOV_BIN=$HOME/qvault-gov-target/release/qvault_gov
export RPC=<dedicated mainnet RPC url>   # never print it; for devnet use https://api.devnet.solana.com
export NEW_COMMIT=<commit of vsmelov/qvault-solana with the governance code, pushed>
export NEW_SO=$HOME/qvault-release-gov/target/deploy/qvault.so   # verifiable build of $NEW_COMMIT
export NEW_HASH=<solana-verify get-executable-hash $NEW_SO>
```

### 0.2 Generate the governance key (a NEW seed, kept apart from the vault key and the deployer key)

```bash
source ~/qvault-gov.env
python3 $QL/tools/slhdsa_py/qvault_keys.py keygen --out $GOV_KEY > /dev/null
chmod 600 $GOV_KEY
$GOV_BIN pubkey --gov-key $GOV_KEY      # prints only PUBLIC values (needs step 0.3 first)
```

- `keygen` draws a fresh 32-byte master seed from the OS RNG, writes it to the file, and prints only the public key to stdout, which is redirected away here. Nothing secret is printed. It refuses to overwrite an existing file.
- Never `cat` the file. Copy it offline (two places), separately from the vault key. **Losing it freezes the program for good** (there is no recovery path); leaking it lets an attacker propose upgrades, which only the public delay then limits.
- Use a **different** governance key for devnet and for mainnet (second defence against cross-cluster replay; the program also binds a cluster id, SPEC §6.4).
- This is the project's dev signer (pure Python, plaintext seed on disk). For a production key derive a separate seed through `wallet/core` (`src/derive.ts`) and export a `{ "seed", "pk" }` file in the same format. Mind that `derive.ts` uses another HKDF info string than `qvault_keys.py`; `qvault_gov` uses the `qvault_keys.py` one, and refuses a file whose `pk` does not match the seed.

### 0.3 Build the governance client (host build, limited to 3 jobs)

```bash
source ~/qvault-gov.env
cd $QV/scripts/gov && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=$HOME/qvault-gov-target cargo build --release
$GOV_BIN pubkey --gov-key $GOV_KEY
```

The last command prints the governance public key (32 B), the `gov` PDA and the `gov_authority` PDA. **Write down the pk and the authority PDA.** Everything below refers to them.

### 0.4 Build the new program verifiably

From a clean clone of `$NEW_COMMIT` (as in `docs/RUNBOOK-mainnet.md` §1):

```bash
source ~/qvault-gov.env
rm -rf ~/qvault-release-gov && git clone -q https://github.com/vsmelov/qvault-solana ~/qvault-release-gov && cd ~/qvault-release-gov && git checkout -q $NEW_COMMIT
solana-verify build --library-name qvault
stat -c %s $NEW_SO; solana-verify get-executable-hash $NEW_SO
```

Record the size (`NEW_LEN`) and the hash (`NEW_HASH`) in the env file.

---

## Part A. Devnet rehearsal (throwaway keys, free)

Use a **throwaway deployer** (`solana-keygen new -o $SECRETS/devnet-deployer.json`), the real program keypair `$PROGRAM_KP` (the program id is compiled in, so a different id cannot run this build), and a **separate devnet governance key** (`GOV_KEY_DEVNET`, step 0.2 with another file). Devnet needs about 7 SOL for the deployer (airdrop in several rounds; the faucet is rate-limited).

```bash
source ~/qvault-gov.env
export RPC=https://api.devnet.solana.com
export DEV_KP=$SECRETS/devnet-deployer.json
export GOV_KEY_DEVNET=$SECRETS/qvault-gov-key-devnet.json
python3 $QL/tools/slhdsa_py/qvault_keys.py keygen --out $GOV_KEY_DEVNET > /dev/null
solana airdrop 2 $(solana address -k $DEV_KP) -u $RPC     # repeat until about 7 SOL
# 1. deploy the OLD binary (the verified mainnet one) so that the rehearsal also covers "extend then upgrade":
solana program deploy -u $RPC -k $DEV_KP --program-id $PROGRAM_KP --max-len 207312 $OLD_SO
# 2. extend, 3. upgrade to the new code with the Ed25519 key (as on mainnet, steps 2 and 3 below):
solana program extend $PROGRAM_ID 131072 -u $RPC -k $DEV_KP
solana program deploy -u $RPC -k $DEV_KP --program-id $PROGRAM_KP $NEW_SO
# 4. the whole governance flow (init, move authority, old key rejected, propose, early execute fails, execute, compare code):
PROGRAM_ID=$PROGRAM_ID AUTH_KP=$DEV_KP GOV_KEY=$GOV_KEY_DEVNET NEW_SO=$NEW_SO GOV_BIN=$GOV_BIN $QV/scripts/gov/rehearsal.sh
```

`$OLD_SO` is the verified build of the deployed mainnet program (`docs/RUNBOOK-mainnet.md` §6, hash `3b9270aa…`). `rehearsal.sh` (`scripts/gov/rehearsal.sh`) prints one `==` header per step and stops at the first failure. It ends with `REHEARSAL DONE` and proves, in order:
1. `gov_init` works for the current authority only;
2. `solana program show` reports `Authority: <gov authority PDA>`;
3. the old Ed25519 key can no longer upgrade;
4. `gov_propose_upgrade` records `kind UPGRADE`, `eta`, the buffer hash;
5. an execute before `eta` is refused;
6. after the delay anyone can execute, and the on-chain program bytes equal `$NEW_SO`.

The same script ran against a local `solana-test-validator` (4.4.2) on the throwaway VPS while this was written, with `NEW_SO` = the `mock-verify` build and `CHECK_MOCK=1`. That run also proved that **the new code runs after a self-upgrade** (a real signature was then rejected by the mock build with `BadSignature`, 0x1772, and its warning in the log). Reproduce it locally with:

```bash
solana-keygen new --no-bip39-passphrase -s -o /tmp/auth.json
solana-test-validator --reset --ledger /tmp/ledger \
  --upgradeable-program $PROGRAM_ID target/deploy/qvault.so $(solana-keygen pubkey /tmp/auth.json) &
solana airdrop 100 $(solana-keygen pubkey /tmp/auth.json) -u http://127.0.0.1:8899
RPC=http://127.0.0.1:8899 PROGRAM_ID=$PROGRAM_ID AUTH_KP=/tmp/auth.json GOV_KEY=<test key> NEW_SO=target/deploy/qvault_mock.so GOV_BIN=$GOV_BIN CHECK_MOCK=1 scripts/gov/rehearsal.sh
```

Also rehearse **cancel** and **rotate** once on devnet (they are PQ-signed and timelocked like an upgrade):

```bash
source ~/qvault-gov.env; export RPC=https://api.devnet.solana.com
G="$GOV_BIN --rpc $RPC --program-id $PROGRAM_ID"
$G propose-rotate --payer $DEV_KP --gov-key $GOV_KEY_DEVNET --new-pk 0x<new pk>   # then: $G cancel --payer $DEV_KP --gov-key $GOV_KEY_DEVNET
$G status
```

Devnet is done when `REHEARSAL DONE` printed and `status` shows `pending action : none`.

---

## Part B. MAINNET

Pre-flight (free):

```bash
source ~/qvault-gov.env
git ls-remote https://github.com/vsmelov/qvault-solana | grep $NEW_COMMIT      # the governance commit is public
solana program show -um --url $RPC $PROGRAM_ID                                 # authority = $(solana address -k $DEPLOYER), Data Length: 207312
solana balance -um --url $RPC -k $DEPLOYER                                     # at least 4 SOL: extension rent + gov rent + fees
$GOV_BIN status --rpc $RPC --program-id $PROGRAM_ID                            # authority is the deployer, governance not initialised
```

### Step 1. Extend ProgramData (moves SOL, about 0.8 to 1.2 SOL of rent, kept)

The new binary does not fit in 207,312 bytes. Extend by `NEW_LEN − 207312` plus headroom for later upgrades (a later upgrade also has to fit; **extending is permissionless, so it stays possible after the move**, but it is cheaper to leave room now). Example for `NEW_LEN = 304,928` and +64 KiB headroom: 97,616 + 65,536 = **163,152** bytes, rent about 163,152 × 6,960 lamports ≈ 1.14 SOL.

```bash
source ~/qvault-gov.env
solana program extend $PROGRAM_ID 163152 -um --url $RPC -k $DEPLOYER --with-compute-unit-price 200000
solana program show -um --url $RPC $PROGRAM_ID | grep "Data Length"          # 370,464
```

### Step 2. Deploy the new code with the current Ed25519 authority (moves SOL; the buffer rent comes back)

```bash
source ~/qvault-gov.env
solana program deploy -um --url $RPC --use-rpc -k $DEPLOYER --program-id $PROGRAM_KP --with-compute-unit-price 200000 --max-sign-attempts 50 $NEW_SO
solana program show -um --url $RPC $PROGRAM_ID
solana-verify -um --url $RPC get-program-hash $PROGRAM_ID; echo expected $NEW_HASH
```

**Check:** the printed hash equals `$NEW_HASH`. If not, stop. If the deploy fails midway, close the leftover buffer first (`solana program close -um --url $RPC -k $DEPLOYER --buffers`), then repeat.

### Step 2b. Re-verify with OtterSec **before** the authority moves

Do this now, not after step 4. The verify PDA is written by a transaction signed by the program's upgrade authority, and a PDA authority cannot sign a normal transaction. After step 4 the PDA can no longer be updated by `verify-from-repo`.

```bash
source ~/qvault-gov.env
solana-verify -um --url $RPC --compute-unit-price 200000 verify-from-repo --skip-build -y -k $DEPLOYER --program-id $PROGRAM_ID --library-name qvault --commit-hash $NEW_COMMIT -b solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd https://github.com/vsmelov/qvault-solana
solana-verify -um --url $RPC remote submit-job --program-id $PROGRAM_ID --uploader $(solana address -k $DEPLOYER)
curl -s https://verify.osec.io/status/$PROGRAM_ID; echo
```

Wait a few minutes and repeat the `curl`. **Check:** `is_verified` is `true`, `on_chain_hash` equals `$NEW_HASH`, `commit` equals `$NEW_COMMIT`.

### Step 3. `gov_init` (moves about 0.004 SOL, kept as rent)

Callable only by the current upgrade authority (the deployer), and it needs the proof-of-possession signature of the governance key, which the client produces. It uploads the signature in 9 small transactions and closes the buffer afterwards (rent back).

```bash
source ~/qvault-gov.env
$GOV_BIN init --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --gov-key $GOV_KEY --cu-price 200000
$GOV_BIN status --rpc $RPC --program-id $PROGRAM_ID
```

**Check:** `governance pk` equals the pk you wrote down in step 0.3, `nonce : 1`, `pending action : none`. **If the pk is wrong, stop: do not do step 4.** (The program refuses a pk whose proof of possession fails, so a typo cannot get this far, but compare anyway.)

### Step 4. Move the upgrade authority to the governance PDA (**no way back with the old key**)

```bash
source ~/qvault-gov.env
GOV_AUTH=$($GOV_BIN pubkey --gov-key $GOV_KEY | awk '/gov authority PDA/ {print $5}'); echo $GOV_AUTH
solana program set-upgrade-authority $PROGRAM_ID --new-upgrade-authority $GOV_AUTH --skip-new-upgrade-authority-signer-check -um --url $RPC -k $DEPLOYER --with-compute-unit-price 200000
```

`--skip-new-upgrade-authority-signer-check` is required because a PDA cannot sign.

### Step 5. Verify

```bash
source ~/qvault-gov.env
solana program show -um --url $RPC $PROGRAM_ID       # Authority: <gov authority PDA>, Data Length: 370464
$GOV_BIN status --rpc $RPC --program-id $PROGRAM_ID  # upgrade authority ... (governance PDA)
solana-verify -um --url $RPC get-program-hash $PROGRAM_ID; echo expected $NEW_HASH
curl -s https://verify.osec.io/status/$PROGRAM_ID; echo                    # still is_verified: true
```

**Check:** `Authority` equals `$GOV_AUTH`; hash equals `$NEW_HASH`; OtterSec still verified. The old Ed25519 deployer key can no longer upgrade, close or re-authorise the program.

### Step 6 (strongly recommended). Prove the governed path on mainnet with a no-op upgrade

After step 4 the only way to change the program is the governed path. Test it now, while nothing depends on it: upgrade the program to **the same binary**. It costs fees and about 2.1 SOL of temporary buffer rent that comes back to `--spill` (the deployer).

```bash
source ~/qvault-gov.env
BUF=$(solana program write-buffer -um --url $RPC -k $DEPLOYER --use-rpc --with-compute-unit-price 200000 $NEW_SO | awk '/Buffer:/ {print $2}'); echo $BUF
solana program set-buffer-authority $BUF --new-buffer-authority $GOV_AUTH -um --url $RPC -k $DEPLOYER
$GOV_BIN propose-upgrade --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --gov-key $GOV_KEY --buffer $BUF --spill $(solana address -k $DEPLOYER) --cu-price 200000
$GOV_BIN status --rpc $RPC --program-id $PROGRAM_ID        # kind UPGRADE, eta, buffer sha256 = the hash of $NEW_SO's program bytes
sleep 70
$GOV_BIN execute-upgrade --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --cu-price 200000
solana-verify -um --url $RPC get-program-hash $PROGRAM_ID; echo expected $NEW_HASH
```

`execute-upgrade` needs only a fee payer: any funded keypair works. **Check:** the hash is unchanged, `pending action : none`, the buffer's lamports are back at the deployer. The first transactions in the slot right after an upgrade can fail with "Program is not deployed"; wait a few seconds and retry.

**Cancel** a proposal at any time (before or after `eta`): `$GOV_BIN cancel --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --gov-key $GOV_KEY`.

---

## Reclaiming the program rent later (`gov_propose_close`), read this first

> **Closing the program makes every vault's funds unreachable forever.** The program can never be invoked again, no vault can `execute`, and the program id cannot be redeployed. Run it only when **every vault is empty** (the demo vault: `demo_mainnet withdraw-all`). The proposal is public for the delay so users could withdraw; at the production delay that is the exit window.

```bash
source ~/qvault-gov.env
$GOV_BIN propose-close --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --gov-key $GOV_KEY --recipient $(solana address -k $DEPLOYER) --cu-price 200000
sleep 70 && $GOV_BIN execute-close --rpc $RPC --program-id $PROGRAM_ID --payer $DEPLOYER --cu-price 200000
```

## If something fails

| symptom | cause and fix |
|---|---|
| `NotUpgradeAuthority` (0x1780) in `init` | the payer is not the current upgrade authority; or the authority already moved (then governance can never be initialised: do not skip step 3 before step 4) |
| `BadSignature` (0x1772) in `init` | the key file's pk does not match the one passed; use the same `$GOV_KEY` |
| `AuthorityNotGovernance` (0x1781) in a proposal | step 4 was not done |
| `BufferAuthorityMismatch` | `solana program set-buffer-authority $BUF --new-buffer-authority $GOV_AUTH` |
| `BufferHashMismatch` | the buffer changed after the client read it; rewrite the buffer and propose again |
| `PendingExists` | one action at a time: execute it or `cancel` |
| `TimelockActive` | wait until `eta` (`status` prints the seconds left) |
| upgrade fails with "account data too small" | step 1 was skipped, or the new binary grew: `solana program extend` (anyone can pay for it) |
| `Computational budget exceeded` | a signed action needs about 0.4 to 0.55M CU (SLH-DSA verify about 0.39M); the client requests 1.4M. Any other client must request `SetComputeUnitLimit 1,400,000` |
