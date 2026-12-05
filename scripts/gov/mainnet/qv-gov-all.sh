#!/usr/bin/env bash
# One command for the whole mainnet governance runbook (RUNBOOK-governance.md, steps 1-11).
#   wsl -d Ubuntu-22.04 --exec bash /root/qv-gov-all.sh
# - Prints everything and also writes it to /root/logs/qv-gov-all-<time>.log.
# - Stops at the first failed step (each step script exits non-zero on any failed check).
# - Safe to re-run: steps already done on chain are skipped.
# - Asks for input once: typing MOVE before the upgrade authority is handed to the governance PDA.
# Moves SOL on mainnet: the owner runs it.
set -euo pipefail
mkdir -p /root/logs
LOG=/root/logs/qv-gov-all-$(date -u +%Y%m%dT%H%M%SZ).log
exec > >(tee -a "$LOG") 2>&1
source /root/qv-gov-common.sh
trap 'echo; echo "!!! STOPPED at: ${STEP:-setup}. Nothing after it was run. Log: $LOG"' ERR

DEMO_PDA=3SFPXoAGDm5X6nfxnJNamMb8FSPsnvU8irXRwgYtYT9f
SIMD0500=B8JJXCy5amZyWG9r7EnUYLwzXSXTxG7GZ1qZ1qggo83g
run() { STEP="$1"; echo; echo "================ $1 ================"; bash "/root/$2"; echo "---- $1: done"; }
pda_lamports() { solana balance "${RPC[@]}" --lamports "$DEMO_PDA" 2>&1 | mask | awk '{print $1}'; }

echo "log: $LOG"
echo "deployer : $(me)  $(bal)"
echo "on-chain : hash $(onchain_hash)  authority $(onchain_auth)"

# Step 1: empty the demo vault while the old program is live (the demo binary is rebuilt if missing).
if [ "$(onchain_hash)" = "$OLD_HASH" ] && [ "$(pda_lamports)" -gt 0 ]; then
  if [ ! -x "$DEMO" ]; then
    STEP="rebuild demo_mainnet"; echo; echo "================ $STEP (a few minutes, 3 CPU jobs) ================"
    (cd "$QV/scripts/demo-mainnet" && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/root/qvault-demo-target cargo build --release --locked 2>&1 | tail -3)
    [ -x "$DEMO" ] || die "demo_mainnet did not build"
  fi
  run "1 withdraw demo vault" qv-gov-1-withdraw.sh
  [ "$(pda_lamports)" = 0 ] || die "demo vault still holds $(pda_lamports) lamports"
fi

# Steps 2-4: extend, buffer, upgrade (skipped if the new build is already live).
if [ "$(onchain_hash)" != "$NEW_HASH" ]; then
  STEP="SIMD-0500 check"
  solana feature status "${RPC[@]}" "$SIMD0500" --output json 2>/dev/null | grep -q '"status": "inactive"' \
    || die "SIMD-0500 is no longer inactive on mainnet: the SBPF v0 build can't be deployed; rebuild needed"
  echo "SIMD-0500 inactive: OK"
  run "2 extend" qv-gov-2-extend.sh
  run "3 buffer" qv-gov-3-buffer.sh
  run "4 upgrade" qv-gov-4-upgrade.sh
fi
run "5 check" qv-gov-5-check.sh

# Step 6: OtterSec re-verify while the deployer is still the authority.
if [ "$(onchain_auth)" = "$(me)" ]; then run "6 OtterSec re-verify" qv-gov-6-reverify.sh; fi

# Step 7: governance key (refuses to overwrite an existing one).
if [ ! -e "$GOV_KEY" ]; then run "7 governance key" qv-gov-7-keygen.sh; fi

# Step 8: gov_init (only once).
if gov_ro status | grep -q "governance           : not initialised"; then run "8 gov_init" qv-gov-8-init.sh; fi

# Step 9: hand the upgrade authority to the governance PDA (asks you to type MOVE).
if [ "$(onchain_auth)" = "$(me)" ]; then
  echo
  echo ">>> BEFORE typing MOVE: the governance key file is $GOV_KEY"
  echo ">>> Losing it freezes the program forever. Copy it to two offline places first."
  run "9 move authority" qv-gov-9-move-authority.sh
fi
run "10 show" qv-gov-10-show.sh

# Step 11: OtterSec badge under governance (once).
if [ ! -e /root/qvault-gov-step11.done ]; then
  run "11 OtterSec badge under governance" qv-gov-11-ottersec-gov.sh
  date -u > /root/qvault-gov-step11.done
fi

STEP=final
echo
echo "================ ALL DONE ================"
echo "program  : $PROGRAM_ID  hash $(onchain_hash)"
echo "authority: $(onchain_auth)  (governance PDA $GOV_AUTH)"
echo "deployer : $(bal)"
echo "demo vault PDA: $(pda_lamports) lamports"
echo "OtterSec : $(otter_status | head -c 300)"
echo "log      : $LOG"
echo "Reminder : back up $GOV_KEY to two offline places."
