# Shared by /root/qv-gov-*.sh (scripts/gov/RUNBOOK-governance.md).
# Loads the runbook variables and the Helius RPC URL; never prints the URL or any secret.
# Every script stops at the first failed check. DRY_RUN=1 stops after the read-only pre-flight.
set -euo pipefail
source /root/qvault.env          # PATH, SECRETS, DEPLOYER, PROGRAM_KP, VAULT_KEY, PROGRAM_ID, HASH (old), DEMO, RECIPIENT
source /root/qvault-gov.env      # GOV_COMMIT, NEW_HASH, NEW_LEN, NEW_SO, GOV_BIN, GOV_KEY, GOV_AUTH, IMAGE, QL
HELIUS_RPC_URL=$(grep '^HELIUS_RPC_URL=' "$SECRETS/helius.env" | cut -d= -f2- | tr -d '"\r ')
[ -n "$HELIUS_RPC_URL" ] || { echo "no HELIUS_RPC_URL in $SECRETS/helius.env"; exit 1; }
RPC=(--url "$HELIUS_RPC_URL")
CU_PRICE=200000
OLD_HASH=5cd7f6ca44da87482d4af71714a4181d251e4a9cb6223d05b18721b915b266b8   # on mainnet before this runbook
OTTER=verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC
mask() { sed -E 's/api-key=[^ "&]*/api-key=***/g'; }
die() { echo "STOP: $*"; exit 1; }
dry() { if [ "${DRY_RUN:-0}" = 1 ]; then echo "DRY_RUN: pre-flight OK, nothing sent"; exit 0; fi; }
bal() { solana balance "${RPC[@]}" -k "$DEPLOYER" 2>&1 | mask; }
lamports() { solana balance "${RPC[@]}" --lamports "$1" 2>&1 | mask | awk '{print $1}'; }
me() { solana address -k "$DEPLOYER"; }
onchain_hash() { solana-verify --url "$HELIUS_RPC_URL" get-program-hash "$PROGRAM_ID" 2>&1 | mask | tail -1; }
show() { solana program show "${RPC[@]}" "$PROGRAM_ID" 2>&1 | mask; }
# Bytes reserved for the executable in ProgramData, and the upgrade authority.
onchain_len() { show | awk -F': *' '/^Data Length/ {print $2}' | awk '{print $1}'; }
onchain_auth() { show | awk -F': *' '/^Authority/ {print $2}'; }
gov() { "$GOV_BIN" "$@" --rpc "$HELIUS_RPC_URL" --program-id "$PROGRAM_ID" --cu-price "$CU_PRICE" 2>&1 | mask; }
gov_ro() { "$GOV_BIN" "$@" --rpc "$HELIUS_RPC_URL" --program-id "$PROGRAM_ID" 2>&1 | mask; }
otter_status() { curl -s "https://verify.osec.io/status/$PROGRAM_ID"; }
# Rent-exempt lamports of an account with N data bytes, from the cluster's current rent.
rent_lamports() { solana rent "${RPC[@]}" --lamports "$1" 2>&1 | mask | awk '/Rent-exempt minimum/ {print $3}'; }
# Copy GOV_KEY to the owner's secret folders (never Google Drive G:) and check each copy by SHA-256.
# A different file already at a destination is never overwritten: that stops the run.
# D: (external disk) gets a copy only when it is connected.
GOV_KEY_BACKUPS=(
  /mnt/c/Users/v/PycharmProjects/claude-workspace/secrets/qvault
  /mnt/c/Users/v/PycharmProjects/no-metadata-erc20-token/secrets_backup/quantum-lab
)
backup_gov_key() {
  [ -s "$GOV_KEY" ] || die "no governance key at $GOV_KEY"
  local src dsts d f
  src=$(sha256sum "$GOV_KEY" | cut -d' ' -f1)
  dsts=("${GOV_KEY_BACKUPS[@]}")
  if [ -w /mnt/d/ ] && [ -n "$(ls -A /mnt/d/ 2>/dev/null)" ]; then dsts+=(/mnt/d/qvault-gov-key-backup); else echo "D: not connected: skipping the D: copy"; fi
  for d in "${dsts[@]}"; do
    f="$d/$(basename "$GOV_KEY")"
    mkdir -p "$d"
    if [ -e "$f" ]; then
      [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$src" ] || die "$f exists and is a DIFFERENT key; move it away by hand, then re-run"
    else
      cp "$GOV_KEY" "$f.tmp" && mv "$f.tmp" "$f"
      [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$src" ] || die "copy to $f is corrupt"
    fi
    echo "key backup OK (sha256 ${src:0:16}…): $f"
  done
}
