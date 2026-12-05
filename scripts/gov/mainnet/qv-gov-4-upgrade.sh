#!/usr/bin/env bash
# Step 4. Upgrade the program from the buffer of step 3 with the Ed25519 key (still the authority).
# Cost: one fee; the buffer rent (~1.75 SOL) comes back to the deployer (spill).
source /root/qv-gov-common.sh
BUF=$(cat /root/qvault-gov-buffer.txt)
[ "$(onchain_auth)" = "$(me)" ] || die "upgrade authority is $(onchain_auth), not the deployer"
[ "$(onchain_hash)" = "$NEW_HASH" ] && { echo "already upgraded; nothing to do"; exit 0; }
echo "buffer       : $BUF"
echo "balance      : $(bal)"
dry
solana program upgrade "${RPC[@]}" -k "$DEPLOYER" --upgrade-authority "$DEPLOYER" \
  "$BUF" "$PROGRAM_ID" 2>&1 | mask
echo "balance      : $(bal)"
echo "now run /root/qv-gov-5-check.sh"
