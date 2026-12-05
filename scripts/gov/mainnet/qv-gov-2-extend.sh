#!/usr/bin/env bash
# Step 2. Extend ProgramData so the new binary fits: exactly NEW_LEN - (current length) bytes.
# Cost: additional_bytes x (rent per byte) lamports, locked as ProgramData rent (comes back only
# if the program is ever closed). The script prints the exact figure from the cluster's rent first.
# Extending stays permissionless after the authority moves (loader v3 ExtendProgram needs no
# authority), so a later, larger governed upgrade can be extended for by any payer.
source /root/qv-gov-common.sh
CUR=$(onchain_len); echo "reserved now : $CUR bytes (expected 207312)"
[ "$(onchain_auth)" = "$(me)" ] || die "upgrade authority is $(onchain_auth), not the deployer"
ADD=$((NEW_LEN - CUR))
[ "$ADD" -le 0 ] && { echo "already large enough; nothing to do"; exit 0; }
PER=$(( $(rent_lamports 1000) - $(rent_lamports 0) ))      # lamports per 1000 bytes
COST=$(( $(rent_lamports $((CUR + 45 + ADD))) - $(rent_lamports $((CUR + 45))) ))
echo "extend by    : $ADD bytes -> $NEW_LEN"
echo "rent cost    : $COST lamports ($(awk "BEGIN{printf \"%.6f\", $COST/1e9}") SOL; ${PER} lamports per 1000 bytes)"
echo "balance      : $(bal)"
dry
solana program extend "${RPC[@]}" -k "$DEPLOYER" "$PROGRAM_ID" "$ADD" 2>&1 | mask
echo "reserved now : $(onchain_len) bytes (must be $NEW_LEN)"
[ "$(onchain_len)" = "$NEW_LEN" ] || die "length is not NEW_LEN"
echo "balance      : $(bal)"
