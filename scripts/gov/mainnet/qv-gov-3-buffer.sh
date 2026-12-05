#!/usr/bin/env bash
# Step 3. Write the new binary into a loader buffer (authority = the deployer) and check its bytes.
# Cost: buffer rent (about (NEW_LEN+37) x rent per byte, ~1.75 SOL), returned to the deployer by the
# upgrade in step 4 (or by `solana program close --buffers`), plus ~NEW_LEN/1000 write fees.
# Closes leftover buffers of earlier attempts first (refund). The address goes to /root/qvault-gov-buffer.txt.
source /root/qv-gov-common.sh
FILE_HASH=$(solana-verify get-executable-hash "$NEW_SO" | tail -1)
[ "$FILE_HASH" = "$NEW_HASH" ] && [ "$(stat -c %s "$NEW_SO")" = "$NEW_LEN" ] || die "$NEW_SO is not the verified build; run qv-gov-0-build.sh"
[ "$(onchain_len)" -ge "$NEW_LEN" ] || die "ProgramData too small; run qv-gov-2-extend.sh"
echo "buffer rent  : $(rent_lamports $((NEW_LEN + 37))) lamports (returned at the upgrade)"
echo "leftover buffers:"; solana program show "${RPC[@]}" --buffers -k "$DEPLOYER" 2>&1 | mask || true
echo "balance      : $(bal)"
dry
solana program close "${RPC[@]}" -k "$DEPLOYER" --buffers --bypass-warning 2>&1 | mask || true
solana program write-buffer "${RPC[@]}" -k "$DEPLOYER" --use-rpc --with-compute-unit-price "$CU_PRICE" \
  --max-sign-attempts 50 "$NEW_SO" 2>&1 | mask | tee /root/qvault-gov-buffer.log
BUF=$(awk '/^Buffer:/ {print $2}' /root/qvault-gov-buffer.log); [ -n "$BUF" ] || die "no buffer address"
echo "$BUF" > /root/qvault-gov-buffer.txt
solana program dump "${RPC[@]}" "$BUF" /root/qvault-gov-buffer.so >/dev/null 2>&1
cmp -n "$NEW_LEN" "$NEW_SO" /root/qvault-gov-buffer.so && echo "BUFFER $BUF HOLDS THE VERIFIED BUILD" || die "buffer content differs"
echo "balance      : $(bal)"
