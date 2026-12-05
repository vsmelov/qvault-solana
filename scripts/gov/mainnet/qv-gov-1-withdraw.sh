#!/usr/bin/env bash
# Step 1 (OPTIONAL, owner decides). Empty the demo vault while the old verified program
# (OLD_HASH) is still live: one SLH-DSA-signed execute moves the vault authority PDA's whole
# balance (about 0.009 SOL) to RECIPIENT, then RECIPIENT's balance goes back to the deployer.
# The old program cannot withdraw to the fee payer itself (fixed in the new build), hence RECIPIENT.
# Cost: two transaction fees (< 0.0003 SOL at CU price 200,000). Moves SOL: run it yourself.
source /root/qv-gov-common.sh
R=$SECRETS/quantum-lab-solana-demo-recipient.json
[ "$(solana address -k "$R")" = "$RECIPIENT" ] || die "recipient keypair does not match RECIPIENT"
[ "$(onchain_hash)" = "$OLD_HASH" ] || die "on-chain program is not the old verified build; after the upgrade use /root/qv-withdraw-all.sh with --expected-hash \$NEW_HASH"
echo "vault authority PDA: $(solana balance "${RPC[@]}" 3SFPXoAGDm5X6nfxnJNamMb8FSPsnvU8irXRwgYtYT9f 2>&1 | mask)"
echo "deployer           : $(bal)"
dry
"$DEMO" withdraw-all --program-id "$PROGRAM_ID" --expected-hash "$OLD_HASH" --payer "$DEPLOYER" \
  --vault-key "$VAULT_KEY" --recipient "$RECIPIENT" --rpc "$HELIUS_RPC_URL" --cu-price "$CU_PRICE" \
  --out /root/qvault-gov-withdraw 2>&1 | mask
solana transfer "${RPC[@]}" -k "$R" --fee-payer "$R" "$(me)" ALL --allow-unfunded-recipient 2>&1 | mask
echo "vault authority PDA: $(solana balance "${RPC[@]}" 3SFPXoAGDm5X6nfxnJNamMb8FSPsnvU8irXRwgYtYT9f 2>&1 | mask)"
echo "recipient          : $(solana balance "${RPC[@]}" -k "$R" 2>&1 | mask)"
echo "deployer           : $(bal)"
