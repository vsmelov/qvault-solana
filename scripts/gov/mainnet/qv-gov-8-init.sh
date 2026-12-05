#!/usr/bin/env bash
# Step 8. gov_init: creates the governance state ["qvault-gov"] with GOV_KEY's public key and the
# cluster id, after a proof-of-possession signature by GOV_KEY. Only the current upgrade authority
# (the deployer) can call it. Cost: ~0.0020 SOL rent for the 256-byte state (kept), ~11 fees
# (9 signature-upload writes, init, close), the 7.9 KB signature buffer's rent comes back.
source /root/qv-gov-common.sh
[ "$(onchain_hash)" = "$NEW_HASH" ] || die "on-chain hash is not NEW_HASH"
[ "$(onchain_auth)" = "$(me)" ] || die "upgrade authority is $(onchain_auth), not the deployer"
[ -s "$GOV_KEY" ] || die "no $GOV_KEY; run qv-gov-7-keygen.sh"
gov_ro status | grep -q "governance           : not initialised" || die "governance already initialised"
"$GOV_BIN" pubkey --gov-key "$GOV_KEY" --program-id "$PROGRAM_ID"
echo "state rent   : $(rent_lamports 256) lamports"
echo "balance      : $(bal)"
dry
gov init --payer "$DEPLOYER" --gov-key "$GOV_KEY"
gov_ro status
echo "balance      : $(bal)"
