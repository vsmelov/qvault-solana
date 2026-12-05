#!/usr/bin/env bash
# Step 6. OtterSec re-verify while the Ed25519 deployer is still the upgrade authority:
# update the verify PDA ["otter_verify", deployer, program] to GOV_COMMIT and queue the remote build.
# Cost: one fee plus a few hundred lamports if the PDA grows. Moves SOL: run it yourself.
source /root/qv-gov-common.sh
[ "$(onchain_hash)" = "$NEW_HASH" ] || die "on-chain hash is not NEW_HASH; run steps 2-5 first"
[ "$(onchain_auth)" = "$(me)" ] || die "the deployer is no longer the upgrade authority; use qv-gov-11-ottersec-gov.sh"
echo "balance before : $(bal)"
dry
solana-verify --url "$HELIUS_RPC_URL" --compute-unit-price "$CU_PRICE" verify-from-repo --skip-build -y \
  -b "$IMAGE" -k "$DEPLOYER" --program-id "$PROGRAM_ID" --library-name qvault \
  --commit-hash "$GOV_COMMIT" https://github.com/vsmelov/qvault-solana 2>&1 | mask
solana-verify --url "$HELIUS_RPC_URL" remote submit-job --program-id "$PROGRAM_ID" --uploader "$(me)" 2>&1 | mask
STATUS=$(otter_status); echo "$STATUS"
echo "$STATUS" | grep -Eq '"is_verified": *true' && echo "$STATUS" | grep -Eq "\"on_chain_hash\": *\"$NEW_HASH\"" \
  && echo "VERIFIED OK" || echo "not verified yet: re-check with curl -s https://verify.osec.io/status/$PROGRAM_ID (the remote build takes minutes)"
echo "balance after  : $(bal)"
