#!/usr/bin/env bash
# Step 5 (read-only, free). The on-chain executable is the verifiable build.
source /root/qv-gov-common.sh
show
ONCHAIN=$(onchain_hash)
echo "on-chain hash: $ONCHAIN"
echo "expected     : $NEW_HASH"
[ "$ONCHAIN" = "$NEW_HASH" ] && echo "HASH MATCH OK" || die "HASH MISMATCH"
gov_ro status
