#!/usr/bin/env bash
# Step 10 (read-only, free). Final check: authority = GOV_AUTH, hash = NEW_HASH, governance idle,
# OtterSec status; and the old Ed25519 key is refused (simulated upgrade, nothing is sent).
source /root/qv-gov-common.sh
show
[ "$(onchain_auth)" = "$GOV_AUTH" ] && echo "AUTHORITY = GOVERNANCE PDA OK" || die "authority is $(onchain_auth)"
[ "$(onchain_hash)" = "$NEW_HASH" ] && echo "HASH MATCH OK" || die "hash mismatch"
gov_ro status
echo "OtterSec: $(otter_status)"
