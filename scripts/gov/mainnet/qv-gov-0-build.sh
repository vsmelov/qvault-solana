#!/usr/bin/env bash
# Step 0 (no SOL). Build, from the pushed commit GOV_COMMIT:
#   - the governance client qvault_gov (host build, 3 jobs, locked dependencies);
#   - the program, verifiably, in the pinned solana-verify Docker image;
# and check the program's size and executable hash against NEW_LEN / NEW_HASH.
source /root/qv-gov-common.sh
[ "$GOV_COMMIT" != "${GOV_COMMIT#<}" ] && die "fill GOV_COMMIT in /root/qvault-gov.env"
curl -s "https://api.github.com/repos/vsmelov/qvault-solana/commits/$GOV_COMMIT" | grep -q "\"sha\": *\"$GOV_COMMIT\"" \
  || die "$GOV_COMMIT is not on github.com/vsmelov/qvault-solana (push it first; OtterSec rebuilds from GitHub)"

echo "== clean clone of $GOV_COMMIT -> /root/qvault-gov-release (what OtterSec rebuilds)"
rm -rf /root/qvault-gov-release
git clone -q https://github.com/vsmelov/qvault-solana /root/qvault-gov-release
git -C /root/qvault-gov-release checkout -q "$GOV_COMMIT"

echo "== governance client"
(cd /root/qvault-gov-release/scripts/gov && CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR=/root/qvault-gov-target cargo build --release --locked 2>&1 | tail -2)
"$GOV_BIN" status --rpc "$HELIUS_RPC_URL" --program-id "$PROGRAM_ID" 2>&1 | mask | head -3
DERIVED=$("$GOV_BIN" status --rpc "$HELIUS_RPC_URL" --program-id "$PROGRAM_ID" 2>&1 | mask | awk '/gov authority PDA/ {print $5}')
[ "$DERIVED" = "$GOV_AUTH" ] || die "client derives gov authority $DERIVED, env says $GOV_AUTH"

echo "== verifiable build ($IMAGE)"
(cd /root/qvault-gov-release && solana-verify build --library-name qvault -b "$IMAGE" 2>&1 | tail -3)
FILE_HASH=$(solana-verify get-executable-hash "$NEW_SO" | tail -1)
FILE_LEN=$(stat -c %s "$NEW_SO")
echo "built : $FILE_LEN bytes, hash $FILE_HASH"
echo "want  : $NEW_LEN bytes, hash $NEW_HASH"
[ "$FILE_HASH" = "$NEW_HASH" ] && [ "$FILE_LEN" = "$NEW_LEN" ] && echo "BUILD MATCH OK" || die "build differs"
