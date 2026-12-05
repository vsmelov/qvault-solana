#!/usr/bin/env bash
# Step 9. IRREVERSIBLE for the Ed25519 key: set the program's upgrade authority to the governance
# PDA GOV_AUTH. From then on only an SLH-DSA-signed, timelocked proposal can upgrade or close the
# program. Cost: one fee. Asks for confirmation.
source /root/qv-gov-common.sh
[ "$(onchain_hash)" = "$NEW_HASH" ] || die "on-chain hash is not NEW_HASH"
[ "$(onchain_auth)" = "$(me)" ] || die "upgrade authority is $(onchain_auth), not the deployer"
ST=$(gov_ro status); echo "$ST"
echo "$ST" | grep -q "gov authority PDA    : $GOV_AUTH" || die "client derives another gov authority than $GOV_AUTH"
PK=$("$GOV_BIN" pubkey --gov-key "$GOV_KEY" --program-id "$PROGRAM_ID" | awk '/gov pk/ {print $6}')
echo "$ST" | grep -q "governance pk        : $PK" || die "on-chain governance pk is not GOV_KEY's ($PK)"
echo "$ST" | grep -q "pending action       : none" || die "a governance action is pending"
# Back up the governance key before the point of no return (copies checked by SHA-256).
backup_gov_key
dry
read -r -p "Type MOVE to hand the upgrade authority to $GOV_AUTH (no way back with the old key): " A
[ "$A" = MOVE ] || die "not confirmed"
solana program set-upgrade-authority "${RPC[@]}" -k "$DEPLOYER" "$PROGRAM_ID" \
  --upgrade-authority "$DEPLOYER" --new-upgrade-authority "$GOV_AUTH" --skip-new-upgrade-authority-signer-check 2>&1 | mask
echo "now run /root/qv-gov-10-show.sh"
