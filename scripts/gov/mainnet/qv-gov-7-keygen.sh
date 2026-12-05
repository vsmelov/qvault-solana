#!/usr/bin/env bash
# Step 7 (no SOL). Generate the governance SLH-DSA key from a NEW 32-byte seed (OS RNG) into
# GOV_KEY under claude-workspace/secrets. Nothing secret is printed: keygen's stdout is discarded,
# the client prints only public values. Refuses to overwrite an existing file.
# Back the file up offline (two places). Losing it freezes the program for good.
source /root/qv-gov-common.sh
case "$GOV_KEY" in "$SECRETS"/*) ;; *) die "GOV_KEY must live under $SECRETS";; esac
[ -e "$GOV_KEY" ] && die "$GOV_KEY exists; refusing to overwrite"
[ "$GOV_KEY" = "$VAULT_KEY" ] && die "GOV_KEY must not be the vault key"
python3 "$QL/tools/slhdsa_py/qvault_keys.py" keygen --out "$GOV_KEY" > /dev/null 2>&1 || die "keygen failed"
chmod 600 "$GOV_KEY" 2>/dev/null || true
"$GOV_BIN" pubkey --gov-key "$GOV_KEY" --program-id "$PROGRAM_ID"
echo "Write down the 'gov pk' line (public). Back up $GOV_KEY offline now."
