#!/usr/bin/env bash
# Full rehearsal of the mainnet runbook (scripts/gov/RUNBOOK-governance.md, part A) against a
# cluster where the program already runs the OLD mainnet binary with AUTH_KP as its upgrade
# authority and ProgramData sized exactly to that binary (as on mainnet: 207,312 bytes).
# THROWAWAY KEYS ONLY. Never mainnet.
#
#   extend -> buffer -> Ed25519 upgrade -> hash check -> gov_init -> authority to the gov PDA
#   -> old key refused (upgrade, set-authority, close) -> governed no-op upgrade (60 s delay)
#   -> cancel returns a proposed buffer's rent -> OtterSec verify-PDA write by governance.
#
# Required environment:
#   RPC          cluster URL (http://127.0.0.1:8899 for solana-test-validator)
#   PROGRAM_ID   7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL
#   AUTH_KP      throwaway keypair: the current upgrade authority; pays everything
#   GOV_KEY      throwaway SLH-DSA governance key (qvault_keys.py keygen --out ...)
#   NEW_SO       the verifiable build to upgrade to
#   GOV_BIN      the qvault_gov binary
#   VERIFY_COMMIT a commit of github.com/vsmelov/qvault-solana (export-pda-tx clones it)
set -euo pipefail
: "${RPC:?}" "${PROGRAM_ID:?}" "${AUTH_KP:?}" "${GOV_KEY:?}" "${NEW_SO:?}" "${GOV_BIN:?}" "${VERIFY_COMMIT:?}"
IMAGE=solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd
gov() { "$GOV_BIN" "$@" --rpc "$RPC" --program-id "$PROGRAM_ID"; }
sol() { solana "$@" -u "$RPC" -k "$AUTH_KP"; }
# Prints the transaction signatures in a command's output (never fails).
sigs() { { grep -oE '[1-9A-HJ-NP-Za-km-z]{80,90}' || true; } | sed 's/^/  tx /'; }
hash_onchain() { solana-verify -u "$RPC" get-program-hash "$PROGRAM_ID" | tail -1; }
ME=$(solana address -k "$AUTH_KP")
GOV_AUTH=$(gov pubkey --gov-key "$GOV_KEY" | awk '/gov authority PDA/ {print $5}')
NEW_LEN=$(stat -c %s "$NEW_SO"); NEW_HASH=$(solana-verify get-executable-hash "$NEW_SO" | tail -1)

echo "== 0. before: old binary, Ed25519 authority $ME"
sol program show "$PROGRAM_ID"; echo "  on-chain hash $(hash_onchain)"
CUR=$(sol program show "$PROGRAM_ID" | awk -F': *' '/^Data Length/ {print $2}' | awk '{print $1}')

echo "== 2. extend by $((NEW_LEN - CUR)) bytes (rent $(( $(solana rent -u "$RPC" --lamports $((NEW_LEN + 45)) | awk '{print $3}') - $(solana rent -u "$RPC" --lamports $((CUR + 45)) | awk '{print $3}') )) lamports)"
sol program extend "$PROGRAM_ID" $((NEW_LEN - CUR)) | sigs

echo "== 3. write buffer ($NEW_LEN bytes) and check it"
BUF=$(sol program write-buffer "$NEW_SO" | awk '/^Buffer:/ {print $2}'); echo "  buffer $BUF"
sol program dump "$BUF" /tmp/qv-buf.so >/dev/null; cmp -n "$NEW_LEN" "$NEW_SO" /tmp/qv-buf.so && echo "  buffer holds NEW_SO"
echo "== 4. upgrade with the Ed25519 key"
sol program upgrade "$BUF" "$PROGRAM_ID" --upgrade-authority "$AUTH_KP" | sigs
echo "== 5. hash"
sleep 2; H=$(hash_onchain); echo "  on-chain $H"; [ "$H" = "$NEW_HASH" ] || { echo "FAIL: hash"; exit 1; }

echo "== 8. gov_init"
gov init --payer "$AUTH_KP" --gov-key "$GOV_KEY" | sigs
echo "== 9. upgrade authority -> governance PDA $GOV_AUTH"
sol program set-upgrade-authority "$PROGRAM_ID" --upgrade-authority "$AUTH_KP" --new-upgrade-authority "$GOV_AUTH" --skip-new-upgrade-authority-signer-check | sigs
echo "== 10. show"
sol program show "$PROGRAM_ID" | tee /tmp/qv-show.txt; grep -q "Authority: $GOV_AUTH" /tmp/qv-show.txt || { echo "FAIL: authority"; exit 1; }
gov status

echo "== old Ed25519 key is useless: upgrade, set-upgrade-authority and close must all fail"
BUF2=$(sol program write-buffer "$NEW_SO" | awk '/^Buffer:/ {print $2}')
if sol program upgrade "$BUF2" "$PROGRAM_ID" --upgrade-authority "$AUTH_KP" >/tmp/qv-old.txt 2>&1; then echo "FAIL: old key upgraded"; exit 1; fi; echo "  upgrade refused: $(grep -m1 -oiE 'incorrect authority|IncorrectAuthority|authority[^.]*' /tmp/qv-old.txt | head -1)"
if sol program set-upgrade-authority "$PROGRAM_ID" --upgrade-authority "$AUTH_KP" --new-upgrade-authority "$ME" >/tmp/qv-old.txt 2>&1; then echo "FAIL: old key re-authorised"; exit 1; fi; echo "  set-upgrade-authority refused"
if sol program close "$PROGRAM_ID" --authority "$AUTH_KP" --bypass-warning >/tmp/qv-old.txt 2>&1; then echo "FAIL: old key closed"; exit 1; fi; echo "  close refused"

echo "== governed no-op upgrade (same binary), 60 s delay"
sol program set-buffer-authority "$BUF2" --new-buffer-authority "$GOV_AUTH" | sigs
B0=$(solana balance -u "$RPC" --lamports "$ME" | awk '{print $1}')
gov propose-upgrade --payer "$AUTH_KP" --gov-key "$GOV_KEY" --buffer "$BUF2" | tee /tmp/qv-prop.txt | grep -E "gov_propose_upgrade|eta" | sed 's/^/  /'
if gov execute-upgrade --payer "$AUTH_KP" >/tmp/qv-early.txt 2>&1; then echo "FAIL: executed before eta"; exit 1; fi; echo "  early execute refused: $(grep -oE 'timelock[^;]*' /tmp/qv-early.txt | head -1)"
for i in $(seq 1 30); do
  if gov execute-upgrade --payer "$AUTH_KP" >/tmp/qv-exec.txt 2>&1; then grep gov_execute_upgrade /tmp/qv-exec.txt | sed 's/^/  /'; break; fi
  sleep 5; [ "$i" = 30 ] && { echo "FAIL: never executable"; tail -3 /tmp/qv-exec.txt; exit 1; }
done
sleep 2; H=$(hash_onchain); [ "$H" = "$NEW_HASH" ] && echo "  hash unchanged after the no-op upgrade: $H"
echo "  deployer got the buffer rent back: $(( $(solana balance -u "$RPC" --lamports "$ME" | awk '{print $1}') - B0 )) lamports net of fees"

echo "== cancel returns a proposed buffer's rent (review fix)"
BUF3=$(sol program write-buffer "$NEW_SO" | awk '/^Buffer:/ {print $2}')
sol program set-buffer-authority "$BUF3" --new-buffer-authority "$GOV_AUTH" >/dev/null
sleep 2
gov propose-upgrade --payer "$AUTH_KP" --gov-key "$GOV_KEY" --buffer "$BUF3" | grep gov_propose_upgrade | sed 's/^/  /'
R3=$(solana balance -u "$RPC" --lamports "$BUF3" | awk '{print $1}')
gov cancel --payer "$AUTH_KP" --gov-key "$GOV_KEY" | grep gov_cancel | sed 's/^/  /'
solana account -u "$RPC" "$BUF3" >/dev/null 2>&1 && { echo "FAIL: buffer still exists"; exit 1; }
echo "  buffer $BUF3 closed, $R3 lamports back to the deployer"

echo "== OtterSec verify PDA written by governance"
sol transfer "$GOV_AUTH" 0.01 --allow-unfunded-recipient | sigs
TX=$(solana-verify -u "$RPC" export-pda-tx -b "$IMAGE" --program-id "$PROGRAM_ID" --uploader "$GOV_AUTH" \
  --library-name qvault --commit-hash "$VERIFY_COMMIT" --encoding base58 --compute-unit-price 0 \
  https://github.com/vsmelov/qvault-solana 2>/dev/null | tail -1)
echo "  export-pda-tx: ${#TX} base58 chars"
gov propose-verify --payer "$AUTH_KP" --gov-key "$GOV_KEY" --pda-tx "$TX" | grep -E "verify program code|ix data|verify PDA|gov_propose_verify" | sed 's/^/  /'
if gov execute-verify --payer "$AUTH_KP" --pda-tx "$TX" >/tmp/qv-vearly.txt 2>&1; then echo "FAIL: verify executed before eta"; exit 1; fi; echo "  early execute-verify refused"
for i in $(seq 1 30); do
  if gov execute-verify --payer "$AUTH_KP" --pda-tx "$TX" >/tmp/qv-vexec.txt 2>&1; then grep gov_execute_verify /tmp/qv-vexec.txt | sed 's/^/  /'; break; fi
  sleep 5; [ "$i" = 30 ] && { echo "FAIL: verify never executable"; tail -3 /tmp/qv-vexec.txt; exit 1; }
done
solana-verify -u "$RPC" get-program-pda --program-id "$PROGRAM_ID" --signer "$GOV_AUTH" 2>&1 | tail -8 | sed 's/^/  /'
gov status
echo "REHEARSAL DONE"
