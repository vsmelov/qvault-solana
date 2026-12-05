#!/usr/bin/env bash
# Rehearsal of the whole governance flow (SPEC-qvault-solana-v1 §6) against one
# cluster: local test validator or devnet. THROWAWAY KEYS ONLY. Never mainnet.
#
# Required environment:
#   RPC          cluster URL (http://127.0.0.1:8899, https://api.devnet.solana.com)
#   PROGRAM_ID   the program id (the build under test is compiled for 7cU6G8HM…)
#   AUTH_KP      keypair file of the CURRENT upgrade authority; pays everything
#   GOV_KEY      SLH-DSA governance key file (qvault_keys.py keygen --out …)
#   NEW_SO       the .so to upgrade to (any valid build of the program)
#   GOV_BIN      path of the built qvault_gov binary
# Optional: CHECK_MOCK=1   NEW_SO is the mock-verify build; prove it is live by
#                          a real signature being rejected with BadSignature.
set -euo pipefail
: "${RPC:?}" "${PROGRAM_ID:?}" "${AUTH_KP:?}" "${GOV_KEY:?}" "${NEW_SO:?}" "${GOV_BIN:?}"

gov() { "$GOV_BIN" "$@" --rpc "$RPC" --program-id "$PROGRAM_ID"; }
sol() { solana "$@" -u "$RPC" -k "$AUTH_KP"; }
GOV_AUTH=$(gov pubkey --gov-key "$GOV_KEY" | awk '/gov authority PDA/ {print $5}')

echo "== 0. before"; gov status
echo "== 2. gov_init (only the current upgrade authority can)"
gov init --payer "$AUTH_KP" --gov-key "$GOV_KEY"
echo "== 3. move the upgrade authority to the governance PDA $GOV_AUTH"
sol program set-upgrade-authority "$PROGRAM_ID" --new-upgrade-authority "$GOV_AUTH" --skip-new-upgrade-authority-signer-check
echo "== 4. verify"
sol program show "$PROGRAM_ID" | tee /tmp/qvault-show.txt
grep -q "Authority: $GOV_AUTH" /tmp/qvault-show.txt || { echo "FAIL: authority is not the governance PDA"; exit 1; }
gov status

echo "== buffer with the new code, authority = governance PDA"
BUF=$(sol program write-buffer "$NEW_SO" | awk '/Buffer:/ {print $2}')
sol program set-buffer-authority "$BUF" --new-buffer-authority "$GOV_AUTH"
echo "== old Ed25519 key can no longer upgrade (must fail)"
if sol program upgrade "$BUF" "$PROGRAM_ID" --upgrade-authority "$AUTH_KP" 2>/tmp/qvault-old.txt; then echo "FAIL: the old key upgraded the program"; exit 1; fi
tail -2 /tmp/qvault-old.txt

echo "== propose"; gov propose-upgrade --payer "$AUTH_KP" --gov-key "$GOV_KEY" --buffer "$BUF"
echo "== execute before eta (must fail)"
if gov execute-upgrade --payer "$AUTH_KP"; then echo "FAIL: executed before eta"; exit 1; fi

echo "== wait for eta, then execute (permissionless: any fee payer)"
for i in $(seq 1 40); do
  if gov execute-upgrade --payer "$AUTH_KP" 2>/tmp/qvault-exec.txt; then break; fi
  tail -1 /tmp/qvault-exec.txt; sleep 5
  [ "$i" = 40 ] && { echo "FAIL: never executable"; exit 1; }
done
sol program show "$PROGRAM_ID"
echo "== the on-chain code is the proposed code"
sol program dump "$PROGRAM_ID" /tmp/qvault-dump.so >/dev/null
SZ=$(stat -c %s "$NEW_SO"); cmp -n "$SZ" "$NEW_SO" /tmp/qvault-dump.so && echo "OK: first $SZ bytes identical"

if [ "${CHECK_MOCK:-0}" = 1 ]; then
  echo "== new code is live: a real signature must now be rejected by the mock build (BadSignature = 0x1772)"
  # The upgraded program becomes visible one slot after the upgrade; the first
  # transactions can fail with "Program is not deployed". Retry for ~30 s.
  NEWPK=0x$(printf '11%.0s' $(seq 1 32))
  for i in $(seq 1 15); do
    gov propose-rotate --payer "$AUTH_KP" --gov-key "$GOV_KEY" --new-pk "$NEWPK" >/tmp/qvault-mock.txt 2>&1 && { echo "FAIL: mock build accepted a real signature"; exit 1; }
    if grep -q "0x1772" /tmp/qvault-mock.txt; then grep -E "mock-verify build|Error Code" /tmp/qvault-mock.txt | cut -c1-160; echo "OK: the new (mock) code runs"; break; fi
    sleep 2
    [ "$i" = 15 ] && { echo "FAIL: new code not live"; tail -3 /tmp/qvault-mock.txt; exit 1; }
  done
fi
echo "REHEARSAL DONE"
