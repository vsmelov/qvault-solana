#!/usr/bin/env bash
# Later, after step 9 (and after every governed upgrade): OtterSec badge under the governance PDA.
# OtterSec reads the verify PDA ["otter_verify", upgrade authority, program]; the authority is now
# GOV_AUTH, so the PDA write is a governed action (SPEC §6.13): PQ-signed, 60 s delay, pinned to the
# OtterSec program's code hash and the exact instruction solana-verify builds.
#   1. fund GOV_AUTH with 0.01 SOL (it pays the PDA rent, ~0.004 SOL; a close refunds it there);
#   2. solana-verify export-pda-tx --uploader GOV_AUTH  -> base58 transaction (not sent);
#   3. qvault_gov propose-verify (signs, ~11 fees), wait the delay, execute-verify (1 fee);
#   4. solana-verify remote submit-job --uploader GOV_AUTH.
# Cost: 0.01 SOL moved to GOV_AUTH (stays there), ~13 fees. Moves SOL: run it yourself.
source /root/qv-gov-common.sh
[ "$(onchain_auth)" = "$GOV_AUTH" ] || die "the upgrade authority is not the governance PDA; use qv-gov-6-reverify.sh"
[ "$(onchain_hash)" = "$NEW_HASH" ] || die "on-chain hash is not NEW_HASH"
TX=$(solana-verify --url "$HELIUS_RPC_URL" export-pda-tx -b "$IMAGE" --program-id "$PROGRAM_ID" \
  --uploader "$GOV_AUTH" --library-name qvault --commit-hash "$GOV_COMMIT" --encoding base58 --compute-unit-price 0 \
  https://github.com/vsmelov/qvault-solana 2>/dev/null | tail -1)
[ -n "$TX" ] || die "export-pda-tx produced nothing"
echo "$TX" > /root/qvault-gov-pda-tx.b58
echo "gov authority: $(lamports "$GOV_AUTH") lamports; balance $(bal)"
dry
[ "$(lamports "$GOV_AUTH")" -ge 5000000 ] || solana transfer "${RPC[@]}" -k "$DEPLOYER" --with-compute-unit-price "$CU_PRICE" \
  "$GOV_AUTH" 0.01 --allow-unfunded-recipient 2>&1 | mask
gov propose-verify --payer "$DEPLOYER" --gov-key "$GOV_KEY" --pda-tx "$TX"
for i in $(seq 1 30); do
  if gov execute-verify --payer "$DEPLOYER" --pda-tx "$TX" | tee /root/qvault-gov-exec-verify.log | grep -q "gov_execute_verify:"; then break; fi
  tail -1 /root/qvault-gov-exec-verify.log; sleep 10
  [ "$i" = 30 ] && die "execute-verify never succeeded"
done
solana-verify --url "$HELIUS_RPC_URL" remote submit-job --program-id "$PROGRAM_ID" --uploader "$GOV_AUTH" 2>&1 | mask
echo "OtterSec: $(otter_status)"
echo "balance: $(bal)"
