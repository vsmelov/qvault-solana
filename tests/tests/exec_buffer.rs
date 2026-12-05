//! `execute_from_buffer` on LiteSVM (docs/EXEC-FROM-BUFFER.md §9).
//!
//! The signed action lives in an action buffer, the signature in the usual
//! signature buffer, and the final transaction only references them. Each
//! test names the requirement it covers. CU and size figures are printed
//! with `--nocapture` (lines starting with `[cu]` / `[size]` / `[upload]`).
//!
//! `cargo test -p qvault-tests --release --test exec_buffer -- --test-threads=1 --nocapture`

use qvault_tests::*;
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::AddressLookupTableAccount;
use solana_signer::Signer;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const DEADLINE: i64 = NOW + 3_600;
const ACTION_PDA_VECTOR: &str = "FJ9o4k8pmSLPpqfrKT1nUcxTzbT2sqBRqpTtojcezJTL";
const ACTION_PDA_BUMP_VECTOR: u8 = 254;
const MAX_CU: u32 = 1_400_000;

// ------------------------------------------------------------------ helpers

fn setup_vault(env: &mut Env, label: &str, deposit: u64) -> (PqKey, Address, Address) {
    let key = PqKey::from_label(label);
    let state = env.init_vault(&key.pk);
    let (authority, _) = authority_pda(&state);
    if deposit > 0 {
        ok(env.send(&[system_transfer(&env.payer.pubkey(), &authority, deposit)], &[]));
    }
    (key, state, authority)
}

/// A mint (payer = mint authority) and a token account owned by `owner` holding `amount`.
fn setup_token(env: &mut Env, token_program: &Address, owner: &Address, amount: u64) -> (Address, Address) {
    let mint = Keypair::new();
    let account = Keypair::new();
    let payer = env.payer.pubkey();
    let mint_rent = env.svm.minimum_balance_for_rent_exemption(82);
    let acc_rent = env.svm.minimum_balance_for_rent_exemption(165);
    let ixs = vec![
        system_create_account(&payer, &mint.pubkey(), mint_rent, 82, token_program),
        token_init_mint2(token_program, &mint.pubkey(), 6, &payer),
        system_create_account(&payer, &account.pubkey(), acc_rent, 165, token_program),
        token_init_account3(token_program, &account.pubkey(), &mint.pubkey(), owner),
        token_mint_to(token_program, &mint.pubkey(), &account.pubkey(), &payer, amount),
    ];
    ok(env.send(&ixs, &[&mint, &account]));
    (mint.pubkey(), account.pubkey())
}

/// A token account for `mint` owned by `owner`.
fn token_account(env: &mut Env, token_program: &Address, mint: &Address, owner: &Address) -> Address {
    let account = Keypair::new();
    let rent = env.svm.minimum_balance_for_rent_exemption(165);
    let payer = env.payer.pubkey();
    let ixs = vec![
        system_create_account(&payer, &account.pubkey(), rent, 165, token_program),
        token_init_account3(token_program, &account.pubkey(), mint, owner),
    ];
    ok(env.send(&ixs, &[&account]));
    account.pubkey()
}

fn withdraw_ixs(authority: &Address, to: &Address, lamports: u64) -> Vec<CpiInstruction> {
    vec![CpiInstruction::from_ix(&system_transfer(authority, to, lamports))]
}

/// SPL Memo with `authority` as its (PDA) signer.
fn memo(authority: &Address, text: &[u8]) -> Instruction {
    Instruction { program_id: MEMO_PROGRAM_ID, accounts: vec![AccountMeta::new_readonly(*authority, true)], data: text.to_vec() }
}

/// What a wallet holds after signing and uploading a buffered action.
struct Prepared {
    sig_buffer: Address,
    upload: ActionUpload,
    payload: Vec<u8>,
}

/// Signs `ixs` for `execute_from_buffer` (tag 3, current nonce, `executor`),
/// then uploads the signature and the payload with `writer` as fee payer.
fn prepare(env: &mut Env, key: &PqKey, state: &Address, ixs: &[CpiInstruction], writer: &Keypair, executor: &Address) -> Prepared {
    let nonce = env.vault(state).nonce;
    let payload = payload_bytes(ixs);
    let sig = key.sign(&execute_from_buffer_digest(state, nonce, DEADLINE, executor, &payload));
    let (sig_buffer, _) = env.upload_sig(state, writer, &sig);
    let upload = env.upload_action(state, writer, &payload);
    Prepared { sig_buffer, upload, payload }
}

/// The final transaction's instructions: budget, execute_from_buffer, and
/// (optionally) close_action_buffer by the writer, which gets the rent back.
fn final_ixs(state: &Address, p: &Prepared, executor: &Address, writer: &Address, ixs: &[CpiInstruction], close: bool) -> Vec<Instruction> {
    let mut v = vec![cu_limit(MAX_CU), cu_price(1)];
    v.push(Env::ix_execute_from_buffer(state, &p.sig_buffer, &p.upload.buffer, executor, DEADLINE, ixs));
    if close {
        v.push(Env::ix_close_action_buffer(writer, &p.upload.buffer));
    }
    v
}

/// Prints the transaction's CU and the verifier's share of it.
fn print_cu(label: &str, meta: &litesvm::types::TransactionMetadata) {
    println!("[cu] {label}: total {} CU, verify {:?} CU", meta.compute_units_consumed, verify_cu_from_logs(&meta.logs));
}

// ------------------------------------------------------------------- basics

/// A buffered System transfer executes; the final transaction also closes the
/// action buffer (rent back to the writer). CU compared with inline `execute`.
#[test]
fn buffered_withdraw_and_close_in_final_tx() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-withdraw", 2 * LAMPORTS_PER_SOL);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, LAMPORTS_PER_SOL / 2);
    let p = prepare(&mut env, &key, &state, &ixs, &writer, &writer.pubkey());
    assert_eq!(p.upload.txs, 1, "a 106-byte payload fits in the opening transaction");

    let rent = env.lamports(&p.upload.buffer);
    let before = env.lamports(&writer.pubkey());
    let ixs_final = final_ixs(&state, &p, &writer.pubkey(), &writer.pubkey(), &ixs, true);
    let tx = env.build_tx_as(&writer, &ixs_final);
    println!("[size] final legacy tx for a System transfer: {} bytes", legacy_size(&tx));
    env.svm.expire_blockhash();
    let meta = ok(env.svm.send_transaction(env.build_tx_as(&writer, &ixs_final)));
    print_cu("execute_from_buffer(System transfer) + close_action_buffer", &meta);

    assert_eq!(env.lamports(&recipient), LAMPORTS_PER_SOL / 2);
    assert_eq!(env.vault(&state).nonce, 1);
    assert_eq!(env.lamports(&p.upload.buffer), 0, "action buffer closed");
    // One signature at 5,000 lamports, priority 1 µlamport/CU × 1.4M CU = 1.4 lamports, rounded up.
    let fee = 5_000 + (MAX_CU as u64).div_ceil(1_000_000);
    assert_eq!(env.lamports(&writer.pubkey()), before + rent - fee);
    assert!(env.lamports(&p.sig_buffer) > 0, "the signature buffer stays for reuse, as with execute");

    // Inline execute of the same kind of action, for comparison.
    let ixs2 = withdraw_ixs(&authority, &recipient, 1);
    let inline = ok(env.sign_and_execute(&key, &state, DEADLINE, &ixs2));
    print_cu("inline execute(System transfer)", &inline);
    assert_eq!(env.vault(&state).nonce, 2);
}

/// "a buffered action with a large payload, e.g. ~40 accounts / 2 KB,
/// executes": four CPIs (System transfer carrying 38 extra accounts, SPL
/// TransferChecked, ATA CreateIdempotent, Memo), 50 signed metas, 2.4 KB.
/// Inline it cannot work at all; buffered, the final v0 transaction takes
/// every CPI account from a lookup table.
#[test]
fn buffered_large_action_40_accounts() {
    let mut env = Env::new();
    env.svm.warp_to_slot(100); // lookup-table addresses become usable after their extension slot
    env.set_time(NOW);
    let (key, state, authority) = setup_vault(&mut env, "buf-large", 2 * LAMPORTS_PER_SOL);
    let (mint, vault_tokens) = setup_token(&mut env, &TOKEN_PROGRAM_ID, &authority, 1_000_000);
    let bob = Address::new_unique();
    let bob_tokens = token_account(&mut env, &TOKEN_PROGRAM_ID, &mint, &bob);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();

    let extras: Vec<Address> = (0..38).map(|_| Address::new_unique()).collect();
    let mut transfer = system_transfer(&authority, &recipient, 3_000_000);
    transfer.accounts.extend(extras.iter().map(|a| AccountMeta::new_readonly(*a, false)));
    let ixs = vec![
        CpiInstruction::from_ix(&transfer),
        CpiInstruction::from_ix(&token_transfer_checked(&TOKEN_PROGRAM_ID, &vault_tokens, &mint, &bob_tokens, &authority, 123_456, 6)),
        CpiInstruction::from_ix(&ata_create_idempotent(&authority, &bob, &mint, &TOKEN_PROGRAM_ID)),
        CpiInstruction::from_ix(&memo(&authority, "route: SOL -> USDC via 3 pools, min out 123456; ".repeat(12).as_bytes())),
    ];
    let metas: usize = ixs.iter().map(|ix| ix.accounts.len()).sum();
    let p = prepare(&mut env, &key, &state, &ixs, &writer, &writer.pubkey());
    println!(
        "[upload] payload {} bytes ({} CPIs, {metas} signed metas): {} action txs (first chunk {} B, then {} B), max tx {} B",
        p.payload.len(),
        ixs.len(),
        p.upload.txs,
        p.upload.first_chunk,
        p.upload.chunk,
        p.upload.max_tx_size
    );
    assert!(metas >= 40 && p.payload.len() >= 2_000);

    // Inline: the payload alone is larger than a transaction.
    let inline_ix = Env::ix_execute(&state, &p.sig_buffer, DEADLINE, &ixs);
    let inline_size = env.legacy_size_of(&writer, &[cu_limit(MAX_CU), inline_ix]);
    println!("[size] inline execute (legacy) would be {inline_size} bytes > {PACKET_DATA_SIZE}");
    assert!(inline_size > PACKET_DATA_SIZE);

    // Buffered: a v0 transaction with every CPI account in one lookup table.
    let mut table_keys: Vec<Address> = vec![
        authority, SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID, ATA_PROGRAM_ID, MEMO_PROGRAM_ID, recipient, vault_tokens, mint, bob_tokens, bob,
        ata_address(&bob, &mint, &TOKEN_PROGRAM_ID),
    ];
    table_keys.extend(&extras);
    let table = env.add_lookup_table(&table_keys);
    let ixs_final = final_ixs(&state, &p, &writer.pubkey(), &writer.pubkey(), &ixs, true);
    let legacy = env.legacy_size_of(&writer, &ixs_final);
    let (res, size) = env.send_v0(&writer, &ixs_final, &[&writer], &[table]);
    println!("[size] final tx: v0 + 1 lookup table {size} bytes (legacy would be {legacy})");
    assert!(size <= PACKET_DATA_SIZE);
    let meta = ok(res);
    print_cu("execute_from_buffer(4 CPIs, 50 metas, 2.4 KB) + close", &meta);

    assert_eq!(env.lamports(&recipient), 3_000_000);
    assert_eq!(token_amount(&env.svm.get_account(&bob_tokens).unwrap().data), 123_456);
    assert!(env.svm.get_account(&ata_address(&bob, &mint, &TOKEN_PROGRAM_ID)).is_some());
    assert_eq!(env.vault(&state).nonce, 1);
    assert_eq!(env.lamports(&p.upload.buffer), 0);
}

// ---------------------------------------------------------------- tampering

/// "tampered buffer bytes → rejected": every byte of the payload is bound by
/// the signature. Changing an amount, or a recipient (with matching outer
/// accounts), fails verification; a non-canonical byte is refused before it;
/// a relayer's own buffer with another payload fails; restoring the bytes works.
#[test]
fn tampered_action_buffer_rejected() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-tamper", 2 * LAMPORTS_PER_SOL);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 1_000_000);
    let p = prepare(&mut env, &key, &state, &ixs, &writer, &writer.pubkey());
    let w = writer.pubkey();
    let exec = |ixs: &[CpiInstruction]| final_ixs(&state, &p, &w, &w, ixs, false);
    // Payload layout: n(4) ‖ program(32) ‖ n_acc(4) ‖ from(34) ‖ to(34) ‖ len(4) ‖ data(12: u32 2 ‖ u64 lamports).
    let amount_at = 4 + 32 + 4 + 2 * 34 + 4 + 4;
    let to_at = 4 + 32 + 4 + 34;

    // 1. Amount changed in the buffer (outer accounts unchanged): BadSignature.
    let mut tampered = ixs.clone();
    tampered[0].data[4] ^= 0x01;
    let patched = payload_bytes(&tampered);
    assert_eq!(patched[amount_at], p.payload[amount_at] ^ 0x01);
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &p.upload.buffer, amount_at as u32, &patched[amount_at..amount_at + 1])]));
    assert_qerr(&env.send_as(&writer, &exec(&ixs)), QErr::BadSignature);

    // 2. Recipient swapped in the buffer, and the outer accounts follow the buffer: BadSignature.
    let thief = Address::new_unique();
    let mut stolen = ixs.clone();
    stolen[0].accounts[1].pubkey = thief.to_bytes();
    let patched = payload_bytes(&stolen);
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &p.upload.buffer, 0, &patched)]));
    assert_qerr(&env.send_as(&writer, &exec(&stolen)), QErr::BadSignature);
    // ... and with the outer accounts of the signed action, the account check catches it first.
    assert_qerr(&env.send_as(&writer, &exec(&ixs)), QErr::AccountMismatch);

    // 3. A non-canonical bool (is_writable = 2) is refused before verification.
    let mut bad = p.payload.clone();
    bad[to_at + 33] = 2;
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &p.upload.buffer, 0, &bad)]));
    assert_qerr(&env.send_as(&writer, &exec(&ixs)), QErr::ActionPayloadMalformed);

    // 4. A relayer substitutes its own complete action buffer (different payload, same signature): BadSignature.
    let relayer = env.funded_keypair(LAMPORTS_PER_SOL);
    let other = withdraw_ixs(&authority, &thief, 1_000_000);
    let up = env.upload_action(&state, &relayer, &payload_bytes(&other));
    let mut swap = vec![cu_limit(MAX_CU)];
    swap.push(Env::ix_execute_from_buffer(&state, &p.sig_buffer, &up.buffer, &relayer.pubkey(), DEADLINE, &other));
    assert_qerr(&env.send_as(&relayer, &swap), QErr::BadSignature);

    // Nothing moved; restoring the signed bytes makes the original action work.
    assert_eq!(env.vault(&state).nonce, 0);
    assert_eq!(env.lamports(&thief), 0);
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &p.upload.buffer, 0, &p.payload)]));
    ok(env.send_as(&writer, &exec(&ixs)));
    assert_eq!(env.lamports(&recipient), 1_000_000);
    assert_eq!(env.vault(&state).nonce, 1);
}

// ------------------------------------------------------------------ owners

/// "the wrong buffer owner → rejected": another key can neither write nor
/// close the buffer; a look-alike account owned by another program, a forged
/// qvault-owned account at a non-PDA address, another vault's buffer, and a
/// signature buffer in the action-buffer slot (and back) are all refused.
#[test]
fn wrong_buffer_owner_rejected() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-owner", 2 * LAMPORTS_PER_SOL);
    let alice = env.funded_keypair(LAMPORTS_PER_SOL);
    let mallory = env.funded_keypair(LAMPORTS_PER_SOL);
    let a = alice.pubkey();
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let p = prepare(&mut env, &key, &state, &ixs, &alice, &a);
    let buf = p.upload.buffer;

    // Mallory writes into / closes Alice's action buffer.
    let w = Env::ix_write_action_buffer(&mallory.pubkey(), &buf, 0, &[0]);
    assert_qerr(&env.send_as(&mallory, &[w]), QErr::WrongWriter);
    assert_qerr(&env.send_as(&mallory, &[Env::ix_close_action_buffer(&mallory.pubkey(), &buf)]), QErr::WrongWriter);

    let exec_with = |action: &Address, sig: &Address| {
        vec![cu_limit(MAX_CU), Env::ix_execute_from_buffer(&state, sig, action, &a, DEADLINE, &ixs)]
    };
    let real = env.svm.get_account(&buf).unwrap();

    // Byte-identical copy owned by the System program / the Token program at another address.
    for owner in [SYSTEM_PROGRAM_ID, TOKEN_PROGRAM_ID] {
        let fake = Address::new_unique();
        env.svm.set_account(fake, Account { owner, ..real.clone() }).unwrap();
        assert_custom_err(&env.send_as(&alice, &exec_with(&fake, &p.sig_buffer)), ANCHOR_ACCOUNT_OWNED_BY_WRONG_PROGRAM);
    }
    // Byte-identical copy owned by qvault at a non-PDA address (cannot be created on-chain; checks the seeds).
    let forged = Address::new_unique();
    env.svm.set_account(forged, real.clone()).unwrap();
    assert_qerr(&env.send_as(&alice, &exec_with(&forged, &p.sig_buffer)), QErr::BufferVaultMismatch);

    // Another vault's action buffer with the same payload.
    let (_, state_b, _) = setup_vault(&mut env, "buf-owner-b", 0);
    let up_b = env.upload_action(&state_b, &alice, &p.payload);
    assert_qerr(&env.send_as(&alice, &exec_with(&up_b.buffer, &p.sig_buffer)), QErr::BufferVaultMismatch);

    // Type confusion: the signature buffer as action buffer, and the action buffer as signature buffer.
    assert_custom_err(&env.send_as(&alice, &exec_with(&p.sig_buffer, &p.sig_buffer)), ANCHOR_ACCOUNT_DISCRIMINATOR_MISMATCH);
    assert_custom_err(&env.send_as(&alice, &exec_with(&buf, &buf)), ANCHOR_ACCOUNT_DISCRIMINATOR_MISMATCH);
    // ... and an action buffer passed to the inline execute / rotate as signature buffer.
    let inline = Env::ix_execute(&state, &buf, DEADLINE, &ixs);
    assert_custom_err(&env.send_as(&alice, &[cu_limit(MAX_CU), inline]), ANCHOR_ACCOUNT_DISCRIMINATOR_MISMATCH);

    // Mallory cannot close it, Alice can: the rent goes to Alice.
    assert_eq!(env.vault(&state).nonce, 0);
    ok(env.send_as(&alice, &exec_with(&buf, &p.sig_buffer)));
    let rent = env.lamports(&buf);
    let before = env.lamports(&a);
    ok(env.send(&[Env::ix_close_action_buffer(&a, &buf)], &[&alice]));
    assert_eq!(env.lamports(&a), before + rent);
}

// ------------------------------------------------------------------ replay

/// "replay → rejected", including across modes: the same final transaction
/// twice; a tag-1 (inline) signature in the buffered path; a tag-3 signature
/// in the inline path, for byte-identical CPIs.
#[test]
fn replay_and_cross_mode_rejected() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-replay", 2 * LAMPORTS_PER_SOL);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let w = writer.pubkey();
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 100_000_000);

    // Cross-mode, before anything ran (nonce 0).
    // a) An inline (tag 1) signature over these CPIs, used by execute_from_buffer.
    let inline_sig = key.sign(&execute_digest(&state, 0, DEADLINE, &ixs));
    let (sig_buf, _) = env.upload_sig(&state, &writer, &inline_sig);
    let up = env.upload_action(&state, &writer, &payload_bytes(&ixs));
    let buffered = vec![cu_limit(MAX_CU), Env::ix_execute_from_buffer(&state, &sig_buf, &up.buffer, &w, DEADLINE, &ixs)];
    assert_qerr(&env.send_as(&writer, &buffered), QErr::BadSignature);
    // b) A buffered (tag 3) signature, used by the inline execute.
    let buf_sig = key.sign(&execute_from_buffer_digest(&state, 0, DEADLINE, &w, &payload_bytes(&ixs)));
    env.upload_sig(&state, &writer, &buf_sig);
    let inline = vec![cu_limit(MAX_CU), Env::ix_execute(&state, &sig_buf, DEADLINE, &ixs)];
    assert_qerr(&env.send_as(&writer, &inline), QErr::BadSignature);
    assert_eq!(env.vault(&state).nonce, 0);

    // The buffered signature in its own mode works once ...
    ok(env.send_as(&writer, &buffered));
    assert_eq!(env.lamports(&recipient), 100_000_000);
    // ... and never again (fresh blockhash, buffers untouched): the nonce moved on.
    assert_qerr(&env.send_as(&writer, &buffered), QErr::BadSignature);
    assert_eq!(env.lamports(&recipient), 100_000_000);
    assert_eq!(env.vault(&state).nonce, 1);
}

/// The signature binds the executor: another fee payer cannot trigger the
/// buffered action although both buffers are public; the bound key must sign.
#[test]
fn executor_is_bound() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-executor", 2 * LAMPORTS_PER_SOL);
    let wallet = env.funded_keypair(LAMPORTS_PER_SOL);
    let searcher = env.funded_keypair(LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 1_000_000);
    let p = prepare(&mut env, &key, &state, &ixs, &wallet, &wallet.pubkey());

    // The searcher submits the public buffers as executor.
    let steal = final_ixs(&state, &p, &searcher.pubkey(), &searcher.pubkey(), &ixs, false);
    assert_qerr(&env.send_as(&searcher, &steal), QErr::BadSignature);
    // The searcher names the wallet as executor but cannot make it sign.
    let mut unsigned = Env::ix_execute_from_buffer(&state, &p.sig_buffer, &p.upload.buffer, &wallet.pubkey(), DEADLINE, &ixs);
    unsigned.accounts[4].is_signer = false;
    let res = env.send_as(&searcher, &[cu_limit(MAX_CU), unsigned]);
    assert_custom_err(&res, 3010); // Anchor AccountNotSigner
    assert_eq!(env.vault(&state).nonce, 0);

    // The bound executor does it, paid by a different fee payer (relayer) as long as it signs.
    let ix = Env::ix_execute_from_buffer(&state, &p.sig_buffer, &p.upload.buffer, &wallet.pubkey(), DEADLINE, &ixs);
    ok(env.send(&[cu_limit(MAX_CU), ix], &[&wallet]));
    assert_eq!(env.lamports(&recipient), 1_000_000);
}

// ------------------------------------------------------------------ bounds

/// Length limits at open; gap, overflow and incomplete buffers; a second open
/// of the same PDA; the deadline.
#[test]
fn action_buffer_bounds_and_deadline() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-bounds", 2 * LAMPORTS_PER_SOL);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let w = writer.pubkey();
    let buf = action_buffer_pda(&state, &w).0;

    for bad in [0u32, 3, MAX_ACTION_PAYLOAD as u32 + 1, u32::MAX] {
        assert_qerr(&env.send_as(&writer, &[Env::ix_open_action_buffer(&state, &w, bad)]), QErr::ActionLengthInvalid);
    }
    // The largest buffer opens (10,240-byte account).
    ok(env.send_as(&writer, &[Env::ix_open_action_buffer(&state, &w, MAX_ACTION_PAYLOAD as u32)]));
    assert_eq!(env.svm.get_account(&buf).unwrap().data.len(), 10_240);
    // A second open of the same PDA fails (account in use).
    assert!(env.send_as(&writer, &[Env::ix_open_action_buffer(&state, &w, 100)]).is_err());
    ok(env.send_as(&writer, &[Env::ix_close_action_buffer(&w, &buf)]));

    // Gap, overflow, incomplete.
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let payload = payload_bytes(&ixs);
    let sig = key.sign(&execute_from_buffer_digest(&state, 0, DEADLINE, &w, &payload));
    let (sig_buf, _) = env.upload_sig(&state, &writer, &sig);
    ok(env.send_as(&writer, &[Env::ix_open_action_buffer(&state, &w, payload.len() as u32)]));
    assert_qerr(&env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &buf, 1, &payload[1..])]), QErr::ActionBufferGap);
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &buf, 0, &payload[..payload.len() - 1])]));
    let exec = vec![cu_limit(MAX_CU), Env::ix_execute_from_buffer(&state, &sig_buf, &buf, &w, DEADLINE, &ixs)];
    assert_qerr(&env.send_as(&writer, &exec), QErr::ActionBufferIncomplete);
    let over = Env::ix_write_action_buffer(&w, &buf, payload.len() as u32 - 1, &[payload[payload.len() - 1], 0]);
    assert_qerr(&env.send_as(&writer, &[over]), QErr::ActionBufferOverflow);
    ok(env.send_as(&writer, &[Env::ix_write_action_buffer(&w, &buf, payload.len() as u32 - 1, &payload[payload.len() - 1..])]));

    // Deadline (inclusive), then success.
    env.set_time(DEADLINE + 1);
    assert_qerr(&env.send_as(&writer, &exec), QErr::Expired);
    env.set_time(DEADLINE);
    ok(env.send_as(&writer, &exec));
    assert_eq!(env.vault(&state).nonce, 1);
}

/// "inline execute still works" on the same vault, interleaved with buffered
/// actions; the nonce is shared. (The whole `qvault.rs` suite also runs
/// against this binary.)
#[test]
fn inline_and_buffered_share_the_nonce() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buf-mixed", 2 * LAMPORTS_PER_SOL);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let r = Address::new_unique();
    ok(env.sign_and_execute(&key, &state, DEADLINE, &withdraw_ixs(&authority, &r, 1_000_000)));
    let ixs = withdraw_ixs(&authority, &r, 2_000_000);
    let p = prepare(&mut env, &key, &state, &ixs, &writer, &writer.pubkey());
    let w = writer.pubkey();
    ok(env.send_as(&writer, &final_ixs(&state, &p, &w, &w, &ixs, true)));
    ok(env.sign_and_execute(&key, &state, DEADLINE, &withdraw_ixs(&authority, &r, 4_000_000)));
    assert_eq!(env.lamports(&r), 7_000_000);
    assert_eq!(env.vault(&state).nonce, 3);
}

// ------------------------------------------------------------------ limits

/// Runs one buffered action with a fresh writer; returns the result and the payload size.
fn run_buffered(
    env: &mut Env,
    key: &PqKey,
    state: &Address,
    ixs: &[CpiInstruction],
    tables: &[AddressLookupTableAccount],
) -> (Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata>, usize, usize) {
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let w = writer.pubkey();
    let p = prepare(env, key, state, ixs, &writer, &w);
    let ixs_final = final_ixs(state, &p, &w, &w, ixs, true);
    let (res, size) = env.send_v0(&writer, &ixs_final, &[&writer], tables);
    (res, p.payload.len(), size)
}

fn outcome(res: &Result<litesvm::types::TransactionMetadata, litesvm::types::FailedTransactionMetadata>) -> String {
    match res {
        Ok(m) => format!("OK, {} CU", m.compute_units_consumed),
        Err(f) => {
            let last = f.meta.logs.iter().rev().find(|l| !l.contains("consumed")).cloned().unwrap_or_default();
            format!("FAILED {:?}: {last}", f.err)
        }
    }
}

/// Limits: the largest payload (one Memo CPI with ~10.1 KB of data), the most
/// metas in one CPI, and many CPIs in one action. Prints what passes; asserts
/// the targets the design relies on.
#[test]
fn limits_max_payload_metas_and_cpis() {
    let mut env = Env::new();
    env.svm.warp_to_slot(100);
    env.set_time(NOW);
    let (key, state, authority) = setup_vault(&mut env, "buf-limits", 50 * LAMPORTS_PER_SOL);
    let base = env.add_lookup_table(&[authority, SYSTEM_PROGRAM_ID, MEMO_PROGRAM_ID]);

    // 1. Largest payload: Memo data = 10,188 − (4 + 32 + 4 + 34 + 4) = 10,110 bytes.
    for data_len in [4_000usize, 8_000, 10_110] {
        let text = vec![b'q'; data_len];
        let ixs = vec![CpiInstruction::from_ix(&memo(&authority, &text))];
        let (res, len, size) = run_buffered(&mut env, &key, &state, &ixs, &[base.clone()]);
        println!("[limit] payload {len} B (1 Memo CPI, {data_len} B data), final tx {size} B: {}", outcome(&res));
        if data_len == 10_110 {
            assert_eq!(len, MAX_ACTION_PAYLOAD);
        }
        ok(res);
    }

    // 2. Metas in one CPI: a System transfer carrying extra read-only accounts
    //    (8 distinct extras, repeated, so the transaction stays under its account limit).
    let extras: Vec<Address> = (0..8).map(|_| Address::new_unique()).collect();
    let mut keys = vec![authority, SYSTEM_PROGRAM_ID];
    keys.extend(&extras);
    let table = env.add_lookup_table(&keys);
    let mut best_metas = 0;
    for n_metas in [64usize, 128, 200, 249, 250, 255] {
        let recipient = Address::new_unique();
        let mut t = system_transfer(&authority, &recipient, 1_000_000);
        for i in 0..n_metas - 2 {
            t.accounts.push(AccountMeta::new_readonly(extras[i % extras.len()], false));
        }
        let ixs = vec![CpiInstruction::from_ix(&t)];
        let (res, len, size) = run_buffered(&mut env, &key, &state, &ixs, &[table.clone()]);
        println!("[limit] 1 CPI with {n_metas} metas, payload {len} B, final tx {size} B: {}", outcome(&res));
        if res.is_ok() {
            best_metas = n_metas;
        }
    }
    assert!(best_metas >= 64, "a 64-account CPI must work");

    // 3. Many CPIs: N System transfers to N distinct recipients (2 metas each).
    let mut best_cpis = 0;
    for n in [10usize, 20, 40, 60] {
        let recipients: Vec<Address> = (0..n).map(|_| Address::new_unique()).collect();
        let mut keys = vec![authority, SYSTEM_PROGRAM_ID];
        keys.extend(&recipients);
        let table = env.add_lookup_table(&keys);
        let ixs: Vec<CpiInstruction> = recipients.iter().map(|r| CpiInstruction::from_ix(&system_transfer(&authority, r, 1_000_000))).collect();
        let (res, len, size) = run_buffered(&mut env, &key, &state, &ixs, &[table]);
        println!("[limit] {n} CPIs (System transfers), payload {len} B, final tx {size} B: {}", outcome(&res));
        if res.is_ok() {
            best_cpis = n;
        }
    }
    assert!(best_cpis >= 20, "20 CPIs must work");
}

/// Upload transaction counts for typical payload sizes (each transaction
/// carries SetComputeUnitLimit + SetComputeUnitPrice, as the wallet sends them).
#[test]
fn upload_transaction_counts() {
    let mut env = Env::new();
    let (_, state, _) = setup_vault(&mut env, "buf-upload", 0);
    for len in [106usize, 1_000, 2_500, 4_000, MAX_ACTION_PAYLOAD] {
        let writer = env.funded_keypair(LAMPORTS_PER_SOL);
        let payload = vec![7u8; len];
        let up = env.upload_action(&state, &writer, &payload);
        let rent = env.lamports(&up.buffer);
        println!(
            "[upload] payload {len:>5} B: {} tx(s) (open+write {} B, then {} B/tx, max tx {} B), buffer rent {rent} lamports",
            up.txs, up.first_chunk, up.chunk, up.max_tx_size
        );
        let first = up.first_chunk.min(len);
        assert_eq!(up.txs, 1 + (len - first).div_ceil(up.chunk));
        let acc = env.svm.get_account(&up.buffer).unwrap();
        assert_eq!(acc.data.len(), ACTION_PAYLOAD_OFFSET + len);
        assert_eq!(&acc.data[ACTION_PAYLOAD_OFFSET..], &payload[..]);
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Test vector for other implementations (the wallet's TypeScript client,
/// docs/EXEC-FROM-BUFFER-client.md §3): payload encoding, tag-3 action hash
/// and digest, the tag-1 digest of the same instructions (they must differ),
/// and the action buffer PDA. The harness formulas are the ones the program
/// accepts in every other test here.
#[test]
fn digest_test_vector() {
    let state = Address::from([0x11u8; 32]);
    let executor = Address::from([0x22u8; 32]);
    let mut data = 2u32.to_le_bytes().to_vec(); // System Transfer
    data.extend_from_slice(&1_000_000u64.to_le_bytes());
    let ixs = vec![CpiInstruction {
        program_id: [0u8; 32],
        accounts: vec![
            CpiAccountMeta { pubkey: [0x44; 32], is_signer: true, is_writable: true },
            CpiAccountMeta { pubkey: [0x55; 32], is_signer: false, is_writable: true },
        ],
        data,
    }];
    let payload = payload_bytes(&ixs);
    assert_eq!(
        hex_of(&payload),
        "0100000000000000000000000000000000000000000000000000000000000000000000000200000044444444444444444444444444444444444444444444444444444444444444440101555555555555555555555555555555555555555555555555555555555555555500010c0000000200000040420f0000000000"
    );
    assert_eq!(hex_of(&sha256(&[executor.as_ref(), &payload])), "bc8a1fdfce4328cc6be36eef1fe6138dc79f3c59859663cc4e096792b8211561");
    assert_eq!(
        hex_of(&execute_from_buffer_digest(&state, 5, 1_800_000_000, &executor, &payload)),
        "a4cfc96f114339128caf03687d4bdc7865cc09e24dd5455ee476b291706d1e45"
    );
    assert_eq!(hex_of(&execute_digest(&state, 5, 1_800_000_000, &ixs)), "76c03618ae7e1b5cca1772eee405eecb5538a06f1f2ee9dc0a16006daaadf276");
    let (pda, bump) = action_buffer_pda(&state, &executor);
    println!("[vector] action buffer PDA [qvault-act, 0x11*32, 0x22*32] = {pda} (bump {bump})");
    assert_eq!(pda.to_string(), ACTION_PDA_VECTOR);
    assert_eq!(bump, ACTION_PDA_BUMP_VECTOR);
}
