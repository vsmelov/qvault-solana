//! Integration tests for the qvault program on LiteSVM
//! (SPEC-qvault-solana-v1 §2, Tests). Each test names the SPEC case it covers.
//!
//! Build the program first (see docs/solana-program.md), then:
//! `cargo test -p qvault-tests --release -- --test-threads=1 --nocapture`

use qvault_tests::*;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const DEADLINE: i64 = NOW + 3_600;

/// A vault with `deposit` lamports at its authority.
fn setup_vault(env: &mut Env, label: &str, deposit: u64) -> (PqKey, Address, Address) {
    let key = PqKey::from_label(label);
    let state = env.init_vault(&key.pk);
    let (authority, _) = authority_pda(&state);
    if deposit > 0 {
        let ix = system_transfer(&env.payer.pubkey(), &authority, deposit);
        ok(env.send(&[ix], &[]));
    }
    (key, state, authority)
}

fn withdraw_ixs(authority: &Address, to: &Address, lamports: u64) -> Vec<CpiInstruction> {
    vec![CpiInstruction::from_ix(&system_transfer(authority, to, lamports))]
}

// ------------------------------------------------------------- init / PDAs

/// SPEC: "init and deterministic addresses".
#[test]
fn init_and_deterministic_addresses() {
    let mut env = Env::new();
    let key = PqKey::from_label("init");
    let state = env.init_vault(&key.pk);

    let (expected_state, state_bump) = state_pda(&key.pk);
    assert_eq!(state, expected_state);
    let (authority, auth_bump) = authority_pda(&state);

    let v = env.vault(&state);
    assert_eq!(
        v,
        VaultView { version: 1, algorithm: ALG_SLH_DSA_SHA2_128S, pk: key.pk, nonce: 0, bump: state_bump, auth_bump }
    );
    let acc = env.svm.get_account(&state).unwrap();
    assert_eq!(acc.owner, PROGRAM_ID);
    assert_eq!(acc.data.len(), 8 + 1 + 2 + 32 + 8 + 1 + 1);

    // The authority is never initialized: no account until someone funds it.
    assert!(env.svm.get_account(&authority).map(|a| a.lamports == 0).unwrap_or(true));

    // Same key → same address → a second init fails (account already in use).
    let again = env.ix_init_vault(ALG_SLH_DSA_SHA2_128S, &key.pk);
    assert!(env.send(&[again], &[]).is_err());

    // Unknown algorithm ids are refused.
    let other = PqKey::from_label("init-other");
    let bad_alg = env.ix_init_vault(0x0301, &other.pk);
    assert_qerr(&env.send(&[bad_alg], &[]), QErr::UnsupportedAlgorithm);
}

/// The `state` seed is `sha256(pk)`; a wrong `state` address for the key is
/// refused (Anchor seeds constraint).
#[test]
fn init_rejects_wrong_state_address() {
    let mut env = Env::new();
    let key = PqKey::from_label("seeds");
    let mut ix = env.ix_init_vault(ALG_SLH_DSA_SHA2_128S, &key.pk);
    ix.accounts[1].pubkey = state_pda(&PqKey::from_label("someone else").pk).0;
    assert_custom_err(&env.send(&[ix], &[]), ANCHOR_CONSTRAINT_SEEDS);
}

// ------------------------------------------------------------- SOL in/out

/// SPEC: "SOL deposit and withdrawal through a System transfer CPI".
#[test]
fn sol_deposit_and_withdrawal() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "sol", 2 * LAMPORTS_PER_SOL);
    assert_eq!(env.lamports(&authority), 2 * LAMPORTS_PER_SOL);
    let acc = env.svm.get_account(&authority).unwrap();
    assert_eq!(acc.owner, SYSTEM_PROGRAM_ID, "authority stays System-owned");
    assert!(acc.data.is_empty(), "authority holds no data");

    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, LAMPORTS_PER_SOL / 2);
    let meta = ok(env.sign_and_execute(&key, &state, DEADLINE, &ixs));

    assert_eq!(env.lamports(&recipient), LAMPORTS_PER_SOL / 2);
    assert_eq!(env.lamports(&authority), 2 * LAMPORTS_PER_SOL - LAMPORTS_PER_SOL / 2);
    assert_eq!(env.vault(&state).nonce, 1);
    let acc = env.svm.get_account(&authority).unwrap();
    assert_eq!(acc.owner, SYSTEM_PROGRAM_ID);
    println!("[cu] execute(System transfer): total {} CU, verify {:?} CU", meta.compute_units_consumed, verify_cu_from_logs(&meta.logs));
}

/// Two signed CPIs in one execute run in order.
#[test]
fn execute_multiple_instructions() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "multi", 2 * LAMPORTS_PER_SOL);
    let (a, b) = (Address::new_unique(), Address::new_unique());
    let ixs = vec![
        CpiInstruction::from_ix(&system_transfer(&authority, &a, 100_000_000)),
        CpiInstruction::from_ix(&system_transfer(&authority, &b, 200_000_000)),
    ];
    ok(env.sign_and_execute(&key, &state, DEADLINE, &ixs));
    assert_eq!(env.lamports(&a), 100_000_000);
    assert_eq!(env.lamports(&b), 200_000_000);
}

// ------------------------------------------------------------------ tokens

/// Creates a mint (payer = mint authority) and a token account owned by
/// `owner`, minting `amount` into it. Returns (mint, token_account).
fn setup_token(env: &mut Env, token_program: &Address, owner: &Address, amount: u64) -> (Address, Address) {
    let mint = Keypair::new();
    let account = Keypair::new();
    let mint_size = 82u64;
    let account_size = 165u64;
    let payer = env.payer.pubkey();
    let mint_rent = env.svm.minimum_balance_for_rent_exemption(mint_size as usize);
    let acc_rent = env.svm.minimum_balance_for_rent_exemption(account_size as usize);
    let ixs = vec![
        system_create_account(&payer, &mint.pubkey(), mint_rent, mint_size, token_program),
        token_init_mint2(token_program, &mint.pubkey(), 6, &payer),
        system_create_account(&payer, &account.pubkey(), acc_rent, account_size, token_program),
        token_init_account3(token_program, &account.pubkey(), &mint.pubkey(), owner),
        token_mint_to(token_program, &mint.pubkey(), &account.pubkey(), &payer, amount),
    ];
    ok(env.send(&ixs, &[&mint, &account]));
    (mint.pubkey(), account.pubkey())
}

fn token_transfer_case(token_program: Address, label: &str) {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, label, 0);
    let (mint, vault_tokens) = setup_token(&mut env, &token_program, &authority, 1_000_000);
    let bob = Address::new_unique();
    let (_, bob_tokens) = {
        // Bob's account for the same mint.
        let account = Keypair::new();
        let rent = env.svm.minimum_balance_for_rent_exemption(165);
        let payer = env.payer.pubkey();
        let ixs = vec![
            system_create_account(&payer, &account.pubkey(), rent, 165, &token_program),
            token_init_account3(&token_program, &account.pubkey(), &mint, &bob),
        ];
        ok(env.send(&ixs, &[&account]));
        (mint, account.pubkey())
    };
    assert_eq!(token_owner(&env.svm.get_account(&vault_tokens).unwrap().data), authority);

    let ixs = vec![CpiInstruction::from_ix(&token_transfer_checked(
        &token_program,
        &vault_tokens,
        &mint,
        &bob_tokens,
        &authority,
        250_000,
        6,
    ))];
    let meta = ok(env.sign_and_execute(&key, &state, DEADLINE, &ixs));
    assert_eq!(token_amount(&env.svm.get_account(&vault_tokens).unwrap().data), 750_000);
    assert_eq!(token_amount(&env.svm.get_account(&bob_tokens).unwrap().data), 250_000);
    println!(
        "[cu] execute({label} TransferChecked): total {} CU, verify {:?} CU",
        meta.compute_units_consumed,
        verify_cu_from_logs(&meta.logs)
    );
}

/// SPEC: "an SPL Token transfer from an authority-owned token account".
#[test]
fn spl_token_transfer() {
    token_transfer_case(TOKEN_PROGRAM_ID, "spl-token");
}

/// SPEC: "(and ideally Token-2022)".
#[test]
fn token_2022_transfer() {
    token_transfer_case(TOKEN_2022_PROGRAM_ID, "token-2022");
}

// ------------------------------------------------------- authorization fails

/// SPEC: "replay (same nonce) fails".
#[test]
fn replay_fails() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "replay", 2 * LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 100_000_000);

    let nonce = env.vault(&state).nonce;
    let sig = key.sign(&execute_digest(&state, nonce, DEADLINE, &ixs));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = env.upload_sig(&state, &writer, &sig);
    let ix = Env::ix_execute(&state, &buffer, DEADLINE, &ixs);
    ok(env.send(&[cu_limit(1_400_000), ix.clone()], &[]));
    assert_eq!(env.lamports(&recipient), 100_000_000);

    // The identical instruction again (new blockhash): the nonce moved on.
    assert_qerr(&env.send(&[cu_limit(1_400_000), ix], &[]), QErr::BadSignature);
    assert_eq!(env.lamports(&recipient), 100_000_000);
    assert_eq!(env.vault(&state).nonce, 1);
}

/// SPEC: "an expired deadline fails" (deadline is inclusive).
#[test]
fn expired_deadline_fails() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "deadline", 2 * LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let deadline = NOW + 10;

    let sig = key.sign(&execute_digest(&state, 0, deadline, &ixs));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = env.upload_sig(&state, &writer, &sig);
    let ix = Env::ix_execute(&state, &buffer, deadline, &ixs);

    env.set_time(deadline + 1);
    assert_qerr(&env.send(&[cu_limit(1_400_000), ix.clone()], &[]), QErr::Expired);
    env.set_time(deadline);
    ok(env.send(&[cu_limit(1_400_000), ix], &[]));
}

/// SPEC: "a bad or flipped-bit signature fails".
#[test]
fn flipped_bit_and_wrong_key_signatures_fail() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "flip", 2 * LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let digest = execute_digest(&state, 0, DEADLINE, &ixs);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);

    // Flipped bits at the start (R), middle (FORS) and end (last HT layer).
    let good = key.sign(&digest);
    // The mock scheme only covers the first 32 bytes.
    let positions: &[usize] = if cfg!(feature = "mock-verify") { &[0] } else { &[0, 3_000, SIG_LEN - 1] };
    for &pos in positions {
        let mut sig = good.clone();
        sig[pos] ^= 0x01;
        let (buffer, _) = env.upload_sig(&state, &writer, &sig);
        let ix = Env::ix_execute(&state, &buffer, DEADLINE, &ixs);
        assert_qerr(&env.send(&[cu_limit(1_400_000), ix], &[]), QErr::BadSignature);
    }

    // A valid signature by a different key.
    let mallory = PqKey::from_label("mallory");
    let (buffer, _) = env.upload_sig(&state, &writer, &mallory.sign(&digest));
    let ix = Env::ix_execute(&state, &buffer, DEADLINE, &ixs);
    assert_qerr(&env.send(&[cu_limit(1_400_000), ix], &[]), QErr::BadSignature);

    // A valid signature over a different action (relayer swaps the recipient).
    let (buffer, _) = env.upload_sig(&state, &writer, &good);
    let other = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let ix = Env::ix_execute(&state, &buffer, DEADLINE, &other);
    assert_qerr(&env.send(&[cu_limit(1_400_000), ix], &[]), QErr::BadSignature);

    // And the original still works: the buffer is reusable.
    let ix = Env::ix_execute(&state, &buffer, DEADLINE, &ixs);
    ok(env.send(&[cu_limit(1_400_000), ix], &[]));
    assert_eq!(env.vault(&state).nonce, 1);
}

/// An incomplete buffer is refused before verification.
#[test]
fn incomplete_buffer_fails() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "incomplete", 2 * LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let sig = key.sign(&execute_digest(&state, 0, DEADLINE, &ixs));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = env.upload_sig(&state, &writer, &sig[..SIG_LEN - 1]);
    let ix = Env::ix_execute(&state, &buffer, DEADLINE, &ixs);
    assert_qerr(&env.send(&[cu_limit(1_400_000), ix], &[]), QErr::BufferIncomplete);
}

// ---------------------------------------------------- remaining-account checks

/// Uploads a valid signature for `ixs` and returns the execute instruction.
fn signed_execute(env: &mut Env, key: &PqKey, state: &Address, ixs: &[CpiInstruction]) -> Instruction {
    let nonce = env.vault(state).nonce;
    let sig = key.sign(&execute_digest(state, nonce, DEADLINE, ixs));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = env.upload_sig(state, &writer, &sig);
    Env::ix_execute(state, &buffer, DEADLINE, ixs)
}

/// SPEC: "a wrong account order or flags fails".
#[test]
fn wrong_account_order_or_flags_fail() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "order", 2 * LAMPORTS_PER_SOL);
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 1_000_000);
    let good = signed_execute(&mut env, &key, &state, &ixs);
    // Layout: [state, authority, buffer, system_program, from=authority, to=recipient].

    // Swapped order of the two CPI accounts.
    let mut swapped = good.clone();
    swapped.accounts.swap(4, 5);
    assert_qerr(&env.send(&[cu_limit(1_400_000), swapped], &[]), QErr::AccountMismatch);

    // Writable flag dropped on the recipient.
    let mut ro = good.clone();
    ro.accounts[5].is_writable = false;
    assert_qerr(&env.send(&[cu_limit(1_400_000), ro], &[]), QErr::AccountFlagsMismatch);

    // A different account substituted.
    let mut subst = good.clone();
    subst.accounts[5] = AccountMeta::new(Address::new_unique(), false);
    assert_qerr(&env.send(&[cu_limit(1_400_000), subst], &[]), QErr::AccountMismatch);

    // Wrong program account in the group.
    let mut wrong_prog = good.clone();
    wrong_prog.accounts[3] = AccountMeta::new_readonly(TOKEN_PROGRAM_ID, false);
    assert_qerr(&env.send(&[cu_limit(1_400_000), wrong_prog], &[]), QErr::ProgramMismatch);

    // Missing and extra accounts.
    let mut missing = good.clone();
    missing.accounts.pop();
    assert_qerr(&env.send(&[cu_limit(1_400_000), missing], &[]), QErr::MissingAccounts);
    let mut extra = good.clone();
    extra.accounts.push(AccountMeta::new_readonly(Address::new_unique(), false));
    assert_qerr(&env.send(&[cu_limit(1_400_000), extra], &[]), QErr::ExtraAccounts);

    // A meta signed as signer whose outer account is not a signer: a signed
    // transfer *from a co-signer*, but the relayer does not get its signature.
    let cosigner = env.funded_keypair(LAMPORTS_PER_SOL);
    let ixs2 = vec![CpiInstruction::from_ix(&system_transfer(&cosigner.pubkey(), &recipient, 1_000_000))];
    let mut unsigned_cosigner = signed_execute(&mut env, &key, &state, &ixs2);
    // Layout: [state, authority, buffer, system_program, from=cosigner, to].
    unsigned_cosigner.accounts[4].is_signer = false;
    assert_qerr(&env.send(&[cu_limit(1_400_000), unsigned_cosigner], &[]), QErr::AccountFlagsMismatch);

    // Nothing moved, nonce unchanged; the untouched instruction still works.
    assert_eq!(env.vault(&state).nonce, 0);
    ok(env.send(&[cu_limit(1_400_000), good], &[]));
    assert_eq!(env.lamports(&recipient), 1_000_000);
}

/// The fee payer is always a writable signer of the outer transaction. A
/// signed meta that names it as a plain (non-signer) recipient must still be
/// accepted: "withdraw to my own wallet" (mainnet bug, AccountFlagsMismatch
/// 0x177c before the fix). Likewise any extra outer privilege (an outer
/// signer or writable account where the meta is weaker) is accepted, and the
/// CPI still runs with the signed, weaker flags.
#[test]
fn withdraw_to_fee_payer() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "to-payer", 2 * LAMPORTS_PER_SOL);
    let payer = env.payer.pubkey();
    let ixs = withdraw_ixs(&authority, &payer, LAMPORTS_PER_SOL / 4);
    let exec = signed_execute(&mut env, &key, &state, &ixs);
    let before = env.lamports(&payer);
    ok(env.send(&[cu_limit(1_400_000), exec], &[]));
    // One signature (the payer's) at 5,000 lamports; the upload was paid by the writer.
    assert_eq!(env.lamports(&payer), before + LAMPORTS_PER_SOL / 4 - 5_000);
    assert_eq!(env.lamports(&authority), 2 * LAMPORTS_PER_SOL - LAMPORTS_PER_SOL / 4);
    assert_eq!(env.vault(&state).nonce, 1);

    // Signer demotion: the recipient also signs the outer transaction and is
    // marked writable+signer there; the signed meta says writable, non-signer.
    let cosigner = env.funded_keypair(LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&authority, &cosigner.pubkey(), 1_000_000);
    let mut exec = signed_execute(&mut env, &key, &state, &ixs);
    exec.accounts[5].is_signer = true;
    ok(env.send(&[cu_limit(1_400_000), exec], &[&cosigner]));
    assert_eq!(env.lamports(&cosigner.pubkey()), LAMPORTS_PER_SOL + 1_000_000);

    // Writable promotion: a read-only signed meta (an extra account the
    // System transfer ignores) passed writable in the outer transaction.
    let extra = Address::new_unique();
    let mut ix = system_transfer(&authority, &payer, 1_000_000);
    ix.accounts.push(AccountMeta::new_readonly(extra, false));
    let ixs = vec![CpiInstruction::from_ix(&ix)];
    let mut exec = signed_execute(&mut env, &key, &state, &ixs);
    exec.accounts[6].is_writable = true;
    ok(env.send(&[cu_limit(1_400_000), exec], &[]));
    assert_eq!(env.vault(&state).nonce, 3);
}

/// The common "withdraw everything to my wallet" bundle for tokens: the vault
/// funds the fee payer's associated token account (CreateIdempotent), moves
/// tokens into it, and sends SOL to the fee payer, who is the token owner.
#[test]
fn withdraw_tokens_and_sol_to_fee_payer_ata() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "to-payer-ata", LAMPORTS_PER_SOL);
    let (mint, vault_tokens) = setup_token(&mut env, &TOKEN_PROGRAM_ID, &authority, 1_000_000);
    let payer = env.payer.pubkey();
    let payer_ata = ata_address(&payer, &mint, &TOKEN_PROGRAM_ID);
    assert!(env.svm.get_account(&payer_ata).is_none());

    let ixs = vec![
        CpiInstruction::from_ix(&ata_create_idempotent(&authority, &payer, &mint, &TOKEN_PROGRAM_ID)),
        CpiInstruction::from_ix(&token_transfer_checked(&TOKEN_PROGRAM_ID, &vault_tokens, &mint, &payer_ata, &authority, 400_000, 6)),
        CpiInstruction::from_ix(&system_transfer(&authority, &payer, 100_000_000)),
    ];
    let exec = signed_execute(&mut env, &key, &state, &ixs);
    let before = env.lamports(&payer);
    let meta = ok(env.send(&[cu_limit(1_400_000), exec], &[]));

    let ata = env.svm.get_account(&payer_ata).unwrap();
    assert_eq!(ata.owner, TOKEN_PROGRAM_ID);
    assert_eq!(token_owner(&ata.data), payer);
    assert_eq!(token_amount(&ata.data), 400_000);
    assert_eq!(token_amount(&env.svm.get_account(&vault_tokens).unwrap().data), 600_000);
    assert_eq!(env.lamports(&payer), before + 100_000_000 - 5_000);
    assert_eq!(env.vault(&state).nonce, 1);
    println!("[cu] execute(ATA create + TransferChecked + SOL, to fee payer): total {} CU", meta.compute_units_consumed);
}

/// The `authority` PDA as an outer signer is refused. A PDA has no private
/// key, so such a transaction already fails signature verification before the
/// program runs; the program's own check (`dispatch::grants`) is covered by
/// the unit tests in `programs/qvault/src/dispatch.rs`.
#[test]
fn authority_as_outer_signer_fails() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "auth-signer", LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let mut exec = signed_execute(&mut env, &key, &state, &ixs);
    // Layout: [state, authority, buffer, system_program, from=authority, to].
    exec.accounts[4].is_signer = true;
    env.svm.expire_blockhash();
    let msg = Message::new(&[cu_limit(1_400_000), exec], Some(&env.payer.pubkey()));
    assert_eq!(msg.header.num_required_signatures, 2, "authority became a required signer");
    let mut tx = Transaction::new_unsigned(msg);
    tx.partial_sign(&[&env.payer], env.svm.latest_blockhash());
    assert!(env.svm.send_transaction(tx).is_err());
    assert_eq!(env.vault(&state).nonce, 0);
}

/// SPEC: "The only PDA that may be a signer is `authority`". A signed meta
/// that marks another PDA (here the vault `state`) as signer cannot be
/// satisfied: the PDA cannot sign the transaction and is not granted by
/// `invoke_signed`.
#[test]
fn only_authority_pda_may_sign() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "pda-signer", 2 * LAMPORTS_PER_SOL);
    let mut ix = system_transfer(&authority, &Address::new_unique(), 1_000_000);
    ix.accounts.push(AccountMeta::new_readonly(state, true));
    let ixs = vec![CpiInstruction::from_ix(&ix)];
    let mut exec = signed_execute(&mut env, &key, &state, &ixs);
    // The relayer cannot make the PDA sign the transaction; it passes it
    // as a plain account (layout: [state, authority, buffer, system, from, to, state]).
    exec.accounts[6].is_signer = false;
    assert_qerr(&env.send(&[cu_limit(1_400_000), exec], &[]), QErr::AccountFlagsMismatch);
}

/// SPEC: "a CPI into self is rejected".
#[test]
fn cpi_into_self_rejected() {
    let mut env = Env::new();
    let (key, state, _authority) = setup_vault(&mut env, "self-cpi", LAMPORTS_PER_SOL);
    // E.g. a signed `rotate` call smuggled through execute.
    let inner = Env::ix_rotate(&state, &Address::new_unique(), DEADLINE, ALG_SLH_DSA_SHA2_128S, &[7u8; 32]);
    let ixs = vec![CpiInstruction::from_ix(&inner)];
    let exec = signed_execute(&mut env, &key, &state, &ixs);
    assert_qerr(&env.send(&[cu_limit(1_400_000), exec], &[]), QErr::SelfCpiForbidden);
    assert_eq!(env.vault(&state).nonce, 0);
}

/// A failing CPI aborts the whole transaction: no nonce bump.
#[test]
fn failing_cpi_reverts_nonce() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "fail-cpi", LAMPORTS_PER_SOL);
    // More than the authority holds.
    let ixs = withdraw_ixs(&authority, &Address::new_unique(), 5 * LAMPORTS_PER_SOL);
    let exec = signed_execute(&mut env, &key, &state, &ixs);
    assert!(env.send(&[cu_limit(1_400_000), exec.clone()], &[]).is_err());
    assert_eq!(env.vault(&state).nonce, 0);
    // Top up, and the same signed action now goes through.
    ok(env.send(&[system_transfer(&env.payer.pubkey(), &authority, 5 * LAMPORTS_PER_SOL)], &[]));
    ok(env.send(&[cu_limit(1_400_000), exec], &[]));
    assert_eq!(env.vault(&state).nonce, 1);
}

// ------------------------------------------------------------------ buffers

/// SPEC: "another writer cannot write my buffer"; buffer bounds; anyone may
/// use a complete buffer; only the writer may close it (rent back).
#[test]
fn buffer_ownership_and_bounds() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "buffers", 2 * LAMPORTS_PER_SOL);
    let alice = env.funded_keypair(LAMPORTS_PER_SOL);
    let mallory = env.funded_keypair(LAMPORTS_PER_SOL);
    let (alice_buf, _) = buffer_pda(&state, &alice.pubkey());
    ok(env.send_as(&alice, &[Env::ix_open_buffer(&state, &alice.pubkey())]));

    // Mallory signs a write into Alice's buffer.
    let w = Env::ix_write_buffer(&mallory.pubkey(), &alice_buf, 0, &[1, 2, 3]);
    let res = env.send_as(&mallory, &[w]);
    assert_qerr(&res, QErr::WrongWriter);
    // Mallory cannot close it either.
    let c = Env::ix_close_buffer(&mallory.pubkey(), &alice_buf);
    assert_qerr(&env.send_as(&mallory, &[c]), QErr::WrongWriter);

    // Bounds: gap and overflow.
    let gap = Env::ix_write_buffer(&alice.pubkey(), &alice_buf, 10, &[1]);
    assert_qerr(&env.send_as(&alice, &[gap]), QErr::BufferGap);
    let ix = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000);
    let sig = key.sign(&execute_digest(&state, 0, DEADLINE, &ix));
    env.upload_sig(&state, &alice, &sig);
    let over = Env::ix_write_buffer(&alice.pubkey(), &alice_buf, (SIG_LEN - 2) as u16, &[0, 0, 0]);
    assert_qerr(&env.send_as(&alice, &[over]), QErr::BufferOverflow);

    // A relayer (the env payer, not Alice) uses Alice's complete buffer.
    let exec = Env::ix_execute(&state, &alice_buf, DEADLINE, &ix);
    ok(env.send(&[cu_limit(1_400_000), exec], &[]));

    // Alice closes it and gets the rent back.
    let before = env.lamports(&alice.pubkey());
    let rent = env.lamports(&alice_buf);
    assert!(rent > 0);
    ok(env.send(&[Env::ix_close_buffer(&alice.pubkey(), &alice_buf)], &[&alice]));
    assert_eq!(env.lamports(&alice_buf), 0);
    assert_eq!(env.lamports(&alice.pubkey()), before + rent);
}

/// A buffer of vault A cannot be used for vault B (even with B's valid
/// signature inside, the PDA binding refuses it).
#[test]
fn buffer_bound_to_its_vault() {
    let mut env = Env::new();
    let (_key_a, state_a, _) = setup_vault(&mut env, "vault-a", LAMPORTS_PER_SOL);
    let (key_b, state_b, auth_b) = setup_vault(&mut env, "vault-b", LAMPORTS_PER_SOL);
    let ixs = withdraw_ixs(&auth_b, &Address::new_unique(), 1_000);
    let sig = key_b.sign(&execute_digest(&state_b, 0, DEADLINE, &ixs));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buf_a, _) = env.upload_sig(&state_a, &writer, &sig);
    let exec = Env::ix_execute(&state_b, &buf_a, DEADLINE, &ixs);
    assert_qerr(&env.send(&[cu_limit(1_400_000), exec], &[]), QErr::BufferVaultMismatch);
}

/// The signature needs several legacy transactions; each fits in a packet.
#[test]
fn upload_transaction_count() {
    let mut env = Env::new();
    let (key, state, _) = setup_vault(&mut env, "upload", 0);
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (_, txs) = env.upload_sig(&state, &writer, &key.sign(&[0u8; 32]));
    println!("[upload] {SIG_LEN}-byte signature in {txs} write_buffer transactions of <= {PACKET_DATA_SIZE} bytes ({WRITE_CHUNK} B/chunk)");
    assert_eq!(txs, SIG_LEN.div_ceil(WRITE_CHUNK));
    assert_eq!(txs, 8);
}

// ------------------------------------------------------------------ rotate

/// SPEC: "rotate, after which the old key fails".
#[test]
fn rotate_then_old_key_fails() {
    let mut env = Env::new();
    let (old, state, authority) = setup_vault(&mut env, "rotate-old", 2 * LAMPORTS_PER_SOL);
    let new = PqKey::from_label("rotate-new");

    // Rotate, signed by the current key.
    let sig = old.sign(&rotate_digest(&state, 0, DEADLINE, ALG_SLH_DSA_SHA2_128S, &new.pk));
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = env.upload_sig(&state, &writer, &sig);

    // Unsupported target algorithm is refused.
    let bad = Env::ix_rotate(&state, &buffer, DEADLINE, 0x0301, &new.pk);
    assert_qerr(&env.send(&[cu_limit(1_400_000), bad], &[]), QErr::UnsupportedAlgorithm);
    // A different new key than signed is refused.
    let swapped = Env::ix_rotate(&state, &buffer, DEADLINE, ALG_SLH_DSA_SHA2_128S, &[9u8; 32]);
    assert_qerr(&env.send(&[cu_limit(1_400_000), swapped], &[]), QErr::BadSignature);

    let rot = Env::ix_rotate(&state, &buffer, DEADLINE, ALG_SLH_DSA_SHA2_128S, &new.pk);
    let meta = ok(env.send(&[cu_limit(1_400_000), rot], &[]));
    println!("[cu] rotate: total {} CU, verify {:?} CU", meta.compute_units_consumed, verify_cu_from_logs(&meta.logs));
    let v = env.vault(&state);
    assert_eq!((v.pk, v.nonce), (new.pk, 1));
    // Addresses do not change on rotation.
    assert_eq!(authority_pda(&state).0, authority);

    // The old key can no longer authorize anything.
    let recipient = Address::new_unique();
    let ixs = withdraw_ixs(&authority, &recipient, 1_000_000);
    assert_qerr(&env.sign_and_execute(&old, &state, DEADLINE, &ixs), QErr::BadSignature);
    // An Execute signature can never pass as a Rotate (tag separation).
    let exec_sig = old.sign(&execute_digest(&state, 1, DEADLINE, &ixs));
    let (buffer, _) = env.upload_sig(&state, &writer, &exec_sig);
    let rot_again = Env::ix_rotate(&state, &buffer, DEADLINE, ALG_SLH_DSA_SHA2_128S, &old.pk);
    assert_qerr(&env.send(&[cu_limit(1_400_000), rot_again], &[]), QErr::BadSignature);

    // The new key works, with the same authority.
    ok(env.sign_and_execute(&new, &state, DEADLINE, &ixs));
    assert_eq!(env.lamports(&recipient), 1_000_000);
    assert_eq!(env.vault(&state).nonce, 2);
}

// ------------------------------------------------------------------ CU

/// SPEC: "the measured CU for verify and for a full execute".
#[test]
fn compute_units() {
    let mut env = Env::new();
    let (key, state, authority) = setup_vault(&mut env, "cu", 2 * LAMPORTS_PER_SOL);
    let mut verify = Vec::new();
    let mut total = Vec::new();
    for i in 0..20u64 {
        let ixs = withdraw_ixs(&authority, &Address::new_unique(), 1_000_000 + i);
        let meta = ok(env.sign_and_execute(&key, &state, DEADLINE, &ixs));
        verify.push(verify_cu_from_logs(&meta.logs).expect("verify CU log lines"));
        total.push(meta.compute_units_consumed);
    }
    println!("[cu] verify per execute (20 different digests): {verify:?}");
    println!(
        "[cu] verify min/max: {}/{}, execute min/max: {}/{}",
        verify.iter().min().unwrap(),
        verify.iter().max().unwrap(),
        total.iter().min().unwrap(),
        total.iter().max().unwrap()
    );
    println!("[cu] full execute incl. System transfer CPI: {total:?}");
    let max_total = *total.iter().max().unwrap();
    assert!(max_total <= 1_400_000, "execute needs {max_total} CU > 1.4M");
}
