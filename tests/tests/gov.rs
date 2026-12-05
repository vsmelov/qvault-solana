//! Governance tests on LiteSVM (SPEC-qvault-solana-v1 §6), run against the
//! real SLH-DSA verifier and the real BPF Upgradeable Loader builtin.
//!
//! Needs `target/deploy/qvault.so` (the build under test) and
//! `target/deploy/qvault_mock.so` (the `mock-verify` build, used only as "the
//! new code" of a self-upgrade: it is observably different, because it
//! accepts mock signatures that the real build rejects).
//!
//! `cargo test -p qvault-tests --release --test gov -- --test-threads=1 --nocapture`

use qvault_tests::gov::*;
use qvault_tests::*;
use solana_address::Address;
use solana_instruction::error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction_error::TransactionError;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const DEADLINE: i64 = NOW + 3_600;

fn qerr(res: &TxResult, e: QErr) {
    assert_qerr(res, e)
}

fn instruction_error(res: &TxResult) -> Option<InstructionError> {
    match res {
        Err(f) => match &f.err {
            TransactionError::InstructionError(_, e) => Some(e.clone()),
            _ => None,
        },
        Ok(_) => None,
    }
}

/// The mock scheme of the `mock-verify` build (see `programs/qvault/src/verify.rs`).
fn mock_sig(pk: &[u8; 32], digest: &[u8; 32]) -> Vec<u8> {
    let mut sig = vec![0u8; SIG_LEN];
    sig[..32].copy_from_slice(&sha256(&[b"QVAULT-MOCK-SIG", pk, digest]));
    sig
}

/// Vault `execute` of a System transfer out of the vault authority, signed with the *mock* scheme.
fn vault_withdraw_mock(g: &mut GovEnv, state: &Address, pk: &[u8; 32], to: &Address, lamports: u64) -> TxResult {
    let (authority, _) = authority_pda(state);
    let ixs = vec![CpiInstruction::from_ix(&system_transfer(&authority, to, lamports))];
    let nonce = g.env.vault(state).nonce;
    let sig = mock_sig(pk, &execute_digest(state, nonce, DEADLINE, &ixs));
    let writer = g.env.funded_keypair(LAMPORTS_PER_SOL);
    let (buffer, _) = g.env.upload_sig(state, &writer, &sig);
    g.env.send(&[cu_limit(1_400_000), Env::ix_execute(state, &buffer, DEADLINE, &ixs)], &[])
}

/// Installs a Buffer at a fixed address (for cross-chain tests).
fn fixed_buffer(g: &mut GovEnv, addr: Address, authority: &Address, elf: &[u8]) {
    let acc = buffer_account(&g.env.svm, authority, elf);
    g.env.svm.set_account(addr, acc).unwrap();
}

/// A small distinct "program" for tests that never execute the upgrade into it.
fn fake_elf(tag: u8) -> Vec<u8> {
    vec![tag; 4096]
}

// ------------------------------------------------------------------ happy path

/// init → propose → execute before `eta` fails → warp → execute succeeds →
/// the new code runs. Also measures CU and checks the pending record.
#[test]
fn happy_path_upgrade_new_code_takes_effect() {
    let mut g = GovEnv::new(1);
    g.setup();
    assert_eq!(g.gov().cluster_id, g.cluster);
    assert_eq!(g.gov().pk, g.gov_key.pk);
    assert_eq!(g.gov().nonce, 1, "nonce 0 was the proof of possession");

    // A vault, funded, to observe which verifier is live.
    let vpk = [7u8; 32];
    let state = g.env.init_vault(&vpk);
    let (v_auth, _) = authority_pda(&state);
    let payer = g.env.payer.pubkey();
    ok(g.env.send(&[system_transfer(&payer, &v_auth, LAMPORTS_PER_SOL)], &[]));
    let to = Keypair::new().pubkey();
    // Old code (real verifier): a mock signature is rejected.
    qerr(&vault_withdraw_mock(&mut g, &state, &vpk, &to, 1_000_000), QErr::BadSignature);

    // New code = the mock build, in a buffer controlled by the governance PDA.
    let mock = read_so("qvault_mock.so");
    let gauth = gov_authority_pda();
    let buffer = g.new_upgrade_buffer(&gauth, &mock);
    let buffer_lamports = g.env.lamports(&buffer);
    let spill = Keypair::new().pubkey();

    let m = ok(g.propose_upgrade(&buffer, &spill));
    println!("[cu] gov_propose_upgrade (verify {:?}): total {} CU", verify_cu_from_logs(&m.logs), m.compute_units_consumed);
    let p = g.gov();
    assert_eq!((p.pending_kind, p.eta), (KIND_UPGRADE, NOW + GOV_DELAY));
    assert_eq!(p.buffer, buffer.to_bytes());
    assert_eq!(p.spill, spill.to_bytes());
    assert_eq!(p.buffer_sha256, sha256(&[&mock]));
    assert_eq!(p.nonce, 2);

    // Too early: at propose time, and 1 s before eta.
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::TimelockActive);
    g.warp(NOW + GOV_DELAY - 1);
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::TimelockActive);
    assert_eq!(g.gov().pending_kind, KIND_UPGRADE, "a failed execute leaves the proposal pending");

    // At eta, anyone (the plain fee payer) can execute.
    g.warp(NOW + GOV_DELAY);
    let m = ok(g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)));
    println!("[cu] gov_execute_upgrade (incl. loader Upgrade CPI): total {} CU", m.compute_units_consumed);
    assert_eq!(g.gov().pending_kind, 0);
    assert_eq!(g.env.lamports(&spill), buffer_lamports, "buffer rent goes to the signed spill address");
    let pd = g.env.svm.get_account(&programdata_pda()).unwrap().data;
    assert_eq!(&pd[PROGRAMDATA_HEADER..PROGRAMDATA_HEADER + mock.len()], &mock[..], "ProgramData holds the new code");
    assert_eq!(g.programdata_authority(), Some(gauth), "the authority stays the governance PDA");

    // New code is live from the next transaction on: the mock signature is now accepted.
    let after = vault_withdraw_mock(&mut g, &state, &vpk, &to, 1_000_000);
    let m = ok(after);
    assert!(m.logs.iter().any(|l| l.contains("mock-verify build")), "the mock build's warning proves the new code ran");
    assert_eq!(g.env.lamports(&to), 1_000_000);
}

// ---------------------------------------------------------------- buffer checks

/// Buffer modified or swapped after propose → execute fails; a proposal whose
/// signed hash or buffer authority is wrong never gets recorded.
#[test]
fn buffer_modified_swapped_or_misdescribed_fails() {
    let mut g = GovEnv::new(1);
    g.setup();
    let gauth = gov_authority_pda();
    let spill = Keypair::new().pubkey();
    let elf = fake_elf(0xA1);
    let buffer = g.new_upgrade_buffer(&gauth, &elf);

    // Buffer authority must be the governance PDA.
    let foreign = g.new_upgrade_buffer(&g.old_authority.pubkey(), &elf);
    qerr(&g.propose_upgrade(&foreign, &spill), QErr::BufferAuthorityMismatch);
    // The signed hash must match the buffer's contents.
    let wrong = [1u8; 32];
    let key = PqKey::from_label("gov-key-A");
    let sb = g.sign_upload(&key, KIND_UPGRADE, DEADLINE, &upgrade_action(&buffer, &wrong, &spill));
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &wrong, &spill)), QErr::BufferHashMismatch);
    // A signature over other parameters than the ones submitted fails.
    let sha = sha256(&[&elf]);
    let other_spill = Keypair::new().pubkey();
    let sb = g.sign_upload(&key, KIND_UPGRADE, DEADLINE, &upgrade_action(&buffer, &sha, &other_spill));
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &sha, &spill)), QErr::BadSignature);
    assert_eq!(g.gov().pending_kind, 0);
    assert_eq!(g.gov().nonce, 1, "failed proposals consume no nonce");

    // A good proposal.
    ok(g.propose_upgrade(&buffer, &spill));
    g.warp(NOW + GOV_DELAY);

    // Swapped: another buffer (same authority, other bytes) in place of the proposed one.
    let swap = g.new_upgrade_buffer(&gauth, &fake_elf(0xB2));
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&swap, &spill)), QErr::PendingAccountMismatch);
    // Wrong spill.
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &Keypair::new().pubkey())), QErr::PendingAccountMismatch);

    // Modified: one byte of the proposed buffer changes after propose.
    let original = g.env.svm.get_account(&buffer).unwrap();
    let mut tampered = original.clone();
    let last = tampered.data.len() - 1;
    tampered.data[last] ^= 1;
    g.env.svm.set_account(buffer, tampered).unwrap();
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::BufferHashMismatch);

    // Authority of the proposed buffer changes: also refused.
    let mut hijacked = original.clone();
    hijacked.data[5..37].copy_from_slice(g.old_authority.pubkey().as_ref());
    g.env.svm.set_account(buffer, hijacked).unwrap();
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::BufferAuthorityMismatch);
    assert_eq!(g.gov().pending_kind, KIND_UPGRADE, "failed executes leave the proposal pending");
}

// ------------------------------------------------- wrong key, replay, expiry

#[test]
fn wrong_key_replay_and_expired_deadline_fail() {
    let mut g = GovEnv::new(1);
    g.setup();
    let gauth = gov_authority_pda();
    let spill = Keypair::new().pubkey();
    let elf = fake_elf(0xC3);
    let buffer = g.new_upgrade_buffer(&gauth, &elf);
    let sha = sha256(&[&elf]);
    let action = upgrade_action(&buffer, &sha, &spill);

    // Wrong key.
    let intruder = PqKey::from_label("not-the-gov-key");
    let sb = g.sign_upload(&intruder, KIND_UPGRADE, DEADLINE, &action);
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &sha, &spill)), QErr::BadSignature);

    // Expired deadline (the deadline is inclusive, as for vaults).
    let key = PqKey::from_label("gov-key-A");
    let sb = g.sign_upload(&key, KIND_UPGRADE, NOW - 1, &action);
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, NOW - 1, &sha, &spill)), QErr::Expired);

    // A signature for another kind is not read as an upgrade proposal.
    let sb = g.sign_upload(&key, KIND_CLOSE, DEADLINE, &action);
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &sha, &spill)), QErr::BadSignature);

    // Replay: the very same signature buffer, valid once, is dead after the nonce moved.
    let sb = g.sign_upload(&key, KIND_UPGRADE, DEADLINE, &action);
    ok(g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &sha, &spill)));
    let cancel_sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE, &cancel_action(&g.gov().proposal_digest));
    ok(g.send_cu(GovEnv::ix_cancel_upgrade(&cancel_sb, DEADLINE, &buffer, &spill)));
    assert_eq!(g.gov().pending_kind, 0);
    // The cancel closed the buffer (rent to spill); put the same bytes back at the same address.
    assert!(g.env.svm.get_account(&buffer).map_or(true, |a| a.lamports == 0));
    fixed_buffer(&mut g, buffer, &gauth, &elf);
    qerr(&g.send_cu(GovEnv::ix_propose_upgrade(&sb, &buffer, DEADLINE, &sha, &spill)), QErr::BadSignature);
    // The cancel signature cannot be replayed against the next proposal either.
    ok(g.propose_upgrade(&buffer, &spill));
    qerr(&g.send_cu(GovEnv::ix_cancel_upgrade(&cancel_sb, DEADLINE, &buffer, &spill)), QErr::BadSignature);
    assert_eq!(g.gov().pending_kind, KIND_UPGRADE);
}

// ---------------------------------------------------------------------- cancel

#[test]
fn cancel_clears_pending_and_binds_the_proposal() {
    let mut g = GovEnv::new(1);
    g.setup();
    let gauth = gov_authority_pda();
    let spill = Keypair::new().pubkey();
    let buffer = g.new_upgrade_buffer(&gauth, &fake_elf(0xD4));
    let key = PqKey::from_label("gov-key-A");

    // Nothing pending: cancel and execute are refused.
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE, &cancel_action(&[0u8; 32]));
    qerr(&g.send_cu(GovEnv::ix_cancel(&sb, DEADLINE)), QErr::NoPending);
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::NoPending);

    ok(g.propose_upgrade(&buffer, &spill));
    // One at a time.
    qerr(&g.propose_upgrade(&buffer, &spill), QErr::PendingExists);

    // A cancel signed over some other proposal digest is refused.
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE, &cancel_action(&[9u8; 32]));
    qerr(&g.send_cu(GovEnv::ix_cancel_upgrade(&sb, DEADLINE, &buffer, &spill)), QErr::BadSignature);
    // The right one works, even after eta.
    g.warp(NOW + GOV_DELAY + 5);
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE + GOV_DELAY, &cancel_action(&g.gov().proposal_digest));
    let buffer_rent = g.env.lamports(&buffer);
    let m = ok(g.send_cu(GovEnv::ix_cancel_upgrade(&sb, DEADLINE + GOV_DELAY, &buffer, &spill)));
    println!("[cu] gov_cancel (upgrade, buffer closed): total {} CU", m.compute_units_consumed);
    assert_eq!(g.gov().pending_kind, 0);
    // FIX (review): the cancelled buffer's rent goes back to the recorded spill.
    assert_eq!(g.env.lamports(&buffer), 0);
    assert_eq!(g.env.lamports(&spill), buffer_rent);
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &spill)), QErr::NoPending);

    // And a new proposal is possible, with a fresh eta.
    let buffer2 = g.new_upgrade_buffer(&gauth, &fake_elf(0xD5));
    ok(g.propose_upgrade(&buffer2, &spill));
    assert_eq!(g.gov().eta, NOW + GOV_DELAY + 5 + GOV_DELAY);
}

/// FIX (review): cancelling an upgrade must name the recorded buffer and
/// spill, so the rent can only go where the signed proposal said; a proposal
/// whose spill is the buffer itself (never executable, never reclaimable) is refused.
#[test]
fn cancel_upgrade_needs_the_recorded_accounts_and_spill_is_not_the_buffer() {
    let mut g = GovEnv::new(1);
    g.setup();
    let gauth = gov_authority_pda();
    let key = PqKey::from_label("gov-key-A");
    let buffer = g.new_upgrade_buffer(&gauth, &fake_elf(0xE1));

    // spill == buffer is refused before the signature is checked.
    qerr(&g.propose_upgrade(&buffer, &buffer), QErr::SpillIsBuffer);

    let spill = Keypair::new().pubkey();
    ok(g.propose_upgrade(&buffer, &spill));
    let action = cancel_action(&g.gov().proposal_digest);
    // Without the reclaim accounts.
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE, &action);
    qerr(&g.send_cu(GovEnv::ix_cancel(&sb, DEADLINE)), QErr::CancelAccountsMissing);
    // With another rent recipient, or another buffer.
    let thief = Keypair::new().pubkey();
    qerr(&g.send_cu(GovEnv::ix_cancel_upgrade(&sb, DEADLINE, &buffer, &thief)), QErr::PendingAccountMismatch);
    let other = g.new_upgrade_buffer(&gauth, &fake_elf(0xE2));
    qerr(&g.send_cu(GovEnv::ix_cancel_upgrade(&sb, DEADLINE, &other, &spill)), QErr::PendingAccountMismatch);
    // The same signature with the recorded accounts works.
    ok(g.send_cu(GovEnv::ix_cancel_upgrade(&sb, DEADLINE, &buffer, &spill)));
    assert_eq!(g.env.lamports(&thief), 0);
    assert!(g.env.lamports(&spill) > 0);

    // Cancelling a rotation needs none of them.
    let sb = g.sign_upload(&key, KIND_ROTATE, DEADLINE, &rotate_action(ALG_SLH_DSA_SHA2_128S, &[7u8; 32]));
    ok(g.send_cu(GovEnv::ix_propose_rotate(&sb, DEADLINE, ALG_SLH_DSA_SHA2_128S, &[7u8; 32])));
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE, &cancel_action(&g.gov().proposal_digest));
    ok(g.send_cu(GovEnv::ix_cancel(&sb, DEADLINE)));
    assert_eq!(g.gov().pending_kind, 0);
}

// ---------------------------------------------------------------------- rotate

#[test]
fn rotate_key_is_timelocked_and_replaces_the_key() {
    let mut g = GovEnv::new(1);
    g.setup();
    let old = PqKey::from_label("gov-key-A");
    let new = PqKey::from_label("gov-key-B");

    // Unsupported algorithm ids are refused before anything else.
    let sb = g.sign_upload(&old, KIND_ROTATE, DEADLINE, &rotate_action(0x0202, &new.pk));
    qerr(&g.send_cu(GovEnv::ix_propose_rotate(&sb, DEADLINE, 0x0202, &new.pk)), QErr::UnsupportedAlgorithm);

    let sb = g.sign_upload(&old, KIND_ROTATE, DEADLINE, &rotate_action(ALG_SLH_DSA_SHA2_128S, &new.pk));
    ok(g.send_cu(GovEnv::ix_propose_rotate(&sb, DEADLINE, ALG_SLH_DSA_SHA2_128S, &new.pk)));
    let p = g.gov();
    assert_eq!((p.pending_kind, p.eta, p.new_pk, p.new_algorithm), (KIND_ROTATE, NOW + GOV_DELAY, new.pk, ALG_SLH_DSA_SHA2_128S));
    assert_eq!(p.pk, old.pk, "still the old key until executed");

    qerr(&g.send_cu(GovEnv::ix_execute_rotate()), QErr::TimelockActive);
    // The wrong kind of execute is refused.
    g.warp(NOW + GOV_DELAY);
    let buffer = g.new_upgrade_buffer(&gov_authority_pda(), &fake_elf(1));
    qerr(&g.send_cu(GovEnv::ix_execute_upgrade(&buffer, &Keypair::new().pubkey())), QErr::WrongPendingKind);
    ok(g.send_cu(GovEnv::ix_execute_rotate()));
    assert_eq!((g.gov().pk, g.gov().pending_kind), (new.pk, 0));

    // The old key no longer works; the new one does.
    let sb = g.sign_upload(&old, KIND_ROTATE, DEADLINE, &rotate_action(ALG_SLH_DSA_SHA2_128S, &old.pk));
    qerr(&g.send_cu(GovEnv::ix_propose_rotate(&sb, DEADLINE, ALG_SLH_DSA_SHA2_128S, &old.pk)), QErr::BadSignature);
    let sb = g.sign_upload(&new, KIND_ROTATE, DEADLINE, &rotate_action(ALG_SLH_DSA_SHA2_128S, &old.pk));
    ok(g.send_cu(GovEnv::ix_propose_rotate(&sb, DEADLINE, ALG_SLH_DSA_SHA2_128S, &old.pk)));
}

// ----------------------------------------------------------------------- close

#[test]
fn close_after_vault_is_emptied() {
    let mut g = GovEnv::new(1);
    g.setup();

    // A vault is funded and then emptied with a real signature (existing flow).
    let vkey = PqKey::from_label("close-vault");
    let state = g.env.init_vault(&vkey.pk);
    let (v_auth, _) = authority_pda(&state);
    let payer = g.env.payer.pubkey();
    ok(g.env.send(&[system_transfer(&payer, &v_auth, LAMPORTS_PER_SOL)], &[]));
    let owner_wallet = Keypair::new().pubkey();
    let ixs = vec![CpiInstruction::from_ix(&system_transfer(&v_auth, &owner_wallet, LAMPORTS_PER_SOL))];
    ok(g.env.sign_and_execute(&vkey, &state, DEADLINE, &ixs));
    assert_eq!(g.env.lamports(&v_auth), 0, "vault emptied before the close");

    // A valid vault `rotate` is prepared (signed, uploaded) now and tried after the close.
    let new_vault_pk = PqKey::from_label("close-vault-2").pk;
    let sig = vkey.sign(&rotate_digest(&state, g.env.vault(&state).nonce, DEADLINE, ALG_SLH_DSA_SHA2_128S, &new_vault_pk));
    let writer = g.env.funded_keypair(LAMPORTS_PER_SOL);
    let (vbuf, _) = g.env.upload_sig(&state, &writer, &sig);

    // Propose close; the proposal is public and timelocked.
    let key = PqKey::from_label("gov-key-A");
    let recipient = Keypair::new().pubkey();
    let sb = g.sign_upload(&key, KIND_CLOSE, DEADLINE, &close_action(&recipient));
    let m = ok(g.send_cu(GovEnv::ix_propose_close(&sb, DEADLINE, &recipient)));
    println!("[cu] gov_propose_close: total {} CU", m.compute_units_consumed);
    assert_eq!((g.gov().pending_kind, g.gov().spill), (KIND_CLOSE, recipient.to_bytes()));
    qerr(&g.send_cu(GovEnv::ix_execute_close(&recipient)), QErr::TimelockActive);

    g.warp(NOW + GOV_DELAY);
    qerr(&g.send_cu(GovEnv::ix_execute_close(&Keypair::new().pubkey())), QErr::PendingAccountMismatch);
    let rent = g.env.lamports(&programdata_pda());
    assert!(rent > 0);
    let m = ok(g.send_cu(GovEnv::ix_execute_close(&recipient)));
    println!("[cu] gov_execute_close: total {} CU", m.compute_units_consumed);
    assert_eq!(g.env.lamports(&recipient), rent, "ProgramData rent goes to the signed recipient");
    assert_eq!(g.env.lamports(&programdata_pda()), 0);

    // The program is gone: no vault can ever act again, with a perfectly valid signature.
    let res = g.env.send(&[cu_limit(1_400_000), Env::ix_rotate(&state, &vbuf, DEADLINE, ALG_SLH_DSA_SHA2_128S, &new_vault_pk)], &[]);
    assert!(res.is_err() && custom_error(&res).is_none(), "a closed program cannot be invoked: {:?}", res.as_ref().err().map(|e| &e.err));
}

// ------------------------------------------------------------------- gov_init

#[test]
fn gov_init_only_by_the_current_upgrade_authority() {
    let mut g = GovEnv::new(1);
    let key = PqKey::from_label("gov-key-A");

    // A stranger cannot init (front-running is impossible).
    let stranger = g.env.funded_keypair(LAMPORTS_PER_SOL);
    qerr(&g.init_with(&stranger, &key, DEADLINE), QErr::NotUpgradeAuthority);
    // Proof of possession by another key than the one being registered.
    let auth = g.old_authority.insecure_clone();
    qerr(&g.init_with(&auth, &PqKey::from_label("someone-else"), DEADLINE), QErr::BadSignature);
    // Expired.
    qerr(&g.init_with(&auth, &key, NOW - 1), QErr::Expired);
    // Proposals mean nothing before the authority has moved.
    let buffer = g.new_upgrade_buffer(&gov_authority_pda(), &fake_elf(5));
    assert!(g.env.svm.get_account(&gov_pda()).map(|a| a.lamports == 0).unwrap_or(true));

    ok(g.init_with(&auth, &key, DEADLINE));
    let spill = Keypair::new().pubkey();
    qerr(&g.propose_upgrade(&buffer, &spill), QErr::AuthorityNotGovernance);
    // No second init.
    assert!(g.init_with(&auth, &key, DEADLINE).is_err());
    // Move the authority; now the proposal passes the authority check.
    g.move_authority();
    ok(g.propose_upgrade(&buffer, &spill));
}

/// If the authority moved before `gov_init`, nobody can ever init (the PDA cannot sign).
#[test]
fn gov_init_after_the_authority_moved_is_impossible() {
    let mut g = GovEnv::new(1);
    let auth = g.old_authority.insecure_clone();
    ok(g.env.send_as(&auth, &[GovEnv::ix_set_authority(&auth.pubkey(), &gov_authority_pda())]));
    let key = PqKey::from_label("gov-key-A");
    qerr(&g.init_with(&auth, &key, DEADLINE), QErr::NotUpgradeAuthority);
}

// ------------------------------------------------------ the old key is retired

#[test]
fn old_ed25519_authority_cannot_upgrade_after_the_move() {
    let mut g = GovEnv::new(1);
    g.setup();
    let auth = g.old_authority.insecure_clone();
    let mock = read_so("qvault_mock.so");
    // A buffer the old key controls, as the pre-governance flow would have produced.
    let buffer = g.new_upgrade_buffer(&auth.pubkey(), &mock);
    let spill = auth.pubkey();
    let res = g.env.send_as(&auth, &[GovEnv::ix_loader_upgrade(&buffer, &spill, &auth.pubkey())]);
    assert_eq!(instruction_error(&res), Some(InstructionError::IncorrectAuthority), "{:?}", res.as_ref().err().map(|e| &e.err));
    // Nor can it take the authority back.
    let res = g.env.send_as(&auth, &[GovEnv::ix_set_authority(&auth.pubkey(), &auth.pubkey())]);
    assert!(res.is_err());
    assert_eq!(g.programdata_authority(), Some(gov_authority_pda()));
}

// ------------------------------------------------------------ cross-cluster

/// The same program id and governance key on two clusters: a signature made
/// for one is useless on the other (SPEC §6.4).
#[test]
fn signature_does_not_replay_on_another_cluster() {
    let mut a = GovEnv::new(1);
    let mut b = GovEnv::new(2);
    a.setup();
    b.setup();
    assert_ne!(a.gov().cluster_id, b.gov().cluster_id);
    assert_eq!(a.gov().nonce, b.gov().nonce);

    let elf = fake_elf(0xE5);
    let addr = Keypair::new().pubkey();
    for g in [&mut a, &mut b] {
        fixed_buffer(g, addr, &gov_authority_pda(), &elf);
    }
    let spill = Keypair::new().pubkey();
    let sha = sha256(&[&elf]);
    let key = PqKey::from_label("gov-key-A");
    let digest_a = gov_digest(&a.gov().cluster_id, KIND_UPGRADE, a.gov().nonce, DEADLINE, &upgrade_action(&addr, &sha, &spill));
    let sig = key.sign(&digest_a);

    // Replayed on B: rejected.
    let sb_b = b.upload(&sig);
    qerr(&b.send_cu(GovEnv::ix_propose_upgrade(&sb_b, &addr, DEADLINE, &sha, &spill)), QErr::BadSignature);
    assert_eq!(b.gov().pending_kind, 0);
    // On its own cluster the same signature is fine.
    let sb_a = a.upload(&sig);
    ok(a.send_cu(GovEnv::ix_propose_upgrade(&sb_a, &addr, DEADLINE, &sha, &spill)));
}

// ------------------------------------------------------- OtterSec verify PDA

/// SHA-256 of `solana program dump verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`
/// from mainnet on 2026-12-05 (269,648 bytes, last deployed in slot 294017967).
const OTTER_MAINNET_SHA256: &str = "b501789b71bb383556f7c1cc7a01e51ae9bb4111bf14e4dec9f09b18e506307a";
const REPO: &str = "https://github.com/vsmelov/qvault-solana";
const ARGS: [&str; 4] = [
    "--library-name",
    "qvault",
    "-b",
    "solanafoundation/solana-verifiable-build@sha256:12fd4c0a0790f0fc41ef74b0cdb6bccc167ba6137eb1adb749bac649481c86bd",
];

/// The mainnet OtterSec verify program, dumped into `target/deploy/otter_verify.so`
/// (or `$OTTER_VERIFY_SO`). Not committed: it is OtterSec's binary.
fn otter_so() -> Option<Vec<u8>> {
    let p = std::env::var("OTTER_VERIFY_SO").map(std::path::PathBuf::from).unwrap_or_else(|_| deploy_dir().join("otter_verify.so"));
    std::fs::read(p).ok()
}

fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn propose_verify(g: &mut GovEnv, code: &[u8; 32], data: &[u8]) -> TxResult {
    let key = PqKey::from_label("gov-key-A");
    let data_sha = sha256(&[data]);
    let sb = g.sign_upload(&key, KIND_VERIFY, DEADLINE + 10 * GOV_DELAY, &verify_action(code, &data_sha));
    g.send_cu(GovEnv::ix_propose_verify(&sb, DEADLINE + 10 * GOV_DELAY, code, &data_sha))
}

fn cancel_pending(g: &mut GovEnv) {
    let key = PqKey::from_label("gov-key-A");
    let sb = g.sign_upload(&key, KIND_CANCEL, DEADLINE + 10 * GOV_DELAY, &cancel_action(&g.gov().proposal_digest));
    ok(g.send_cu(GovEnv::ix_cancel(&sb, DEADLINE + 10 * GOV_DELAY)));
}

/// SPEC §6.13: with the upgrade authority at the governance PDA, a PQ-signed,
/// timelocked action writes the OtterSec verify PDA through the REAL mainnet
/// `otter-verify` program: initialize, update, close. Refused: wrong code hash
/// at propose, other data at execute, an unknown instruction, and a verify
/// program whose code changed between propose and execute.
#[test]
fn ottersec_verify_pda_is_written_only_by_a_governed_action() {
    let Some(otter) = otter_so() else {
        println!("SKIPPED: no target/deploy/otter_verify.so (solana program dump -um verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC target/deploy/otter_verify.so)");
        return;
    };
    assert_eq!(hexs(&sha256(&[&otter])), OTTER_MAINNET_SHA256, "not the mainnet otter-verify dump");
    let code = sha256(&[&otter]);
    let mut g = GovEnv::new(1);
    let otter_upgrade_authority = Keypair::new().pubkey();
    install_upgradeable(&mut g.env.svm, &OTTER_VERIFY_ID, &otter_upgrade_authority, &otter);
    g.setup();
    // gov_authority pays the PDA rent (the runbook funds it with 0.01 SOL).
    g.env.svm.airdrop(&gov_authority_pda(), 10_000_000).unwrap();
    let pda = otter_build_params_pda();

    // --- initialize
    let commit1 = "1111111111111111111111111111111111111111";
    let init = otter_ix_data(OTTER_IX_INITIALIZE, REPO, commit1, &ARGS, 12_345);
    qerr(&propose_verify(&mut g, &[1u8; 32], &init), QErr::VerifyCodeMismatch);
    let m = ok(propose_verify(&mut g, &code, &init));
    println!("[cu] gov_propose_verify (hash 269,648 B + SLH-DSA): total {} CU", m.compute_units_consumed);
    let st = g.gov();
    assert_eq!((st.pending_kind, st.eta), (KIND_VERIFY, NOW + GOV_DELAY));
    qerr(&g.send_cu(GovEnv::ix_execute_verify(&init)), QErr::TimelockActive);
    g.warp(NOW + GOV_DELAY);
    let mut other = init.clone();
    *other.last_mut().unwrap() ^= 1; // another deployed_slot
    qerr(&g.send_cu(GovEnv::ix_execute_verify(&other)), QErr::VerifyInstructionMismatch);
    let m = ok(g.send_cu(GovEnv::ix_execute_verify(&init)));
    println!("[cu] gov_execute_verify (initialize): total {} CU", m.compute_units_consumed);
    let acc = g.env.svm.get_account(&pda).expect("verify PDA");
    assert_eq!(acc.owner, OTTER_VERIFY_ID);
    assert_eq!(&acc.data[8..40], PROGRAM_ID.as_ref(), "BuildParams.address");
    assert_eq!(&acc.data[40..72], gov_authority_pda().as_ref(), "BuildParams.signer");
    assert!(acc.data.windows(40).any(|w| w == commit1.as_bytes()));
    assert_eq!(g.gov().pending_kind, 0);
    qerr(&g.send_cu(GovEnv::ix_execute_verify(&init)), QErr::NoPending);

    // --- update, but OtterSec's program changes between propose and execute: refused
    let commit2 = "2222222222222222222222222222222222222222";
    let update = otter_ix_data(OTTER_IX_UPDATE, REPO, commit2, &ARGS, 23_456);
    ok(propose_verify(&mut g, &code, &update));
    g.warp(NOW + 3 * GOV_DELAY);
    install_upgradeable(&mut g.env.svm, &OTTER_VERIFY_ID, &otter_upgrade_authority, &g.elf.clone());
    qerr(&g.send_cu(GovEnv::ix_execute_verify(&update)), QErr::VerifyCodeMismatch);
    install_upgradeable(&mut g.env.svm, &OTTER_VERIFY_ID, &otter_upgrade_authority, &otter);
    g.warp(NOW + 3 * GOV_DELAY + 1);
    ok(g.send_cu(GovEnv::ix_execute_verify(&update)));
    let acc = g.env.svm.get_account(&pda).unwrap();
    assert!(acc.data.windows(40).any(|w| w == commit2.as_bytes()));

    // --- an instruction other than initialize/update/close is refused even when signed
    let foreign = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
    ok(propose_verify(&mut g, &code, &foreign));
    g.warp(NOW + 5 * GOV_DELAY);
    qerr(&g.send_cu(GovEnv::ix_execute_verify(&foreign)), QErr::VerifyInstructionMismatch);
    cancel_pending(&mut g);

    // --- close: the PDA rent returns to gov_authority
    let before = g.env.lamports(&gov_authority_pda());
    let close = OTTER_IX_CLOSE.to_vec();
    ok(propose_verify(&mut g, &code, &close));
    g.warp(NOW + 7 * GOV_DELAY);
    ok(g.send_cu(GovEnv::ix_execute_verify(&close)));
    assert!(g.env.svm.get_account(&pda).map_or(true, |a| a.lamports == 0));
    assert!(g.env.lamports(&gov_authority_pda()) > before);
}
