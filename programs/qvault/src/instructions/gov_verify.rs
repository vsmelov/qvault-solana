//! `gov_propose_verify` and `gov_execute_verify` (SPEC-qvault-solana-v1 §6.13):
//! the OtterSec "verified build" badge under a governance upgrade authority.
//!
//! OtterSec reads the verify PDA `["otter_verify", upgrade_authority, program]`
//! of the program `verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC`. Once the
//! upgrade authority is `gov_authority`, only `gov_authority` can write that
//! PDA, so this action lets it sign exactly one instruction to that program,
//! PQ-signed and timelocked like every other governance action.
//!
//! What is pinned (nothing generic):
//! - the callee: [`OTTER_VERIFY_ID`], and the SHA-256 of its executable bytes
//!   (signed at propose, re-checked at execute). Signer privileges travel
//!   through a CPI, so a changed verify program (it is upgradeable by
//!   OtterSec) could otherwise use `gov_authority`'s signature for a loader
//!   `Upgrade` of this program; with the code pinned it never runs;
//! - the instruction: `initialize`, `update` or `close` only, data bound by hash;
//! - the accounts: built here, not supplied: the verify PDA of
//!   `(gov_authority, this program)`, `gov_authority` (writable signer: it pays
//!   the PDA rent), this program, and the System program.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke_signed;
use solana_sha256_hasher::hashv;

use crate::constants::{
    GOV_AUTHORITY_SEED, GOV_DELAY_SECS, GOV_KIND_NONE, GOV_KIND_VERIFY, GOV_SEED, OTTER_IX_CLOSE, OTTER_IX_INITIALIZE,
    OTTER_IX_UPDATE, OTTER_VERIFY_ID, OTTER_VERIFY_SEED,
};
use crate::errors::QVaultError;
use crate::gov::auth::{now, verify_signed};
use crate::gov::digest::verify_action_hash;
use crate::gov::loader::{programdata_code_hash, LOADER_ID};
use crate::gov::state::{GovExecuted, GovProposed, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_propose_verify`.
#[derive(Accounts)]
pub struct GovProposeVerify<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// ProgramData of the OtterSec verify program (derived, not trusted).
    /// CHECK: owner and layout checked when hashing.
    #[account(seeds = [OTTER_VERIFY_ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub verify_program_data: UncheckedAccount<'info>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Records a verify-PDA write. `verify_code_sha256` is SHA-256 of the verify
/// program's executable bytes (the file `solana program dump` writes);
/// `data_sha256` is SHA-256 of the instruction data `solana-verify export-pda-tx` built.
pub fn gov_propose_verify_handler(
    ctx: Context<GovProposeVerify>,
    deadline: i64,
    verify_code_sha256: [u8; 32],
    data_sha256: [u8; 32],
) -> Result<()> {
    require!(ctx.accounts.gov.pending.kind == GOV_KIND_NONE, QVaultError::PendingExists);
    let code = programdata_code_hash(&ctx.accounts.verify_program_data.to_account_info())?;
    require!(code == verify_code_sha256, QVaultError::VerifyCodeMismatch);

    let action = verify_action_hash(&verify_code_sha256, &data_sha256);
    let gov_key = ctx.accounts.gov.key();
    let digest = verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_VERIFY, deadline, &action)?;

    let eta = now()?.checked_add(GOV_DELAY_SECS).ok_or(QVaultError::NonceOverflow)?;
    // Field reuse (layout unchanged, SPEC §6.2): buffer = verify program id,
    // buffer_sha256 = its code hash, new_pk = SHA-256 of the instruction data.
    ctx.accounts.gov.pending = PendingAction {
        kind: GOV_KIND_VERIFY,
        eta,
        proposal_digest: digest,
        buffer: OTTER_VERIFY_ID,
        buffer_sha256: verify_code_sha256,
        spill: Pubkey::default(),
        new_algorithm: 0,
        new_pk: data_sha256,
    };
    emit!(GovProposed {
        kind: GOV_KIND_VERIFY,
        eta,
        proposal_digest: digest,
        buffer: OTTER_VERIFY_ID,
        buffer_sha256: verify_code_sha256,
        spill: Pubkey::default(),
        new_algorithm: 0,
        new_pk: data_sha256,
    });
    Ok(())
}

/// Accounts of `gov_execute_verify`. No signer is needed beyond the fee payer.
#[derive(Accounts)]
pub struct GovExecuteVerify<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// Signs the CPI and pays the verify PDA's rent (fund it with a little SOL first).
    /// CHECK: address-checked.
    #[account(mut, seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// The verify PDA `["otter_verify", gov_authority, this program]`.
    /// CHECK: address-checked; written by the verify program.
    #[account(
        mut,
        seeds = [OTTER_VERIFY_SEED, gov_authority.key().as_ref(), crate::ID.as_ref()],
        bump,
        seeds::program = OTTER_VERIFY_ID,
    )]
    pub build_params: UncheckedAccount<'info>,

    /// This program (the `program_address` the PDA describes).
    /// CHECK: address-checked.
    #[account(address = crate::ID)]
    pub program: UncheckedAccount<'info>,

    /// CHECK: address-checked; the only foreign program `gov_authority` signs for.
    #[account(address = OTTER_VERIFY_ID)]
    pub verify_program: UncheckedAccount<'info>,

    /// CHECK: derived; hashed and compared with the recorded code hash.
    #[account(seeds = [OTTER_VERIFY_ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub verify_program_data: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

/// Executes the pending verify-PDA write once `now >= eta`. Permissionless:
/// `data` must hash to the recorded value.
pub fn gov_execute_verify_handler(ctx: Context<GovExecuteVerify>, data: Vec<u8>) -> Result<()> {
    let pending = ctx.accounts.gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);
    require!(pending.kind == GOV_KIND_VERIFY, QVaultError::WrongPendingKind);
    require!(now()? >= pending.eta, QVaultError::TimelockActive);
    require!(hashv(&[&data]).to_bytes() == pending.new_pk, QVaultError::VerifyInstructionMismatch);
    require!(data.len() >= 8, QVaultError::VerifyInstructionMismatch);
    let disc: [u8; 8] = data[..8].try_into().unwrap();
    let with_system = match disc {
        OTTER_IX_INITIALIZE | OTTER_IX_UPDATE => true,
        OTTER_IX_CLOSE => false,
        _ => return err!(QVaultError::VerifyInstructionMismatch),
    };
    let code = programdata_code_hash(&ctx.accounts.verify_program_data.to_account_info())?;
    require!(code == pending.buffer_sha256, QVaultError::VerifyCodeMismatch);

    ctx.accounts.gov.pending = PendingAction::default();
    emit!(GovExecuted { kind: GOV_KIND_VERIFY, proposal_digest: pending.proposal_digest });

    // The account list of `otter_verify::{initialize, update}` (`close` has no System program).
    let mut accounts = vec![
        AccountMeta::new(ctx.accounts.build_params.key(), false),
        AccountMeta::new(ctx.accounts.gov_authority.key(), true),
        AccountMeta::new_readonly(crate::ID, false),
    ];
    let mut infos = vec![
        ctx.accounts.build_params.to_account_info(),
        ctx.accounts.gov_authority.to_account_info(),
        ctx.accounts.program.to_account_info(),
    ];
    if with_system {
        accounts.push(AccountMeta::new_readonly(ctx.accounts.system_program.key(), false));
        infos.push(ctx.accounts.system_program.to_account_info());
    }
    infos.push(ctx.accounts.verify_program.to_account_info());
    let ix = Instruction { program_id: OTTER_VERIFY_ID, accounts, data };
    let bump = [ctx.accounts.gov.auth_bump];
    let seeds: [&[u8]; 2] = [GOV_AUTHORITY_SEED, &bump];
    invoke_signed(&ix, &infos, &[&seeds])?;
    Ok(())
}
