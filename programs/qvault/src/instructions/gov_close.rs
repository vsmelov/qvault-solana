//! `gov_propose_close` and `gov_execute_close` (SPEC-qvault-solana-v1 §6.8).
//!
//! # WARNING: closing the program makes every vault's funds unreachable, forever
//!
//! The loader's `Close` deletes the ProgramData account. From then on the
//! program cannot be invoked, so no vault can ever `execute` again: SOL and
//! tokens held by every vault `authority` PDA are **permanently locked**, and
//! the program id cannot be redeployed. This exists only so a prototype can
//! reclaim the ProgramData rent. **Every vault must be emptied first.** The
//! program cannot check that; it is an operational duty. The proposal is
//! public and timelocked so that users can withdraw during the delay.

use anchor_lang::prelude::*;

use crate::constants::{GOV_AUTHORITY_SEED, GOV_DELAY_SECS, GOV_KIND_CLOSE, GOV_KIND_NONE, GOV_SEED};
use crate::errors::QVaultError;
use crate::gov::auth::{now, verify_signed};
use crate::gov::digest::close_action_hash;
use crate::gov::loader::{cpi_close, programdata_authority, LOADER_ID};
use crate::gov::state::{GovExecuted, GovProposed, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_propose_close`.
#[derive(Accounts)]
pub struct GovProposeClose<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// CHECK: address-checked; compared with the ProgramData authority.
    #[account(seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// CHECK: owner, layout and authority checked in the handler.
    #[account(seeds = [crate::ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub program_data: UncheckedAccount<'info>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Records a close proposal. `recipient` receives the ProgramData rent.
pub fn gov_propose_close_handler(ctx: Context<GovProposeClose>, deadline: i64, recipient: Pubkey) -> Result<()> {
    require!(ctx.accounts.gov.pending.kind == GOV_KIND_NONE, QVaultError::PendingExists);
    let authority = ctx.accounts.gov_authority.key();
    let current = programdata_authority(&ctx.accounts.program_data.to_account_info())?;
    require!(current == Some(authority), QVaultError::AuthorityNotGovernance);

    let action = close_action_hash(&recipient);
    let gov_key = ctx.accounts.gov.key();
    let digest = verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_CLOSE, deadline, &action)?;

    let eta = now()?.checked_add(GOV_DELAY_SECS).ok_or(QVaultError::NonceOverflow)?;
    ctx.accounts.gov.pending = PendingAction {
        kind: GOV_KIND_CLOSE,
        eta,
        proposal_digest: digest,
        buffer: Pubkey::default(),
        buffer_sha256: [0u8; 32],
        spill: recipient,
        new_algorithm: 0,
        new_pk: [0u8; 32],
    };
    msg!("qvault: CLOSE proposed; all vault funds become unreachable if executed");
    emit!(GovProposed {
        kind: GOV_KIND_CLOSE,
        eta,
        proposal_digest: digest,
        buffer: Pubkey::default(),
        buffer_sha256: [0u8; 32],
        spill: recipient,
        new_algorithm: 0,
        new_pk: [0u8; 32],
    });
    Ok(())
}

/// Accounts of `gov_execute_close`. No signer is needed beyond the fee payer.
#[derive(Accounts)]
pub struct GovExecuteClose<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// CHECK: address-checked; signs the loader CPI through `invoke_signed`.
    #[account(seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// CHECK: the loader validates it against `program`.
    #[account(mut, seeds = [crate::ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub program_data: UncheckedAccount<'info>,

    /// This program's own account. CHECK: address-checked.
    #[account(mut, address = crate::ID)]
    pub program: UncheckedAccount<'info>,

    /// CHECK: must equal `pending.spill`.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,

    /// CHECK: address-checked.
    #[account(address = LOADER_ID)]
    pub loader: UncheckedAccount<'info>,
}

/// Closes the program once `now >= eta`. Permissionless. IRREVERSIBLE.
pub fn gov_execute_close_handler(ctx: Context<GovExecuteClose>) -> Result<()> {
    let pending = ctx.accounts.gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);
    require!(pending.kind == GOV_KIND_CLOSE, QVaultError::WrongPendingKind);
    require!(now()? >= pending.eta, QVaultError::TimelockActive);
    require_keys_eq!(ctx.accounts.recipient.key(), pending.spill, QVaultError::PendingAccountMismatch);

    ctx.accounts.gov.pending = PendingAction::default();
    emit!(GovExecuted { kind: GOV_KIND_CLOSE, proposal_digest: pending.proposal_digest });

    let bump = [ctx.accounts.gov.auth_bump];
    let seeds: [&[u8]; 2] = [GOV_AUTHORITY_SEED, &bump];
    cpi_close(
        &ctx.accounts.program_data.to_account_info(),
        &ctx.accounts.recipient.to_account_info(),
        &ctx.accounts.gov_authority.to_account_info(),
        &ctx.accounts.program.to_account_info(),
        &ctx.accounts.loader.to_account_info(),
        &seeds,
    )
}
