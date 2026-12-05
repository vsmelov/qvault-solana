//! `gov_cancel` (SPEC-qvault-solana-v1 §6.7): PQ-signed, valid at any time
//! while an action is pending (before and after its `eta`).
//!
//! Cancelling an upgrade also closes the proposed loader buffer and sends its
//! rent to the recorded `spill`. The buffer's authority is the governance PDA,
//! and no other instruction can ever close it, so without this its rent
//! (about 1.5 SOL for a 300 KB program) would stay locked for good.

use anchor_lang::prelude::*;

use crate::constants::{GOV_AUTHORITY_SEED, GOV_KIND_CANCEL, GOV_KIND_NONE, GOV_KIND_UPGRADE, GOV_SEED};
use crate::errors::QVaultError;
use crate::gov::auth::verify_signed;
use crate::gov::digest::cancel_action_hash;
use crate::gov::loader::{cpi_close_buffer, LOADER_ID};
use crate::gov::state::{GovCancelled, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_cancel`. The three optional accounts are required when
/// the pending action is an upgrade; pass the program id for "none" otherwise.
#[derive(Accounts)]
pub struct GovCancel<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,

    /// CHECK: address-checked; signs the buffer close through `invoke_signed`.
    #[account(seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// Upgrade only: the proposed loader buffer. CHECK: must equal `pending.buffer`.
    #[account(mut)]
    pub upgrade_buffer: Option<UncheckedAccount<'info>>,

    /// Upgrade only: receives the buffer rent. CHECK: must equal `pending.spill`.
    #[account(mut)]
    pub spill: Option<UncheckedAccount<'info>>,

    /// Upgrade only. CHECK: address-checked.
    #[account(address = LOADER_ID)]
    pub loader: Option<UncheckedAccount<'info>>,
}

/// Clears the pending action. The signature binds the pending proposal's digest.
pub fn gov_cancel_handler(ctx: Context<GovCancel>, deadline: i64) -> Result<()> {
    let pending = ctx.accounts.gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);

    // Upgrade: the reclaim accounts must be the recorded ones (checked before
    // the signature, so a wrong account list costs no verification).
    let reclaim = if pending.kind == GOV_KIND_UPGRADE {
        let (Some(buffer), Some(spill), Some(loader)) =
            (&ctx.accounts.upgrade_buffer, &ctx.accounts.spill, &ctx.accounts.loader)
        else {
            return err!(QVaultError::CancelAccountsMissing);
        };
        require_keys_eq!(buffer.key(), pending.buffer, QVaultError::PendingAccountMismatch);
        require_keys_eq!(spill.key(), pending.spill, QVaultError::PendingAccountMismatch);
        Some((buffer.to_account_info(), spill.to_account_info(), loader.to_account_info()))
    } else {
        None
    };

    let action = cancel_action_hash(&pending.proposal_digest);
    let gov_key = ctx.accounts.gov.key();
    verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_CANCEL, deadline, &action)?;

    ctx.accounts.gov.pending = PendingAction::default();
    emit!(GovCancelled { kind: pending.kind, proposal_digest: pending.proposal_digest });

    if let Some((buffer, spill, loader)) = reclaim {
        let bump = [ctx.accounts.gov.auth_bump];
        let seeds: [&[u8]; 2] = [GOV_AUTHORITY_SEED, &bump];
        cpi_close_buffer(&buffer, &spill, &ctx.accounts.gov_authority.to_account_info(), &loader, &seeds)?;
    }
    Ok(())
}
