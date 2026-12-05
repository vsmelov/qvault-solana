//! `gov_cancel` (SPEC-qvault-solana-v1 §6.7): PQ-signed, valid at any time
//! while an action is pending (before and after its `eta`).

use anchor_lang::prelude::*;

use crate::constants::{GOV_KIND_CANCEL, GOV_KIND_NONE, GOV_SEED};
use crate::errors::QVaultError;
use crate::gov::auth::verify_signed;
use crate::gov::digest::cancel_action_hash;
use crate::gov::state::{GovCancelled, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_cancel`.
#[derive(Accounts)]
pub struct GovCancel<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Clears the pending action. The signature binds the pending proposal's digest.
pub fn gov_cancel_handler(ctx: Context<GovCancel>, deadline: i64) -> Result<()> {
    let pending = ctx.accounts.gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);

    let action = cancel_action_hash(&pending.proposal_digest);
    let gov_key = ctx.accounts.gov.key();
    verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_CANCEL, deadline, &action)?;

    ctx.accounts.gov.pending = PendingAction::default();
    emit!(GovCancelled { kind: pending.kind, proposal_digest: pending.proposal_digest });
    Ok(())
}
