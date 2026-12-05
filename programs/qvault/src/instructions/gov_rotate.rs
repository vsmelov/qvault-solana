//! `gov_propose_rotate` and `gov_execute_rotate` (SPEC-qvault-solana-v1 §6.7):
//! replace the governance key, PQ-signed by the current key and timelocked.
//!
//! DEVIATION (from the brief's single `gov_rotate_key`): the instruction is
//! split into propose and execute like the other timelocked actions. A
//! single instruction cannot both be signed now and take effect later without
//! storing the proposal, and storing it is exactly the pending-action design.

use anchor_lang::prelude::*;

use crate::constants::{
    is_supported_algorithm, GOV_DELAY_SECS, GOV_KIND_NONE, GOV_KIND_ROTATE, GOV_SEED, PK_LEN,
};
use crate::errors::QVaultError;
use crate::gov::auth::{now, verify_signed};
use crate::gov::digest::rotate_action_hash;
use crate::gov::state::{GovExecuted, GovProposed, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_propose_rotate`.
#[derive(Accounts)]
pub struct GovProposeRotate<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Records a rotation proposal signed by the current governance key.
pub fn gov_propose_rotate_handler(
    ctx: Context<GovProposeRotate>,
    deadline: i64,
    new_algorithm: u16,
    new_pk: [u8; PK_LEN],
) -> Result<()> {
    require!(ctx.accounts.gov.pending.kind == GOV_KIND_NONE, QVaultError::PendingExists);
    // Never lock governance under a key this program cannot verify.
    require!(is_supported_algorithm(new_algorithm), QVaultError::UnsupportedAlgorithm);

    let action = rotate_action_hash(new_algorithm, &new_pk);
    let gov_key = ctx.accounts.gov.key();
    let digest = verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_ROTATE, deadline, &action)?;

    let eta = now()?.checked_add(GOV_DELAY_SECS).ok_or(QVaultError::NonceOverflow)?;
    ctx.accounts.gov.pending = PendingAction {
        kind: GOV_KIND_ROTATE,
        eta,
        proposal_digest: digest,
        buffer: Pubkey::default(),
        buffer_sha256: [0u8; 32],
        spill: Pubkey::default(),
        new_algorithm,
        new_pk,
    };
    emit!(GovProposed {
        kind: GOV_KIND_ROTATE,
        eta,
        proposal_digest: digest,
        buffer: Pubkey::default(),
        buffer_sha256: [0u8; 32],
        spill: Pubkey::default(),
        new_algorithm,
        new_pk,
    });
    Ok(())
}

/// Accounts of `gov_execute_rotate`. No signer is needed beyond the fee payer.
#[derive(Accounts)]
pub struct GovExecuteRotate<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,
}

/// Installs the new key once `now >= eta`. Permissionless.
pub fn gov_execute_rotate_handler(ctx: Context<GovExecuteRotate>) -> Result<()> {
    let gov = &mut ctx.accounts.gov;
    let pending = gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);
    require!(pending.kind == GOV_KIND_ROTATE, QVaultError::WrongPendingKind);
    require!(now()? >= pending.eta, QVaultError::TimelockActive);

    gov.algorithm = pending.new_algorithm;
    gov.pk = pending.new_pk;
    gov.pending = PendingAction::default();
    emit!(GovExecuted { kind: GOV_KIND_ROTATE, proposal_digest: pending.proposal_digest });
    Ok(())
}
