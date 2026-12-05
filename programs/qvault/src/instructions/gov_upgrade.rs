//! `gov_propose_upgrade` and `gov_execute_upgrade` (SPEC-qvault-solana-v1 §6.5).
//!
//! Propose: the governance key signs `(buffer, buffer_sha256, spill)`. The
//! program hashes the loader buffer's program bytes and requires the signed
//! hash to match, so what the key approved is exactly what was uploaded.
//! Execute: permissionless once `now >= eta`; re-hashes the buffer, then CPIs
//! the loader's `Upgrade` with the governance authority PDA as signer.
//!
//! The program upgrades itself through this CPI. The new code is used from the
//! next transaction on; the running instruction finishes on the old code.

use anchor_lang::prelude::*;

use crate::constants::{GOV_AUTHORITY_SEED, GOV_KIND_NONE, GOV_KIND_UPGRADE, GOV_DELAY_SECS, GOV_SEED};
use crate::errors::QVaultError;
use crate::gov::auth::{now, verify_signed};
use crate::gov::digest::upgrade_action_hash;
use crate::gov::loader::{buffer_hash, cpi_upgrade, programdata_authority, CLOCK_ID, LOADER_ID, RENT_ID};
use crate::gov::state::{GovExecuted, GovProposed, GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_propose_upgrade`.
#[derive(Accounts)]
pub struct GovProposeUpgrade<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// CHECK: address-checked; compared with the ProgramData authority and the buffer authority.
    #[account(seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// CHECK: owner, layout and authority checked in the handler.
    #[account(seeds = [crate::ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub program_data: UncheckedAccount<'info>,

    /// The loader buffer with the new program. CHECK: owner, layout, authority and hash checked in the handler.
    pub upgrade_buffer: UncheckedAccount<'info>,

    /// A complete governance signature buffer (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Records an upgrade proposal (SPEC §6.5).
pub fn gov_propose_upgrade_handler(
    ctx: Context<GovProposeUpgrade>,
    deadline: i64,
    buffer_sha256: [u8; 32],
    spill: Pubkey,
) -> Result<()> {
    require!(ctx.accounts.gov.pending.kind == GOV_KIND_NONE, QVaultError::PendingExists);

    // Governance only means something once it holds the upgrade authority.
    let authority = ctx.accounts.gov_authority.key();
    let current = programdata_authority(&ctx.accounts.program_data.to_account_info())?;
    require!(current == Some(authority), QVaultError::AuthorityNotGovernance);

    // The buffer must already be controlled by governance, and hold what was signed.
    let actual = buffer_hash(&ctx.accounts.upgrade_buffer.to_account_info(), &authority)?;
    require!(actual == buffer_sha256, QVaultError::BufferHashMismatch);

    let buffer = ctx.accounts.upgrade_buffer.key();
    // The loader can neither upgrade from nor close a buffer into itself; such
    // a proposal could never execute and its buffer could never be reclaimed.
    require_keys_neq!(spill, buffer, QVaultError::SpillIsBuffer);
    let action = upgrade_action_hash(&buffer, &buffer_sha256, &spill);
    let gov_key = ctx.accounts.gov.key();
    let digest = verify_signed(&mut ctx.accounts.gov, &gov_key, &ctx.accounts.sig_buffer, GOV_KIND_UPGRADE, deadline, &action)?;

    let eta = now()?.checked_add(GOV_DELAY_SECS).ok_or(QVaultError::NonceOverflow)?;
    ctx.accounts.gov.pending = PendingAction {
        kind: GOV_KIND_UPGRADE,
        eta,
        proposal_digest: digest,
        buffer,
        buffer_sha256,
        spill,
        new_algorithm: 0,
        new_pk: [0u8; 32],
    };
    emit!(GovProposed {
        kind: GOV_KIND_UPGRADE,
        eta,
        proposal_digest: digest,
        buffer,
        buffer_sha256,
        spill,
        new_algorithm: 0,
        new_pk: [0u8; 32],
    });
    Ok(())
}

/// Accounts of `gov_execute_upgrade`. No signer is needed beyond the fee payer.
#[derive(Accounts)]
pub struct GovExecuteUpgrade<'info> {
    #[account(mut, seeds = [GOV_SEED], bump = gov.bump)]
    pub gov: Account<'info, GovState>,

    /// CHECK: address-checked; signs the loader CPI through `invoke_signed`.
    #[account(seeds = [GOV_AUTHORITY_SEED], bump = gov.auth_bump)]
    pub gov_authority: UncheckedAccount<'info>,

    /// CHECK: the loader validates it against `program`.
    #[account(mut, seeds = [crate::ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub program_data: UncheckedAccount<'info>,

    /// This program's own account (writable, as the loader requires).
    /// CHECK: address-checked.
    #[account(mut, address = crate::ID)]
    pub program: UncheckedAccount<'info>,

    /// CHECK: must equal `pending.buffer`.
    #[account(mut)]
    pub upgrade_buffer: UncheckedAccount<'info>,

    /// CHECK: must equal `pending.spill`.
    #[account(mut)]
    pub spill: UncheckedAccount<'info>,

    /// CHECK: address-checked.
    #[account(address = RENT_ID)]
    pub rent: UncheckedAccount<'info>,

    /// CHECK: address-checked.
    #[account(address = CLOCK_ID)]
    pub clock: UncheckedAccount<'info>,

    /// CHECK: address-checked.
    #[account(address = LOADER_ID)]
    pub loader: UncheckedAccount<'info>,
}

/// Executes the pending upgrade (SPEC §6.5). Permissionless after `eta`.
pub fn gov_execute_upgrade_handler(ctx: Context<GovExecuteUpgrade>) -> Result<()> {
    let pending = ctx.accounts.gov.pending.clone();
    require!(pending.kind != GOV_KIND_NONE, QVaultError::NoPending);
    require!(pending.kind == GOV_KIND_UPGRADE, QVaultError::WrongPendingKind);
    require!(now()? >= pending.eta, QVaultError::TimelockActive);
    require_keys_eq!(ctx.accounts.upgrade_buffer.key(), pending.buffer, QVaultError::PendingAccountMismatch);
    require_keys_eq!(ctx.accounts.spill.key(), pending.spill, QVaultError::PendingAccountMismatch);

    // Re-hash: the buffer must still hold exactly what was proposed and signed.
    let authority = ctx.accounts.gov_authority.key();
    let actual = buffer_hash(&ctx.accounts.upgrade_buffer.to_account_info(), &authority)?;
    require!(actual == pending.buffer_sha256, QVaultError::BufferHashMismatch);

    // Effects before the interaction.
    ctx.accounts.gov.pending = PendingAction::default();
    emit!(GovExecuted { kind: GOV_KIND_UPGRADE, proposal_digest: pending.proposal_digest });

    let bump = [ctx.accounts.gov.auth_bump];
    let seeds: [&[u8]; 2] = [GOV_AUTHORITY_SEED, &bump];
    cpi_upgrade(
        &ctx.accounts.program_data.to_account_info(),
        &ctx.accounts.program.to_account_info(),
        &ctx.accounts.upgrade_buffer.to_account_info(),
        &ctx.accounts.spill.to_account_info(),
        &ctx.accounts.rent.to_account_info(),
        &ctx.accounts.clock.to_account_info(),
        &ctx.accounts.gov_authority.to_account_info(),
        &ctx.accounts.loader.to_account_info(),
        &seeds,
    )
}
