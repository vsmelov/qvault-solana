//! `init_vault(algorithm, initial_pk)` (SPEC-qvault-solana-v1 §2).
//!
//! Permissionless: anyone may pay to create the vault for any key. That is
//! safe because the `state` address is derived from the key itself, the
//! stored key is exactly `initial_pk`, and only `0x0201` is accepted, so a
//! front-runner can only create the very vault the owner wanted. The
//! `authority` PDA needs no initialization; only its bump is stored.

use anchor_lang::prelude::*;
use solana_sha256_hasher::hash;

use crate::constants::{is_supported_algorithm, AUTHORITY_SEED, PK_LEN, STATE_SEED, STATE_VERSION};
use crate::errors::QVaultError;
use crate::state::VaultState;

/// Accounts of `init_vault`.
#[derive(Accounts)]
#[instruction(algorithm: u16, initial_pk: [u8; PK_LEN])]
pub struct InitVault<'info> {
    /// Pays the rent of `state`. Gains no rights over the vault.
    #[account(mut)]
    pub payer: Signer<'info>,

    /// `["qvault", sha256(initial_pk)]`.
    #[account(
        init,
        payer = payer,
        space = 8 + VaultState::INIT_SPACE,
        seeds = [STATE_SEED, hash(&initial_pk).as_ref()],
        bump,
    )]
    pub state: Account<'info, VaultState>,

    pub system_program: Program<'info, System>,
}

/// Creates the vault state for `initial_pk`.
pub fn init_vault_handler(ctx: Context<InitVault>, algorithm: u16, initial_pk: [u8; PK_LEN]) -> Result<()> {
    require!(is_supported_algorithm(algorithm), QVaultError::UnsupportedAlgorithm);

    let state_key = ctx.accounts.state.key();
    let (_authority, auth_bump) =
        Pubkey::find_program_address(&[AUTHORITY_SEED, state_key.as_ref()], ctx.program_id);

    let state = &mut ctx.accounts.state;
    state.version = STATE_VERSION;
    state.algorithm = algorithm;
    state.pk = initial_pk;
    state.nonce = 0;
    state.bump = ctx.bumps.state;
    state.auth_bump = auth_bump;
    Ok(())
}
