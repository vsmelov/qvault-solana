//! `rotate(deadline, new_algorithm, new_pk)` (SPEC-qvault-solana-v1 §2).
//!
//! Same flow as `execute` steps 1–4, with digest tag 2 and
//! `action_hash = SHA-256(new_algorithm u16 LE ‖ new_pk)`. Signed by the
//! *current* key; afterwards only `new_pk` is accepted. The `state` and
//! `authority` addresses do not change, so funds and token accounts stay put.

use anchor_lang::prelude::*;

use crate::auth::{check_deadline, verify_and_bump_nonce};
use crate::constants::{is_supported_algorithm, PK_LEN};
use crate::digest::rotate_digest;
use crate::errors::QVaultError;
use crate::state::{SigBuffer, VaultState};

/// Accounts of `rotate`.
#[derive(Accounts)]
pub struct Rotate<'info> {
    #[account(mut)]
    pub state: Account<'info, VaultState>,

    /// A complete signature buffer of this vault (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Verifies the PQ authorization and replaces the vault key.
pub fn rotate_handler(ctx: Context<Rotate>, deadline: i64, new_algorithm: u16, new_pk: [u8; PK_LEN]) -> Result<()> {
    // Never lock the vault under a key this program cannot verify.
    require!(is_supported_algorithm(new_algorithm), QVaultError::UnsupportedAlgorithm);

    // Step 1.
    check_deadline(deadline)?;

    // Step 2.
    let state_key = ctx.accounts.state.key();
    let digest = rotate_digest(ctx.program_id, &state_key, ctx.accounts.state.nonce, deadline, new_algorithm, &new_pk);

    // Steps 3–4.
    verify_and_bump_nonce(&mut ctx.accounts.state, &state_key, &ctx.accounts.sig_buffer, &digest)?;

    let state = &mut ctx.accounts.state;
    state.algorithm = new_algorithm;
    state.pk = new_pk;
    msg!("qvault: rotated at nonce {}", state.nonce - 1);
    Ok(())
}
