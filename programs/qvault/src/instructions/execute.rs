//! `execute(deadline, ixs)` (SPEC-qvault-solana-v1 §2).
//!
//! 1. Check the deadline.
//! 2. Recompute the digest (tag 1) with the current nonce.
//! 3. Verify SLH-DSA over the buffer contents.
//! 4. `nonce += 1`.
//! 5. Check `remaining_accounts` against the signed metas, then
//!    `invoke_signed` each instruction with the `authority` seeds.
//!
//! Anyone may submit it (fee payer = any relayer) and anyone's complete
//! buffer may be used: the signature is the authorization. The buffer is
//! left untouched, so the writer can reuse or close it.

use anchor_lang::prelude::*;

use crate::action::CpiInstruction;
use crate::auth::{check_deadline, verify_and_bump_nonce};
use crate::constants::AUTHORITY_SEED;
use crate::digest::execute_digest;
use crate::dispatch::{invoke_signed_all, validate_signed_accounts};
use crate::state::{SigBuffer, VaultState};

/// Accounts of `execute`. The CPI accounts follow in `remaining_accounts`
/// (layout in `dispatch.rs`).
#[derive(Accounts)]
pub struct Execute<'info> {
    /// The vault. Owner and discriminator are checked by `Account`; its
    /// address is not re-derived because the seed is the *initial* key.
    #[account(mut)]
    pub state: Account<'info, VaultState>,

    /// `["qvault-auth", state]`: System-owned, zero data, signs the CPIs.
    /// CHECK: only its address is used; it is verified by the seeds.
    #[account(seeds = [AUTHORITY_SEED, state.key().as_ref()], bump = state.auth_bump)]
    pub authority: UncheckedAccount<'info>,

    /// A complete signature buffer of this vault (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Verifies the PQ authorization and runs the signed CPIs.
pub fn execute_handler<'info>(
    ctx: Context<'info, Execute<'info>>,
    deadline: i64,
    ixs: Vec<CpiInstruction>,
) -> Result<()> {
    // Step 1.
    check_deadline(deadline)?;

    // Step 2.
    let state_key = ctx.accounts.state.key();
    let digest = execute_digest(ctx.program_id, &state_key, ctx.accounts.state.nonce, deadline, &ixs)?;

    // Steps 3–4.
    verify_and_bump_nonce(&mut ctx.accounts.state, &state_key, &ctx.accounts.sig_buffer, &digest)?;
    // Persist the new nonce before any CPI (checks-effects-interactions).
    // Solana forbids A→B→A re-entrancy anyway; this keeps the invariant
    // independent of that runtime rule.
    ctx.accounts.state.exit(ctx.program_id)?;

    // Step 5.
    let authority = ctx.accounts.authority.key();
    validate_signed_accounts(&ixs, ctx.remaining_accounts, &authority)?;
    let auth_bump = [ctx.accounts.state.auth_bump];
    let authority_seeds: [&[u8]; 3] = [AUTHORITY_SEED, state_key.as_ref(), &auth_bump];
    invoke_signed_all(&ixs, ctx.remaining_accounts, &authority_seeds)?;

    msg!("qvault: executed nonce {}", ctx.accounts.state.nonce - 1);
    Ok(())
}
