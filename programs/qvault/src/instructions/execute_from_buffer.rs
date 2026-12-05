//! `execute_from_buffer(deadline)` (docs/EXEC-FROM-BUFFER.md §4).
//!
//! The same authorization as `execute`, but the signed action
//! (`borsh(Vec<CpiInstruction>)`) is read from an action buffer, so the final
//! transaction carries no payload and its CPI accounts can come from address
//! lookup tables.
//!
//! 1. Check the deadline.
//! 2. Check the action buffer: version, `["qvault-act", state, writer]` PDA,
//!    complete. Validate the payload (canonical, consumed exactly) and match
//!    `remaining_accounts` against it. No side effects yet.
//! 3. Digest with tag 3 and the current nonce over
//!    `action_hash = SHA-256(executor ‖ payload)`.
//! 4. Verify SLH-DSA over the signature buffer, `nonce += 1`, persist the state.
//! 5. `invoke_signed` each instruction, reading it from the buffer.
//! 6. Post-condition: the payload still hashes to the verified value.
//!
//! `executor` must sign the transaction and is bound by the signature: only
//! the key the PQ signer chose (normally the wallet's fee payer) can trigger
//! a buffered action, even though the action and the signature are public
//! on-chain once uploaded (EXEC-FROM-BUFFER §7.2).
//!
//! Both buffers are only read. The writer closes them (in the same
//! transaction, after this instruction, if it likes).

use anchor_lang::prelude::*;

use crate::auth::{check_deadline, verify_and_bump_nonce};
use crate::constants::{ACTION_BUFFER_SEED, ACTION_BUFFER_VERSION, AUTHORITY_SEED};
use crate::digest::{execute_from_buffer_action_hash, execute_from_buffer_digest};
use crate::errors::QVaultError;
use crate::payload::{invoke_signed_from_buffer, validate};
use crate::state::{ActionBuffer, SigBuffer, VaultState};

/// Accounts of `execute_from_buffer`. The CPI accounts follow in
/// `remaining_accounts`, laid out exactly as for `execute` (`dispatch.rs`).
#[derive(Accounts)]
pub struct ExecuteFromBuffer<'info> {
    /// The vault.
    #[account(mut)]
    pub state: Account<'info, VaultState>,
    /// `["qvault-auth", state]`: System-owned, zero data, signs the CPIs.
    /// CHECK: only its address is used; it is verified by the seeds.
    #[account(seeds = [AUTHORITY_SEED, state.key().as_ref()], bump = state.auth_bump)]
    pub authority: UncheckedAccount<'info>,
    /// A complete signature buffer of this vault (any writer).
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
    /// A complete action buffer of this vault (any writer); its payload is the signed action.
    pub action_buffer: AccountLoader<'info, ActionBuffer>,
    /// The key the signature names as executor; must sign this transaction.
    pub executor: Signer<'info>,
}

/// Checks the action buffer header and returns the payload's byte range in the account data.
fn payload_range(state: &Pubkey, buffer: &AccountLoader<ActionBuffer>) -> Result<core::ops::Range<usize>> {
    let header = buffer.load()?;
    require!(header.version == ACTION_BUFFER_VERSION, QVaultError::ActionBufferVersion);
    let expected = Pubkey::create_program_address(
        &[ACTION_BUFFER_SEED, state.as_ref(), header.writer.as_ref(), &[header.bump]],
        &crate::ID,
    )
    .map_err(|_| error!(QVaultError::BufferVaultMismatch))?;
    require_keys_eq!(expected, buffer.key(), QVaultError::BufferVaultMismatch);
    require!(header.is_complete(), QVaultError::ActionBufferIncomplete);
    let start = ActionBuffer::PAYLOAD_OFFSET;
    let end = start + header.payload_len as usize;
    Ok(start..end)
}

/// Verifies the PQ authorization and runs the buffered CPIs.
pub fn execute_from_buffer_handler<'info>(ctx: Context<'info, ExecuteFromBuffer<'info>>, deadline: i64) -> Result<()> {
    // Step 1.
    check_deadline(deadline)?;

    // Step 2.
    let state_key = ctx.accounts.state.key();
    let authority = ctx.accounts.authority.key();
    let executor = ctx.accounts.executor.key();
    let range = payload_range(&state_key, &ctx.accounts.action_buffer)?;
    let buffer_info = ctx.accounts.action_buffer.to_account_info();
    let action_hash = {
        let data = buffer_info.try_borrow_data()?;
        let payload = data.get(range.clone()).ok_or(QVaultError::ActionBufferVersion)?;
        validate(payload, ctx.remaining_accounts, &authority)?;
        execute_from_buffer_action_hash(&executor, payload)
    };

    // Steps 3–4.
    let digest = execute_from_buffer_digest(ctx.program_id, &state_key, ctx.accounts.state.nonce, deadline, &action_hash);
    verify_and_bump_nonce(&mut ctx.accounts.state, &state_key, &ctx.accounts.sig_buffer, &digest)?;
    // Persist the new nonce before any CPI (checks-effects-interactions).
    ctx.accounts.state.exit(ctx.program_id)?;

    // Step 5.
    let auth_bump = [ctx.accounts.state.auth_bump];
    let authority_seeds: [&[u8]; 3] = [AUTHORITY_SEED, state_key.as_ref(), &auth_bump];
    invoke_signed_from_buffer(&buffer_info, range.clone(), ctx.remaining_accounts, &authority_seeds)?;

    // Step 6. Defense in depth: the bytes that ran are the bytes that were signed.
    {
        let data = buffer_info.try_borrow_data()?;
        let payload = data.get(range).ok_or(QVaultError::ActionBufferModified)?;
        require!(execute_from_buffer_action_hash(&executor, payload) == action_hash, QVaultError::ActionBufferModified);
    }
    msg!("qvault: executed from buffer nonce {}", ctx.accounts.state.nonce - 1);
    Ok(())
}
