//! Action buffer instructions (docs/EXEC-FROM-BUFFER.md §2):
//! `open_action_buffer`, `write_action_buffer`, `close_action_buffer`.
//!
//! They mirror `open_buffer` / `write_buffer` / `close_buffer` for the
//! signature, with a variable, declared payload length:
//! - the PDA is `["qvault-act", state, writer]`, rent paid by `writer`;
//! - only `writer` may write or close it; the rent goes back to `writer`;
//! - writes are contiguous (`offset <= written`), so `written == payload_len`
//!   means every payload byte has been written;
//! - `write_action_buffer` and `close_action_buffer` take no `state` account:
//!   the buffer is authenticated by Anchor (owner, discriminator) and by its
//!   stored `writer`; the seeds were checked at open (same as the signature buffer).

use anchor_lang::prelude::*;

use crate::constants::{ACTION_BUFFER_SEED, ACTION_BUFFER_VERSION, MIN_ACTION_PAYLOAD};
use crate::errors::QVaultError;
use crate::state::{ActionBuffer, VaultState};

/// Accounts of `open_action_buffer`.
#[derive(Accounts)]
#[instruction(payload_len: u32)]
pub struct OpenActionBuffer<'info> {
    /// Owner of the new buffer; pays its rent and gets it back on close.
    #[account(mut)]
    pub writer: Signer<'info>,

    /// The vault the buffer is scoped to.
    pub state: Account<'info, VaultState>,

    #[account(
        init,
        payer = writer,
        space = ActionBuffer::space(payload_len),
        seeds = [ACTION_BUFFER_SEED, state.key().as_ref(), writer.key().as_ref()],
        bump,
    )]
    pub action_buffer: AccountLoader<'info, ActionBuffer>,

    pub system_program: Program<'info, System>,
}

/// Creates an empty action buffer for exactly `payload_len` payload bytes.
pub fn open_action_buffer_handler(ctx: Context<OpenActionBuffer>, payload_len: u32) -> Result<()> {
    let len = payload_len as usize;
    require!(
        (MIN_ACTION_PAYLOAD..=ActionBuffer::MAX_PAYLOAD).contains(&len),
        QVaultError::ActionLengthInvalid
    );
    let mut buffer = ctx.accounts.action_buffer.load_init()?;
    buffer.version = ACTION_BUFFER_VERSION;
    buffer.bump = ctx.bumps.action_buffer;
    buffer._reserved = [0; 2];
    buffer.payload_len = payload_len;
    buffer.written = 0;
    buffer.writer = ctx.accounts.writer.key();
    Ok(())
}

/// Accounts of `write_action_buffer`.
#[derive(Accounts)]
pub struct WriteActionBuffer<'info> {
    pub writer: Signer<'info>,

    #[account(
        mut,
        constraint = action_buffer.load()?.writer == writer.key() @ QVaultError::WrongWriter,
    )]
    pub action_buffer: AccountLoader<'info, ActionBuffer>,
}

/// Copies `chunk` to `payload[offset..offset + chunk.len()]`.
pub fn write_action_buffer_handler(ctx: Context<WriteActionBuffer>, offset: u32, chunk: Vec<u8>) -> Result<()> {
    let info = ctx.accounts.action_buffer.to_account_info();
    let mut data = info.try_borrow_mut_data()?;
    let (header, payload) = data
        .get_mut(8..)
        .ok_or(QVaultError::ActionBufferVersion)?
        .split_at_mut(ActionBuffer::HEADER);
    let header: &mut ActionBuffer = bytemuck::from_bytes_mut(header);
    require!(header.version == ACTION_BUFFER_VERSION, QVaultError::ActionBufferVersion);
    require_keys_eq!(header.writer, ctx.accounts.writer.key(), QVaultError::WrongWriter);

    let start = offset as usize;
    require!(start <= header.written as usize, QVaultError::ActionBufferGap);
    let end = start.checked_add(chunk.len()).ok_or(QVaultError::ActionBufferOverflow)?;
    require!(end <= header.payload_len as usize, QVaultError::ActionBufferOverflow);
    let dst = payload.get_mut(start..end).ok_or(QVaultError::ActionBufferVersion)?;
    dst.copy_from_slice(&chunk);
    if end > header.written as usize {
        // end <= payload_len <= MAX_PAYLOAD < u32::MAX.
        header.written = end as u32;
    }
    Ok(())
}

/// Accounts of `close_action_buffer`.
#[derive(Accounts)]
pub struct CloseActionBuffer<'info> {
    #[account(mut)]
    pub writer: Signer<'info>,
    #[account(
        mut,
        close = writer,
        constraint = action_buffer.load()?.writer == writer.key() @ QVaultError::WrongWriter,
    )]
    pub action_buffer: AccountLoader<'info, ActionBuffer>,
}

/// Closes the buffer (Anchor's `close` zeroes it and returns the lamports to `writer`).
pub fn close_action_buffer_handler(_ctx: Context<CloseActionBuffer>) -> Result<()> {
    Ok(())
}
