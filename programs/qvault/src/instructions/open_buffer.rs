//! `open_buffer` (SPEC-qvault-solana-v1 §2): creates the writer's
//! signature buffer `["qvault-sig", state, writer]`, rent paid by the writer.

use anchor_lang::prelude::*;

use crate::constants::SIG_BUFFER_SEED;
use crate::state::{SigBuffer, VaultState};

/// Accounts of `open_buffer`.
#[derive(Accounts)]
pub struct OpenBuffer<'info> {
    /// Owner of the new buffer; pays its rent and gets it back on close.
    #[account(mut)]
    pub writer: Signer<'info>,

    /// The vault the buffer is scoped to.
    pub state: Account<'info, VaultState>,

    #[account(
        init,
        payer = writer,
        space = SigBuffer::SPACE,
        seeds = [SIG_BUFFER_SEED, state.key().as_ref(), writer.key().as_ref()],
        bump,
    )]
    pub sig_buffer: AccountLoader<'info, SigBuffer>,

    pub system_program: Program<'info, System>,
}

/// Initializes an empty buffer (`len = 0`) owned by `writer`.
pub fn open_buffer_handler(ctx: Context<OpenBuffer>) -> Result<()> {
    let mut buffer = ctx.accounts.sig_buffer.load_init()?;
    buffer.writer = ctx.accounts.writer.key();
    buffer.len = 0;
    buffer.bump = ctx.bumps.sig_buffer;
    buffer._reserved = 0;
    Ok(())
}
