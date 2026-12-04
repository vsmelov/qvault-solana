//! `close_buffer` (SPEC-qvault-solana-v1 §2): only the writer may close the
//! buffer; the rent goes back to the writer. As in `write_buffer`, the
//! buffer is authenticated by Anchor and by its stored `writer`.

use anchor_lang::prelude::*;

use crate::errors::QVaultError;
use crate::state::SigBuffer;

/// Accounts of `close_buffer`.
#[derive(Accounts)]
pub struct CloseBuffer<'info> {
    #[account(mut)]
    pub writer: Signer<'info>,

    #[account(
        mut,
        close = writer,
        constraint = sig_buffer.load()?.writer == writer.key() @ QVaultError::WrongWriter,
    )]
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Closes the buffer (Anchor's `close` zeroes it and returns the lamports).
pub fn close_buffer_handler(_ctx: Context<CloseBuffer>) -> Result<()> {
    Ok(())
}
