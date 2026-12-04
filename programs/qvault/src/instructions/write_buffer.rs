//! `write_buffer(offset u16, chunk)` (SPEC-qvault-solana-v1 §2): only the
//! buffer's `writer` may write.
//!
//! Accounts are only `writer` and the buffer: the buffer is authenticated
//! by Anchor (program-owned, `SigBuffer` discriminator) and by its stored
//! `writer`, which is fixed at `open_buffer` (where the PDA seeds were
//! checked). Leaving out `state` saves 33 bytes per transaction, which lets
//! the 7,856-byte signature fit in 8 legacy transactions of 982 bytes each
//! instead of 9.
//!
//! Writes must be contiguous: `offset <= len`. Then bytes `[0, len)` have
//! always all been written, and `len == SIG_LEN` means "complete". Earlier
//! bytes may be overwritten (to reuse the buffer for the next signature).

use anchor_lang::prelude::*;

use crate::constants::SIG_LEN;
use crate::errors::QVaultError;
use crate::state::SigBuffer;

/// Accounts of `write_buffer`.
#[derive(Accounts)]
pub struct WriteBuffer<'info> {
    pub writer: Signer<'info>,

    #[account(
        mut,
        constraint = sig_buffer.load()?.writer == writer.key() @ QVaultError::WrongWriter,
    )]
    pub sig_buffer: AccountLoader<'info, SigBuffer>,
}

/// Copies `chunk` to `sig[offset..offset + chunk.len()]`.
pub fn write_buffer_handler(ctx: Context<WriteBuffer>, offset: u16, chunk: Vec<u8>) -> Result<()> {
    let mut buffer = ctx.accounts.sig_buffer.load_mut()?;
    require_keys_eq!(buffer.writer, ctx.accounts.writer.key(), QVaultError::WrongWriter);

    let start = usize::from(offset);
    require!(start <= usize::from(buffer.len), QVaultError::BufferGap);
    let end = start.checked_add(chunk.len()).ok_or(QVaultError::BufferOverflow)?;
    require!(end <= SIG_LEN, QVaultError::BufferOverflow);

    buffer.sig[start..end].copy_from_slice(&chunk);
    if end > usize::from(buffer.len) {
        // end <= SIG_LEN <= u16::MAX (asserted in state.rs).
        buffer.len = end as u16;
    }
    Ok(())
}
