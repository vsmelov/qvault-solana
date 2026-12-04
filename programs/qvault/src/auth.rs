//! The authorization flow shared by `execute` and `rotate`
//! (SPEC-qvault-solana-v1 §2, `execute` steps 1–4; `rotate` reuses them).
//!
//! 1. check the deadline;
//! 2. recompute the digest with the current nonce (done by the caller, it
//!    depends on the action);
//! 3. verify SLH-DSA over the buffer contents;
//! 4. `nonce += 1`.

use anchor_lang::prelude::*;

use crate::constants::{SIG_BUFFER_SEED, STATE_VERSION};
use crate::errors::QVaultError;
use crate::state::{SigBuffer, VaultState};
use crate::verify::verify_signature;

/// Logs the remaining compute units (`sol_log_compute_units_` syscall,
/// 100 CU). A no-op off-chain.
#[inline(always)]
fn log_compute_units() {
    #[cfg(target_os = "solana")]
    // SAFETY: the syscall takes no arguments and only writes to the program log.
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_()
    };
}

/// Step 1: `Clock::unix_timestamp <= deadline`, else `Expired`.
/// Inclusive, like the EVM vault's `block.timestamp <= deadline`.
pub fn check_deadline(deadline: i64) -> Result<()> {
    let now = Clock::get()?.unix_timestamp;
    require!(now <= deadline, QVaultError::Expired);
    Ok(())
}

/// Checks that `sig_buffer` is the `["qvault-sig", state, writer]` PDA of
/// this vault (SPEC §2, Accounts), using the stored bump.
///
/// Not strictly needed for safety (the digest already binds `state`, so a
/// signature from another vault's buffer cannot verify here), but it keeps
/// buffers scoped to one vault as the spec describes.
pub fn check_buffer_binding(state: &Pubkey, buffer_key: &Pubkey, buffer: &SigBuffer) -> Result<()> {
    let expected = Pubkey::create_program_address(
        &[SIG_BUFFER_SEED, state.as_ref(), buffer.writer.as_ref(), &[buffer.bump]],
        &crate::ID,
    )
    .map_err(|_| error!(QVaultError::BufferVaultMismatch))?;
    require_keys_eq!(expected, *buffer_key, QVaultError::BufferVaultMismatch);
    Ok(())
}

/// Steps 3–4: verifies the buffered signature over `digest` under the
/// vault's current key, then bumps the nonce.
///
/// The caller must have done step 1 (`check_deadline`) and computed `digest`
/// with `state.nonce` *before* calling this (step 2).
pub fn verify_and_bump_nonce(
    state: &mut VaultState,
    state_key: &Pubkey,
    sig_buffer: &AccountLoader<SigBuffer>,
    digest: &[u8; 32],
) -> Result<()> {
    require!(state.version == STATE_VERSION, QVaultError::UnsupportedVersion);
    {
        let buffer = sig_buffer.load()?;
        check_buffer_binding(state_key, &sig_buffer.key(), &buffer)?;
        require!(buffer.is_complete(), QVaultError::BufferIncomplete);

        // Step 3. The CU log lines bracket the verifier so tests can measure
        // its cost (SPEC §2: "Measure first and document").
        msg!("qvault: verify begin");
        log_compute_units();
        let ok = verify_signature(state.algorithm, &state.pk, digest, &buffer.sig);
        log_compute_units();
        msg!("qvault: verify end");
        require!(ok, QVaultError::BadSignature);
    } // buffer borrow released here

    // Step 4.
    state.nonce = state.nonce.checked_add(1).ok_or(QVaultError::NonceOverflow)?;
    Ok(())
}
