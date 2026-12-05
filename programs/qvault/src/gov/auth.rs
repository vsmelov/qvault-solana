//! The authorization flow shared by every signed governance action
//! (SPEC-qvault-solana-v1 §6.3): deadline, digest with the current nonce,
//! SLH-DSA verification of the buffered signature, `nonce += 1`.
//!
//! Mirrors `crate::auth` (the vault flow) but is bound to `GovState` and
//! the governance key. The signature upload reuses `write_buffer` /
//! `close_buffer` unchanged; only `gov_open_buffer` differs, because the
//! buffer PDA is `["qvault-sig", gov, writer]`.

use anchor_lang::prelude::*;

use crate::auth::{check_buffer_binding, check_deadline};
use crate::constants::GOV_STATE_VERSION;
use crate::errors::QVaultError;
use crate::gov::digest::gov_digest;
use crate::gov::state::GovState;
use crate::state::SigBuffer;
use crate::verify::verify_signature;

/// Logs the remaining compute units (`sol_log_compute_units_`, 100 CU). No-op off-chain.
#[inline(always)]
fn log_compute_units() {
    #[cfg(target_os = "solana")]
    // SAFETY: the syscall takes no arguments and only writes to the program log.
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_()
    };
}

/// Verifies the complete buffered signature over `digest` under `(algorithm, pk)`.
/// Does not touch any nonce. Used directly by `gov_init` (proof of
/// possession, before a `GovState` exists) and by [`verify_signed`].
pub fn verify_buffer_signature(
    algorithm: u16,
    pk: &[u8; 32],
    gov_key: &Pubkey,
    sig_buffer: &AccountLoader<SigBuffer>,
    digest: &[u8; 32],
) -> Result<()> {
    let buffer = sig_buffer.load()?;
    check_buffer_binding(gov_key, &sig_buffer.key(), &buffer)?;
    require!(buffer.is_complete(), QVaultError::BufferIncomplete);
    msg!("qvault: verify begin");
    log_compute_units();
    let ok = verify_signature(algorithm, pk, digest, &buffer.sig);
    log_compute_units();
    msg!("qvault: verify end");
    require!(ok, QVaultError::BadSignature);
    Ok(())
}

/// Full flow for a signed action of `kind` with `action_hash` (SPEC §6.3):
/// deadline, digest at the current nonce, verification, `nonce += 1`.
/// Returns the digest (stored as `proposal_digest` by proposals).
pub fn verify_signed(
    gov: &mut GovState,
    gov_key: &Pubkey,
    sig_buffer: &AccountLoader<SigBuffer>,
    kind: u8,
    deadline: i64,
    action_hash: &[u8; 32],
) -> Result<[u8; 32]> {
    require!(gov.version == GOV_STATE_VERSION, QVaultError::UnsupportedVersion);
    check_deadline(deadline)?;
    let digest = gov_digest(&crate::ID, &gov.cluster_id, gov_key, kind, gov.nonce, deadline, action_hash);
    verify_buffer_signature(gov.algorithm, &gov.pk, gov_key, sig_buffer, &digest)?;
    gov.nonce = gov.nonce.checked_add(1).ok_or(QVaultError::NonceOverflow)?;
    Ok(digest)
}

/// Current unix timestamp.
pub fn now() -> Result<i64> {
    Ok(Clock::get()?.unix_timestamp)
}
