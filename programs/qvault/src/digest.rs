//! The 32-byte digest that the PQ key signs (SPEC-qvault-solana-v1 §2, Signed message).
//!
//! ```text
//! digest = SHA-256( "QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ tag u8
//!                   ‖ nonce u64 LE ‖ deadline i64 LE ‖ action_hash )
//!
//! tag 1 (Execute): action_hash = SHA-256( borsh(Vec<CpiInstruction>) )
//! tag 2 (Rotate):  action_hash = SHA-256( new_algorithm u16 LE ‖ new_pk )
//! tag 3 (ExecuteFromBuffer, docs/EXEC-FROM-BUFFER.md §3):
//!                  action_hash = SHA-256( executor ‖ payload ),
//!                  payload = the action buffer bytes = borsh(Vec<CpiInstruction>)
//! ```
//!
//! The digest is then the *message* M of pure SLH-DSA with an empty context
//! (FIPS 205, Algorithm 24 (§10.3, p. 41)), the same convention as the EVM
//! vault and the `qvault_keys.py sign --digest` CLI.
//!
//! Binding `program_id` and `state` stops cross-program and cross-vault
//! replay; `nonce` stops replay within a vault; `deadline` bounds how long a
//! leaked-but-unused authorization stays valid; `tag` separates the two
//! action types so an Execute signature can never be read as a Rotate one.
//!
//! SHA-256 is the `sol_sha256` syscall on-chain (`solana-sha256-hasher`).

use anchor_lang::prelude::*;
use solana_sha256_hasher::hashv;

use crate::action::CpiInstruction;
use crate::constants::{DIGEST_DOMAIN, PK_LEN, TAG_EXECUTE, TAG_EXECUTE_FROM_BUFFER, TAG_ROTATE};

/// Computes the signed digest for `tag` (SPEC §2, Signed message).
pub fn signed_digest(
    program_id: &Pubkey,
    state: &Pubkey,
    tag: u8,
    nonce: u64,
    deadline: i64,
    action_hash: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        DIGEST_DOMAIN,
        program_id.as_ref(),
        state.as_ref(),
        &[tag],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        action_hash,
    ])
    .to_bytes()
}

/// `action_hash` of an Execute: `SHA-256(borsh(Vec<CpiInstruction>))` (SPEC §2).
///
/// Borsh encodes `Vec<T>` as a `u32` LE length followed by the elements, and
/// a struct as its fields in declaration order, so this hashes exactly the
/// bytes a client produces with `borsh::to_vec(&ixs)`.
pub fn execute_action_hash(ixs: &Vec<CpiInstruction>) -> Result<[u8; 32]> {
    let encoded = borsh::to_vec(ixs).map_err(|_| error!(ErrorCode::InstructionDidNotSerialize))?;
    Ok(hashv(&[&encoded]).to_bytes())
}

/// `action_hash` of a Rotate: `SHA-256(new_algorithm u16 LE ‖ new_pk)` (SPEC §2).
pub fn rotate_action_hash(new_algorithm: u16, new_pk: &[u8; PK_LEN]) -> [u8; 32] {
    hashv(&[&new_algorithm.to_le_bytes(), new_pk]).to_bytes()
}

/// Convenience: the full Execute digest.
pub fn execute_digest(
    program_id: &Pubkey,
    state: &Pubkey,
    nonce: u64,
    deadline: i64,
    ixs: &Vec<CpiInstruction>,
) -> Result<[u8; 32]> {
    let action_hash = execute_action_hash(ixs)?;
    Ok(signed_digest(program_id, state, TAG_EXECUTE, nonce, deadline, &action_hash))
}

/// Convenience: the full Rotate digest.
pub fn rotate_digest(
    program_id: &Pubkey,
    state: &Pubkey,
    nonce: u64,
    deadline: i64,
    new_algorithm: u16,
    new_pk: &[u8; PK_LEN],
) -> [u8; 32] {
    let action_hash = rotate_action_hash(new_algorithm, new_pk);
    signed_digest(program_id, state, TAG_ROTATE, nonce, deadline, &action_hash)
}

/// `action_hash` of an ExecuteFromBuffer: `SHA-256(executor ‖ payload)`
/// (docs/EXEC-FROM-BUFFER.md §3). `payload` is hashed exactly as stored in the
/// action buffer; `payload::validate` makes sure it is the canonical Borsh
/// encoding of a `Vec<CpiInstruction>` with no trailing bytes.
pub fn execute_from_buffer_action_hash(executor: &Pubkey, payload: &[u8]) -> [u8; 32] {
    hashv(&[executor.as_ref(), payload]).to_bytes()
}

/// Convenience: the full ExecuteFromBuffer digest (tag 3).
pub fn execute_from_buffer_digest(
    program_id: &Pubkey,
    state: &Pubkey,
    nonce: u64,
    deadline: i64,
    action_hash: &[u8; 32],
) -> [u8; 32] {
    signed_digest(program_id, state, TAG_EXECUTE_FROM_BUFFER, nonce, deadline, action_hash)
}
