//! The 32-byte digest the governance key signs (SPEC-qvault-solana-v1 §6.3).
//!
//! ```text
//! digest = SHA-256( "QVAULT-SOL-GOV-v1" ‖ program_id ‖ cluster_id ‖ gov ‖ kind u8
//!                   ‖ nonce u64 LE ‖ deadline i64 LE ‖ action_hash )
//! ```
//!
//! As in the vault digest, this is the message M of pure SLH-DSA with an empty
//! context (FIPS 205, Algorithm 24 (§10.3, p. 41)).
//!
//! | kind | action | `action_hash` |
//! |---|---|---|
//! | 1 | propose upgrade | `SHA-256(buffer ‖ buffer_sha256 ‖ spill)` |
//! | 2 | propose rotate | `SHA-256(new_algorithm u16 LE ‖ new_pk)` |
//! | 3 | propose close | `SHA-256(recipient)` |
//! | 4 | cancel | `SHA-256(proposal_digest of the pending action)` |
//! | 5 | init (proof of possession) | `SHA-256(algorithm u16 LE ‖ pk ‖ init_authority)`, `cluster_id` = 32 zero bytes |
//! | 6 | propose OtterSec verify-PDA write | `SHA-256(OTTER_VERIFY_ID ‖ verify_code_sha256 ‖ SHA-256(ix data))` |
//!
//! What each field defends against:
//! - `program_id`, `gov`: another program or governance instance;
//! - `cluster_id`: the same program id on another cluster (SPEC §6.4);
//! - `kind`: reading a signature as another action;
//! - `nonce`: replay (every signed action bumps it);
//! - `deadline`: a leaked-but-unsubmitted signature goes stale;
//! - `action_hash`: every parameter of the action.

use anchor_lang::prelude::*;
use solana_sha256_hasher::hashv;

use crate::constants::{
    GOV_CLUSTER_DOMAIN, GOV_DIGEST_DOMAIN, GOV_KIND_CANCEL, GOV_KIND_CLOSE, GOV_KIND_INIT, GOV_KIND_ROTATE,
    GOV_KIND_UPGRADE, PK_LEN,
};

/// Computes the governance digest (SPEC §6.3).
pub fn gov_digest(
    program_id: &Pubkey,
    cluster_id: &[u8; 32],
    gov: &Pubkey,
    kind: u8,
    nonce: u64,
    deadline: i64,
    action_hash: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        GOV_DIGEST_DOMAIN,
        program_id.as_ref(),
        cluster_id,
        gov.as_ref(),
        &[kind],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        action_hash,
    ])
    .to_bytes()
}

/// `cluster_id = SHA-256("QVAULT-SOL-GOV-CLUSTER-v1" ‖ program_id ‖ slot u64 LE ‖ slot_hash)`
/// for the newest entry of the SlotHashes sysvar at `gov_init` time (SPEC §6.4).
pub fn cluster_id(program_id: &Pubkey, slot: u64, slot_hash: &[u8; 32]) -> [u8; 32] {
    hashv(&[GOV_CLUSTER_DOMAIN, program_id.as_ref(), &slot.to_le_bytes(), slot_hash]).to_bytes()
}

/// `action_hash` of an upgrade proposal.
pub fn upgrade_action_hash(buffer: &Pubkey, buffer_sha256: &[u8; 32], spill: &Pubkey) -> [u8; 32] {
    hashv(&[buffer.as_ref(), buffer_sha256, spill.as_ref()]).to_bytes()
}

/// `action_hash` of a rotate proposal.
pub fn rotate_action_hash(new_algorithm: u16, new_pk: &[u8; PK_LEN]) -> [u8; 32] {
    hashv(&[&new_algorithm.to_le_bytes(), new_pk]).to_bytes()
}

/// `action_hash` of a close proposal.
pub fn close_action_hash(recipient: &Pubkey) -> [u8; 32] {
    hashv(&[recipient.as_ref()]).to_bytes()
}

/// `action_hash` of a cancel: binds the exact pending proposal.
pub fn cancel_action_hash(proposal_digest: &[u8; 32]) -> [u8; 32] {
    hashv(&[proposal_digest]).to_bytes()
}

/// `action_hash` of an OtterSec verify-PDA write (SPEC §6.13): the verify
/// program id, the SHA-256 of its executable bytes (ProgramData after the
/// 45-byte header) and the SHA-256 of the instruction data.
pub fn verify_action_hash(verify_code_sha256: &[u8; 32], data_sha256: &[u8; 32]) -> [u8; 32] {
    hashv(&[crate::constants::OTTER_VERIFY_ID.as_ref(), verify_code_sha256, data_sha256]).to_bytes()
}

/// `action_hash` of the init proof of possession.
pub fn init_action_hash(algorithm: u16, pk: &[u8; PK_LEN], init_authority: &Pubkey) -> [u8; 32] {
    hashv(&[&algorithm.to_le_bytes(), pk, init_authority.as_ref()]).to_bytes()
}

/// Compile-time reminder that the kinds used by the table above are the
/// constants of `constants.rs`.
const _: () = {
    assert!(GOV_KIND_UPGRADE == 1 && GOV_KIND_ROTATE == 2 && GOV_KIND_CLOSE == 3);
    assert!(GOV_KIND_CANCEL == 4 && GOV_KIND_INIT == 5 && crate::constants::GOV_KIND_VERIFY == 6);
};
