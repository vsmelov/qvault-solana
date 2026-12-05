//! Governance account layouts (SPEC-qvault-solana-v1 §6.1, §6.2).
//!
//! Anyone can read `GovState` (plain Borsh after the 8-byte Anchor
//! discriminator, 256 bytes in total) and show the pending action and its
//! `eta` to users. Byte offsets inside the account data:
//!
//! ```text
//!   0  discriminator [u8; 8]       = sha256("account:GovState")[..8]
//!   8  version u8
//!   9  algorithm u16 LE
//!  11  pk [u8; 32]                 governance SLH-DSA public key
//!  43  nonce u64 LE
//!  51  cluster_id [u8; 32]
//!  83  bump u8
//!  84  auth_bump u8
//!  85  pending.kind u8             0 none, 1 upgrade, 2 rotate, 3 close, 6 verify
//!  86  pending.eta i64 LE          unix timestamp, earliest execution
//!  94  pending.proposal_digest [u8; 32]
//! 126  pending.buffer Pubkey       upgrade: the loader buffer; verify: OTTER_VERIFY_ID
//! 158  pending.buffer_sha256 [u8; 32]  upgrade: buffer program bytes; verify: verify program code
//! 190  pending.spill Pubkey        upgrade: buffer-rent refund; close: recipient
//! 222  pending.new_algorithm u16 LE  rotate only
//! 224  pending.new_pk [u8; 32]       rotate: the new key; verify: SHA-256 of the instruction data
//! 256  end
//! ```

use anchor_lang::prelude::*;

use crate::constants::PK_LEN;

/// The one pending governance action (SPEC §6.2). Unused fields are zero.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, Default, PartialEq, Eq, InitSpace)]
pub struct PendingAction {
    /// `GOV_KIND_NONE` (no action), `GOV_KIND_UPGRADE`, `GOV_KIND_ROTATE` or `GOV_KIND_CLOSE`.
    pub kind: u8,
    /// Earliest unix timestamp at which anyone may execute: `proposal time + GOV_DELAY_SECS`.
    pub eta: i64,
    /// The signed digest of the proposal; `gov_cancel` signs over it.
    pub proposal_digest: [u8; 32],
    /// Upgrade: the loader buffer holding the new program.
    pub buffer: Pubkey,
    /// Upgrade: SHA-256 of the buffer's program bytes (everything after the
    /// 37-byte loader header), recorded at proposal and re-checked at execution.
    pub buffer_sha256: [u8; 32],
    /// Upgrade: receives the buffer's rent. Close: receives the ProgramData rent.
    pub spill: Pubkey,
    /// Rotate: algorithm id of `new_pk`.
    pub new_algorithm: u16,
    /// Rotate: the new governance key.
    pub new_pk: [u8; PK_LEN],
}

/// Governance state, PDA `["qvault-gov"]` (SPEC §6.1).
#[account]
#[derive(InitSpace, Debug)]
pub struct GovState {
    /// Layout version, `GOV_STATE_VERSION`.
    pub version: u8,
    /// Algorithm id of `pk`; `0x0201` = SLH-DSA-SHA2-128s.
    pub algorithm: u16,
    /// Governance public key `PK.seed ‖ PK.root` (FIPS 205, Algorithm 18, line 4 (§9.1, p. 34)).
    pub pk: [u8; PK_LEN],
    /// Replay counter bound into every signed digest; bumped by each signed action.
    pub nonce: u64,
    /// Identifies the cluster this state was initialised on (SPEC §6.4).
    pub cluster_id: [u8; 32],
    /// Bump of this PDA.
    pub bump: u8,
    /// Bump of the `gov_authority` PDA.
    pub auth_bump: u8,
    /// The pending action, if `pending.kind != 0`.
    pub pending: PendingAction,
}

const _: () = assert!(8 + <GovState as Space>::INIT_SPACE == 256);

// ------------------------------------------------------------------- events
// Anchor events (`sol_log_data`, base64 in the logs): indexers and wallets can
// follow governance without polling `GovState`.

/// A proposal was recorded (SPEC §6.2). `eta` is the earliest execution time.
#[event]
pub struct GovProposed {
    pub kind: u8,
    pub eta: i64,
    pub proposal_digest: [u8; 32],
    pub buffer: Pubkey,
    pub buffer_sha256: [u8; 32],
    pub spill: Pubkey,
    pub new_algorithm: u16,
    pub new_pk: [u8; PK_LEN],
}

/// A pending action was executed.
#[event]
pub struct GovExecuted {
    pub kind: u8,
    pub proposal_digest: [u8; 32],
}

/// A pending action was cancelled by a signature.
#[event]
pub struct GovCancelled {
    pub kind: u8,
    pub proposal_digest: [u8; 32],
}
