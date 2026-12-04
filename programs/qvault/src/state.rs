//! Program-owned account layouts (SPEC-qvault-solana-v1 §2, Accounts).
//!
//! The third PDA of the design, `authority` (`["qvault-auth", state]`), has no
//! layout here on purpose: it is never initialized, stays owned by the System
//! Program with zero data, holds the SOL, owns token accounts and signs CPIs.
//! That is the shape pump.fun accepts as a paying `user`: pump's own Mayhem
//! program trades through a System-owned, zero-data PDA, while a PDA that is
//! owned by a program and holds data cannot be debited by the System Program
//! (our pump.fun PDA-as-user research, Q2 and Q6.1).

use anchor_lang::prelude::*;

use crate::constants::{PK_LEN, SIG_LEN};

/// Vault state, PDA `["qvault", sha256(initial_pk)]` (SPEC §2, Accounts).
///
/// The address is derived from the *initial* key only, so it cannot be
/// claimed for someone else's key and it (and the `authority` derived from
/// it) never changes when the key is rotated.
///
/// Serialized with Borsh after Anchor's 8-byte account discriminator:
/// `version u8 ‖ algorithm u16 ‖ pk [u8; 32] ‖ nonce u64 ‖ bump u8 ‖ auth_bump u8`.
#[account]
#[derive(InitSpace, Debug)]
pub struct VaultState {
    /// Layout version, `STATE_VERSION` (= 1).
    pub version: u8,
    /// Algorithm id of `pk`; `0x0201` = SLH-DSA-SHA2-128s.
    pub algorithm: u16,
    /// Current public key `PK.seed ‖ PK.root` (FIPS 205, Algorithm 18, line 4 (§9.1, p. 34)).
    pub pk: [u8; PK_LEN],
    /// Replay counter, bound into every digest; bumped by each successful
    /// `execute` / `rotate`. Never decreases.
    pub nonce: u64,
    /// Bump of this `state` PDA.
    pub bump: u8,
    /// Bump of the `authority` PDA `["qvault-auth", state]`.
    pub auth_bump: u8,
}

/// Signature upload buffer, PDA `["qvault-sig", state, writer]` (SPEC §2, Accounts).
///
/// A 7,856-byte signature does not fit in one legacy transaction, so the
/// writer uploads it in chunks with `write_buffer`, then anyone can submit
/// `execute` / `rotate` that consumes it: the signature itself is the
/// authorization, the buffer is only transport.
///
/// Zero-copy (`#[repr(C)]`, Pod) so the 7.9 KB payload is never copied onto
/// the 4 KB SBF stack. Layout after the 8-byte discriminator:
/// `writer [u8; 32] ‖ len u16 LE ‖ bump u8 ‖ _reserved u8 ‖ sig [u8; 7856]`.
///
/// DEVIATION (from the SPEC header `writer Pubkey, len u16`): `bump` and one
/// reserved byte are added. `bump` lets `execute` re-derive the PDA with the
/// cheap `create_program_address` instead of `find_program_address`; the
/// reserved byte keeps the `repr(C)` struct free of implicit padding, which
/// `bytemuck::Pod` requires. Neither changes the semantics.
#[account(zero_copy)]
#[repr(C)]
pub struct SigBuffer {
    /// The only key allowed to write or close this buffer.
    pub writer: Pubkey,
    /// High-water mark of written bytes. Writes must be contiguous
    /// (`offset <= len`), so bytes `[0, len)` have all been written and the
    /// buffer is complete exactly when `len == SIG_LEN`.
    pub len: u16,
    /// Bump of this PDA.
    pub bump: u8,
    /// Always 0; explicit padding (see the DEVIATION note above).
    pub _reserved: u8,
    /// The SLH-DSA signature bytes.
    pub sig: [u8; SIG_LEN],
}

impl SigBuffer {
    /// Account size including Anchor's 8-byte discriminator.
    pub const SPACE: usize = 8 + core::mem::size_of::<SigBuffer>();

    /// Returns whether all `SIG_LEN` bytes have been written.
    pub fn is_complete(&self) -> bool {
        usize::from(self.len) == SIG_LEN
    }
}

// The zero-copy layout must be exactly the documented one, with no padding.
const _: () = assert!(core::mem::size_of::<SigBuffer>() == 32 + 2 + 1 + 1 + SIG_LEN);
const _: () = assert!(SIG_LEN <= u16::MAX as usize);
