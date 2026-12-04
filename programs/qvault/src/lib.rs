//! # QVault (Solana): a vault authorized by SLH-DSA-SHA2-128s
//!
//! Prototype, NOT audited. Implements `docs/SPEC-qvault-solana-v1.md` §2.
//!
//! Every action is authorized by a post-quantum signature, SLH-DSA-SHA2-128s
//! (NIST FIPS 205), verified on-chain by stream 4's `slhdsa-verify` crate.
//! The scheme is stateless and many-time: the same key signs every action;
//! a nonce prevents replay.
//!
//! ## Accounts (SPEC §2)
//! - `state` PDA `["qvault", sha256(initial_pk)]`: key, algorithm, nonce.
//! - `authority` PDA `["qvault-auth", state]`: System-owned, zero data, never
//!   initialized. Holds SOL, owns token accounts, signs CPIs. Its address is
//!   fixed for the life of the vault (independent of key rotation).
//! - `sig_buffer` PDA `["qvault-sig", state, writer]`: carries a 7,856-byte
//!   signature uploaded over several transactions.
//!
//! ## Flow
//! `open_buffer` → `write_buffer` × N → `execute` (or `rotate`) → optionally
//! `close_buffer`. The digest format is in [`digest`], the CPI account rules
//! in [`dispatch`], the verifier binding in [`verify`].
//!
//! ## Module map
//! | module | SPEC §2 topic |
//! |---|---|
//! | [`constants`] | seeds, domain, algorithm id, sizes |
//! | [`state`] | `state` and `sig_buffer` layouts |
//! | [`action`] | `CpiInstruction` (the signed Execute payload) |
//! | [`digest`] | signed message |
//! | [`verify`] | FIPS 205 `slh_verify` binding (or `mock-verify`) |
//! | [`auth`] | execute steps 1–4 (shared with rotate) |
//! | [`dispatch`] | execute step 5: account matching and `invoke_signed` |
//! | [`instructions`] | one module per instruction |

#![allow(unexpected_cfgs)]

use anchor_lang::prelude::*;

pub mod action;
pub mod auth;
pub mod constants;
pub mod digest;
pub mod dispatch;
pub mod errors;
pub mod instructions;
pub mod state;
pub mod verify;

pub use action::{CpiAccountMeta, CpiInstruction};
pub use instructions::*;

declare_id!("7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL");

#[program]
pub mod qvault {
    use super::*;

    /// Creates the vault for `initial_pk` (permissionless; SPEC §2).
    /// `algorithm` must be `0x0201` (SLH-DSA-SHA2-128s).
    pub fn init_vault(ctx: Context<InitVault>, algorithm: u16, initial_pk: [u8; 32]) -> Result<()> {
        instructions::init_vault::init_vault_handler(ctx, algorithm, initial_pk)
    }

    /// Creates the caller's signature buffer for this vault (SPEC §2).
    pub fn open_buffer(ctx: Context<OpenBuffer>) -> Result<()> {
        instructions::open_buffer::open_buffer_handler(ctx)
    }

    /// Writes `chunk` at `offset` into the caller's buffer (SPEC §2).
    pub fn write_buffer(ctx: Context<WriteBuffer>, offset: u16, chunk: Vec<u8>) -> Result<()> {
        instructions::write_buffer::write_buffer_handler(ctx, offset, chunk)
    }

    /// Closes the caller's buffer and refunds its rent (SPEC §2).
    pub fn close_buffer(ctx: Context<CloseBuffer>) -> Result<()> {
        instructions::close_buffer::close_buffer_handler(ctx)
    }

    /// Verifies the buffered SLH-DSA signature over the Execute digest, bumps
    /// the nonce and runs the signed CPIs as `authority` (SPEC §2).
    pub fn execute<'info>(
        ctx: Context<'info, Execute<'info>>,
        deadline: i64,
        ixs: Vec<CpiInstruction>,
    ) -> Result<()> {
        instructions::execute::execute_handler(ctx, deadline, ixs)
    }

    /// Verifies the buffered SLH-DSA signature over the Rotate digest, bumps
    /// the nonce and replaces the key (SPEC §2).
    pub fn rotate(ctx: Context<Rotate>, deadline: i64, new_algorithm: u16, new_pk: [u8; 32]) -> Result<()> {
        instructions::rotate::rotate_handler(ctx, deadline, new_algorithm, new_pk)
    }
}
