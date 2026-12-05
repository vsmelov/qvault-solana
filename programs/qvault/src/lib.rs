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
//! Large actions (docs/EXEC-FROM-BUFFER.md): `open_action_buffer` →
//! `write_action_buffer` × M, plus the signature buffer as above, then
//! `execute_from_buffer` (and `close_action_buffer`).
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
//! | [`payload`] | `execute_from_buffer`: zero-copy payload parsing and dispatch (EXEC-FROM-BUFFER) |
//! | [`gov`] | quantum-safe, timelocked program governance (SPEC §6) |
//! | [`instructions`] | one module per instruction |

#![allow(unexpected_cfgs)]

use anchor_lang::prelude::*;

pub mod action;
pub mod auth;
pub mod constants;
pub mod digest;
pub mod dispatch;
pub mod errors;
pub mod gov;
pub mod instructions;
pub mod payload;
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

    // --------------------------------------------------- execute from buffer
    // docs/EXEC-FROM-BUFFER.md. The signed action is uploaded to an action
    // buffer, so the final transaction stays small and its CPI accounts can
    // come from address lookup tables.

    /// Creates the caller's action buffer for a `payload_len`-byte payload (EXEC-FROM-BUFFER §2).
    pub fn open_action_buffer(ctx: Context<OpenActionBuffer>, payload_len: u32) -> Result<()> {
        instructions::action_buffer::open_action_buffer_handler(ctx, payload_len)
    }

    /// Writes `chunk` at `offset` into the caller's action buffer (EXEC-FROM-BUFFER §2).
    pub fn write_action_buffer(ctx: Context<WriteActionBuffer>, offset: u32, chunk: Vec<u8>) -> Result<()> {
        instructions::action_buffer::write_action_buffer_handler(ctx, offset, chunk)
    }

    /// Closes the caller's action buffer and refunds its rent (EXEC-FROM-BUFFER §2).
    pub fn close_action_buffer(ctx: Context<CloseActionBuffer>) -> Result<()> {
        instructions::action_buffer::close_action_buffer_handler(ctx)
    }

    /// Verifies the buffered SLH-DSA signature over the ExecuteFromBuffer
    /// digest (tag 3), bumps the nonce and runs the CPIs stored in the action
    /// buffer as `authority` (EXEC-FROM-BUFFER §4).
    pub fn execute_from_buffer<'info>(ctx: Context<'info, ExecuteFromBuffer<'info>>, deadline: i64) -> Result<()> {
        instructions::execute_from_buffer::execute_from_buffer_handler(ctx, deadline)
    }

    // ------------------------------------------------------------ governance
    // SPEC-qvault-solana-v1 §6. The program's upgrade authority is the
    // `gov_authority` PDA; upgrades, key rotation and closing need an
    // SLH-DSA signature by the governance key and a public delay.

    /// One-time creation of the governance state. Only the current upgrade
    /// authority may call it; needs a proof-of-possession signature (SPEC §6.6).
    pub fn gov_init(ctx: Context<GovInit>, deadline: i64, algorithm: u16, pk: [u8; 32]) -> Result<()> {
        instructions::gov_init::gov_init_handler(ctx, deadline, algorithm, pk)
    }

    /// Creates the caller's governance signature buffer (SPEC §6.3).
    pub fn gov_open_buffer(ctx: Context<GovOpenBuffer>) -> Result<()> {
        instructions::gov_init::gov_open_buffer_handler(ctx)
    }

    /// Signed: records an upgrade proposal, executable after the delay (SPEC §6.5).
    pub fn gov_propose_upgrade(
        ctx: Context<GovProposeUpgrade>,
        deadline: i64,
        buffer_sha256: [u8; 32],
        spill: Pubkey,
    ) -> Result<()> {
        instructions::gov_upgrade::gov_propose_upgrade_handler(ctx, deadline, buffer_sha256, spill)
    }

    /// Permissionless after `eta`: upgrades the program from the proposed buffer (SPEC §6.5).
    pub fn gov_execute_upgrade(ctx: Context<GovExecuteUpgrade>) -> Result<()> {
        instructions::gov_upgrade::gov_execute_upgrade_handler(ctx)
    }

    /// Signed: cancels the pending action (SPEC §6.7).
    pub fn gov_cancel(ctx: Context<GovCancel>, deadline: i64) -> Result<()> {
        instructions::gov_cancel::gov_cancel_handler(ctx, deadline)
    }

    /// Signed: proposes replacing the governance key (SPEC §6.7).
    pub fn gov_propose_rotate(
        ctx: Context<GovProposeRotate>,
        deadline: i64,
        new_algorithm: u16,
        new_pk: [u8; 32],
    ) -> Result<()> {
        instructions::gov_rotate::gov_propose_rotate_handler(ctx, deadline, new_algorithm, new_pk)
    }

    /// Permissionless after `eta`: installs the proposed governance key (SPEC §6.7).
    pub fn gov_execute_rotate(ctx: Context<GovExecuteRotate>) -> Result<()> {
        instructions::gov_rotate::gov_execute_rotate_handler(ctx)
    }

    /// Signed: proposes closing the program. Makes all vault funds unreachable (SPEC §6.8).
    pub fn gov_propose_close(ctx: Context<GovProposeClose>, deadline: i64, recipient: Pubkey) -> Result<()> {
        instructions::gov_close::gov_propose_close_handler(ctx, deadline, recipient)
    }

    /// Permissionless after `eta`: closes the program. IRREVERSIBLE (SPEC §6.8).
    pub fn gov_execute_close(ctx: Context<GovExecuteClose>) -> Result<()> {
        instructions::gov_close::gov_execute_close_handler(ctx)
    }

    /// Signed: proposes one OtterSec verify-PDA write by `gov_authority`,
    /// pinned to the verify program's code hash and the instruction data (SPEC §6.13).
    pub fn gov_propose_verify(
        ctx: Context<GovProposeVerify>,
        deadline: i64,
        verify_code_sha256: [u8; 32],
        data_sha256: [u8; 32],
    ) -> Result<()> {
        instructions::gov_verify::gov_propose_verify_handler(ctx, deadline, verify_code_sha256, data_sha256)
    }

    /// Permissionless after `eta`: CPIs the recorded instruction into the
    /// OtterSec verify program with `gov_authority` as signer (SPEC §6.13).
    pub fn gov_execute_verify(ctx: Context<GovExecuteVerify>, data: Vec<u8>) -> Result<()> {
        instructions::gov_verify::gov_execute_verify_handler(ctx, data)
    }
}
