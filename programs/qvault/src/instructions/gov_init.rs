//! `gov_init` and `gov_open_buffer` (SPEC-qvault-solana-v1 §6.6).
//!
//! `gov_init` creates the governance state exactly once. It is callable only
//! by the program's *current upgrade authority*, read from the ProgramData
//! account, so nobody can front-run it and plant their own governance key.
//! It also demands a proof of possession: a valid SLH-DSA signature by the new
//! governance key over a digest that binds the key and the init authority.
//! Without it a mistyped key would be irreversible once the upgrade authority
//! has moved to the governance PDA.

use anchor_lang::prelude::*;

use crate::auth::check_deadline;
use crate::constants::{
    is_supported_algorithm, GOV_AUTHORITY_SEED, GOV_KIND_INIT, GOV_SEED, GOV_STATE_VERSION, PK_LEN, SIG_BUFFER_SEED,
};
use crate::errors::QVaultError;
use crate::gov::auth::verify_buffer_signature;
use crate::gov::digest::{cluster_id, gov_digest, init_action_hash};
use crate::gov::loader::{programdata_authority, LOADER_ID, SLOT_HASHES_ID};
use crate::gov::state::{GovState, PendingAction};
use crate::state::SigBuffer;

/// Accounts of `gov_init`.
#[derive(Accounts)]
pub struct GovInit<'info> {
    /// The program's current upgrade authority (must sign); pays the rent of `gov`.
    #[account(mut)]
    pub authority: Signer<'info>,

    /// `["qvault-gov"]`.
    #[account(init, payer = authority, space = 8 + GovState::INIT_SPACE, seeds = [GOV_SEED], bump)]
    pub gov: Account<'info, GovState>,

    /// The program's ProgramData account (its address is derived, not trusted).
    /// CHECK: owner, layout and `upgrade_authority_address` are checked in the handler.
    #[account(seeds = [crate::ID.as_ref()], bump, seeds::program = LOADER_ID)]
    pub program_data: UncheckedAccount<'info>,

    /// Buffer of the proof-of-possession signature, `["qvault-sig", gov, writer]`.
    pub sig_buffer: AccountLoader<'info, SigBuffer>,

    /// SlotHashes sysvar, read only for the cluster id.
    /// CHECK: address-checked; only the first entry is read.
    #[account(address = SLOT_HASHES_ID)]
    pub slot_hashes: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

/// Creates the governance state (SPEC §6.6).
pub fn gov_init_handler(ctx: Context<GovInit>, deadline: i64, algorithm: u16, pk: [u8; PK_LEN]) -> Result<()> {
    require!(is_supported_algorithm(algorithm), QVaultError::UnsupportedAlgorithm);
    check_deadline(deadline)?;

    // Only the current upgrade authority.
    let authority = ctx.accounts.authority.key();
    let current = programdata_authority(&ctx.accounts.program_data.to_account_info())?;
    require!(current == Some(authority), QVaultError::NotUpgradeAuthority);

    // Cluster id from the newest SlotHashes entry (SPEC §6.4). Layout (bincode
    // Vec<(u64, Hash)>): u64 count ‖ (u64 slot ‖ [u8; 32] hash)…, newest first.
    let (slot, slot_hash) = {
        let d = ctx.accounts.slot_hashes.try_borrow_data()?;
        require!(d.len() >= 48, QVaultError::ClusterIdUnavailable);
        require!(u64::from_le_bytes(d[0..8].try_into().unwrap()) > 0, QVaultError::ClusterIdUnavailable);
        (u64::from_le_bytes(d[8..16].try_into().unwrap()), <[u8; 32]>::try_from(&d[16..48]).unwrap())
    };
    let cluster = cluster_id(&crate::ID, slot, &slot_hash);

    // Proof of possession: nonce 0, no cluster id (the signer cannot know the
    // newest slot hash in advance; a proof of possession needs no replay
    // protection across clusters because it only proves the key exists).
    let gov_key = ctx.accounts.gov.key();
    let digest = gov_digest(
        &crate::ID,
        &[0u8; 32],
        &gov_key,
        GOV_KIND_INIT,
        0,
        deadline,
        &init_action_hash(algorithm, &pk, &authority),
    );
    verify_buffer_signature(algorithm, &pk, &gov_key, &ctx.accounts.sig_buffer, &digest)?;

    let (_, auth_bump) = Pubkey::find_program_address(&[GOV_AUTHORITY_SEED], &crate::ID);
    let gov = &mut ctx.accounts.gov;
    gov.version = GOV_STATE_VERSION;
    gov.algorithm = algorithm;
    gov.pk = pk;
    gov.nonce = 1; // nonce 0 was spent on the proof of possession
    gov.cluster_id = cluster;
    gov.bump = ctx.bumps.gov;
    gov.auth_bump = auth_bump;
    gov.pending = PendingAction::default();
    Ok(())
}

/// Accounts of `gov_open_buffer`: like `open_buffer`, but the buffer is
/// scoped to the governance PDA, which may not exist yet (`gov_init` needs a
/// signature buffer before it creates the state).
#[derive(Accounts)]
pub struct GovOpenBuffer<'info> {
    #[account(mut)]
    pub writer: Signer<'info>,

    /// CHECK: only the address `["qvault-gov"]` is used.
    #[account(seeds = [GOV_SEED], bump)]
    pub gov: UncheckedAccount<'info>,

    #[account(
        init,
        payer = writer,
        space = SigBuffer::SPACE,
        seeds = [SIG_BUFFER_SEED, gov.key().as_ref(), writer.key().as_ref()],
        bump,
    )]
    pub sig_buffer: AccountLoader<'info, SigBuffer>,

    pub system_program: Program<'info, System>,
}

/// Initializes an empty buffer owned by `writer` (`write_buffer` / `close_buffer` are reused as is).
pub fn gov_open_buffer_handler(ctx: Context<GovOpenBuffer>) -> Result<()> {
    let mut buffer = ctx.accounts.sig_buffer.load_init()?;
    buffer.writer = ctx.accounts.writer.key();
    buffer.len = 0;
    buffer.bump = ctx.bumps.sig_buffer;
    buffer._reserved = 0;
    Ok(())
}
