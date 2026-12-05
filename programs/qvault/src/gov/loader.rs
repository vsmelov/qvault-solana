//! BPF Upgradeable Loader helpers (SPEC-qvault-solana-v1 §6.5).
//!
//! The instruction encodings and account layouts are written out by hand
//! instead of imported from `solana-program`, so that every byte the program
//! relies on is visible here and is checked against the real loader by the
//! LiteSVM tests (which run the real loader builtin).
//!
//! Loader state layouts (bincode, little endian):
//! ```text
//! Buffer      : u32 tag = 1 ‖ u8 option(authority) ‖ [u8; 32] authority ‖ program bytes…
//! ProgramData : u32 tag = 3 ‖ u64 slot ‖ u8 option(authority) ‖ [u8; 32] authority ‖ program bytes…
//! ```
//! Loader instructions (bincode enum, u32 LE variant index): `Upgrade` = 3, `Close` = 5
//! (ProgramData with the Program, or a Buffer).

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke_signed;
use solana_sha256_hasher::hashv;

use crate::errors::QVaultError;

/// BPF Upgradeable Loader program id.
pub const LOADER_ID: Pubkey = Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
/// SlotHashes sysvar id.
pub const SLOT_HASHES_ID: Pubkey = Pubkey::from_str_const("SysvarS1otHashes111111111111111111111111111");
/// Rent sysvar id (an account of the loader's `Upgrade`).
pub const RENT_ID: Pubkey = Pubkey::from_str_const("SysvarRent111111111111111111111111111111111");
/// Clock sysvar id (an account of the loader's `Upgrade`).
pub const CLOCK_ID: Pubkey = Pubkey::from_str_const("SysvarC1ock11111111111111111111111111111111");

/// Bytes before the program bytes in a loader Buffer account (4 + 1 + 32).
pub const BUFFER_HEADER_LEN: usize = 37;
/// Bytes before the program bytes in a ProgramData account (4 + 8 + 1 + 32).
pub const PROGRAM_DATA_HEADER_LEN: usize = 45;

/// Reads `ProgramData.upgrade_authority_address` (`None` = the program is immutable).
pub fn programdata_authority(info: &AccountInfo) -> Result<Option<Pubkey>> {
    require_keys_eq!(*info.owner, LOADER_ID, QVaultError::BadProgramData);
    let d = info.try_borrow_data()?;
    require!(d.len() >= PROGRAM_DATA_HEADER_LEN, QVaultError::BadProgramData);
    require!(d[0..4] == 3u32.to_le_bytes(), QVaultError::BadProgramData);
    match d[12] {
        0 => Ok(None),
        1 => Ok(Some(Pubkey::new_from_array(d[13..45].try_into().unwrap()))),
        _ => err!(QVaultError::BadProgramData),
    }
}

/// Checks that `info` is a loader Buffer whose authority is `expected_authority`
/// and returns `SHA-256(program bytes)`, i.e. of everything after the 37-byte
/// header: exactly the bytes the loader's `Upgrade` copies into ProgramData.
pub fn buffer_hash(info: &AccountInfo, expected_authority: &Pubkey) -> Result<[u8; 32]> {
    require_keys_eq!(*info.owner, LOADER_ID, QVaultError::BadUpgradeBuffer);
    let d = info.try_borrow_data()?;
    require!(d.len() > BUFFER_HEADER_LEN, QVaultError::BadUpgradeBuffer);
    require!(d[0..4] == 1u32.to_le_bytes(), QVaultError::BadUpgradeBuffer);
    require!(d[4] == 1, QVaultError::BufferAuthorityMismatch);
    require!(d[5..37] == expected_authority.to_bytes(), QVaultError::BufferAuthorityMismatch);
    Ok(hashv(&[&d[BUFFER_HEADER_LEN..]]).to_bytes())
}

/// SHA-256 of everything after the 45-byte header of a ProgramData account,
/// i.e. of the file `solana program dump` writes. Used to pin the code of the
/// OtterSec verify program (SPEC §6.13).
pub fn programdata_code_hash(info: &AccountInfo) -> Result<[u8; 32]> {
    require_keys_eq!(*info.owner, LOADER_ID, QVaultError::BadProgramData);
    let d = info.try_borrow_data()?;
    require!(d.len() > PROGRAM_DATA_HEADER_LEN, QVaultError::BadProgramData);
    require!(d[0..4] == 3u32.to_le_bytes(), QVaultError::BadProgramData);
    Ok(hashv(&[&d[PROGRAM_DATA_HEADER_LEN..]]).to_bytes())
}

/// CPI `Close` of a loader Buffer owned by the governance authority; its
/// lamports go to `recipient`. Loader accounts: Buffer (w), Recipient (w), Authority (signer).
pub fn cpi_close_buffer<'info>(
    buffer: &AccountInfo<'info>,
    recipient: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    loader: &AccountInfo<'info>,
    authority_seeds: &[&[u8]],
) -> Result<()> {
    let ix = Instruction {
        program_id: LOADER_ID,
        accounts: vec![
            AccountMeta::new(*buffer.key, false),
            AccountMeta::new(*recipient.key, false),
            AccountMeta::new_readonly(*authority.key, true),
        ],
        data: 5u32.to_le_bytes().to_vec(),
    };
    invoke_signed(&ix, &[buffer.clone(), recipient.clone(), authority.clone(), loader.clone()], &[authority_seeds])?;
    Ok(())
}

/// CPI `Upgrade` of `program` from `buffer`, signed by the governance authority.
/// Loader accounts: ProgramData (w), Program (w), Buffer (w), Spill (w),
/// Rent, Clock, Authority (signer).
#[allow(clippy::too_many_arguments)]
pub fn cpi_upgrade<'info>(
    programdata: &AccountInfo<'info>,
    program: &AccountInfo<'info>,
    buffer: &AccountInfo<'info>,
    spill: &AccountInfo<'info>,
    rent: &AccountInfo<'info>,
    clock: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    loader: &AccountInfo<'info>,
    authority_seeds: &[&[u8]],
) -> Result<()> {
    let ix = Instruction {
        program_id: LOADER_ID,
        accounts: vec![
            AccountMeta::new(*programdata.key, false),
            AccountMeta::new(*program.key, false),
            AccountMeta::new(*buffer.key, false),
            AccountMeta::new(*spill.key, false),
            AccountMeta::new_readonly(*rent.key, false),
            AccountMeta::new_readonly(*clock.key, false),
            AccountMeta::new_readonly(*authority.key, true),
        ],
        data: 3u32.to_le_bytes().to_vec(),
    };
    invoke_signed(
        &ix,
        &[programdata.clone(), program.clone(), buffer.clone(), spill.clone(), rent.clone(), clock.clone(), authority.clone(), loader.clone()],
        &[authority_seeds],
    )?;
    Ok(())
}

/// CPI `Close` of ProgramData (and with it the program), signed by the
/// governance authority. Loader accounts: ProgramData (w), Recipient (w),
/// Authority (signer), Program (w).
pub fn cpi_close<'info>(
    programdata: &AccountInfo<'info>,
    recipient: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    program: &AccountInfo<'info>,
    loader: &AccountInfo<'info>,
    authority_seeds: &[&[u8]],
) -> Result<()> {
    let ix = Instruction {
        program_id: LOADER_ID,
        accounts: vec![
            AccountMeta::new(*programdata.key, false),
            AccountMeta::new(*recipient.key, false),
            AccountMeta::new_readonly(*authority.key, true),
            AccountMeta::new(*program.key, false),
        ],
        data: 5u32.to_le_bytes().to_vec(),
    };
    invoke_signed(
        &ix,
        &[programdata.clone(), recipient.clone(), authority.clone(), program.clone(), loader.clone()],
        &[authority_seeds],
    )?;
    Ok(())
}
