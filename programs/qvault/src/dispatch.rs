//! Execution of the signed CPIs (SPEC-qvault-solana-v1 §2, `execute` step 5).
//!
//! `remaining_accounts` layout, one group per signed instruction, in order:
//!
//! ```text
//! [ program_0, meta_0_0, …, meta_0_{n0-1},  program_1, meta_1_0, …,  … ]
//! ```
//!
//! The callee program account comes first in each group because the
//! runtime only lets a program invoke programs that are among its own
//! instruction accounts. Every account must match the signed meta exactly
//! (same pubkey, same position, same flags) and nothing may be left over.
//! The CPI itself is built from the *signed* metas, never from the
//! relayer-supplied account flags.

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke_signed;

use crate::action::CpiInstruction;
use crate::errors::QVaultError;

/// Checks every signed instruction against `remaining` before anything runs.
///
/// Rules (SPEC §2, `execute` step 5):
/// - `program_id` is not the qvault program (no CPI into self);
/// - the group's first account is `program_id`;
/// - each following account has the signed pubkey and
///   `is_writable == meta.is_writable`;
/// - signer flags: the vault `authority` PDA may be a signer (granted by
///   `invoke_signed`), it is never a transaction signer. Every other account
///   must have `is_signer == meta.is_signer`, i.e. a signed meta can only
///   name a real transaction signer as signer. Hence no PDA other than
///   `authority` can ever sign;
/// - all of `remaining` is consumed.
///
/// Because a transaction gives one writable flag per key, a key used twice
/// must be signed with the same `is_writable` everywhere.
pub fn validate_signed_accounts(
    ixs: &[CpiInstruction],
    remaining: &[AccountInfo],
    authority: &Pubkey,
) -> Result<()> {
    let mut cursor = 0usize;
    for ix in ixs {
        require_keys_neq!(ix.program_id, crate::ID, QVaultError::SelfCpiForbidden);

        let group_len = ix.accounts.len().checked_add(1).ok_or(QVaultError::MissingAccounts)?;
        let end = cursor.checked_add(group_len).ok_or(QVaultError::MissingAccounts)?;
        let group = remaining.get(cursor..end).ok_or(QVaultError::MissingAccounts)?;
        cursor = end;

        let (program_info, account_infos) = group.split_first().ok_or(QVaultError::MissingAccounts)?;
        require_keys_eq!(*program_info.key, ix.program_id, QVaultError::ProgramMismatch);

        for (meta, info) in ix.accounts.iter().zip(account_infos) {
            require_keys_eq!(*info.key, meta.pubkey, QVaultError::AccountMismatch);
            require!(info.is_writable == meta.is_writable, QVaultError::AccountFlagsMismatch);
            let signer_ok = if meta.pubkey == *authority {
                // The PDA can only be a signer via invoke_signed.
                !info.is_signer
            } else {
                info.is_signer == meta.is_signer
            };
            require!(signer_ok, QVaultError::AccountFlagsMismatch);
        }
    }
    require!(cursor == remaining.len(), QVaultError::ExtraAccounts);
    Ok(())
}

/// Invokes every signed instruction in order with the `authority` seeds.
///
/// Must only be called after `validate_signed_accounts` succeeded on the
/// same inputs. Any CPI failure aborts the whole transaction (including the
/// nonce bump), like the EVM vault's bubbled revert (SPEC-qvault-v1 §4).
pub fn invoke_signed_all<'info>(
    ixs: &[CpiInstruction],
    remaining: &[AccountInfo<'info>],
    authority_seeds: &[&[u8]],
) -> Result<()> {
    let mut cursor = 0usize;
    for ix in ixs {
        let group = &remaining[cursor..cursor + 1 + ix.accounts.len()];
        cursor += group.len();

        let instruction = Instruction {
            program_id: ix.program_id,
            accounts: ix
                .accounts
                .iter()
                .map(|m| AccountMeta {
                    pubkey: m.pubkey,
                    is_signer: m.is_signer,
                    is_writable: m.is_writable,
                })
                .collect(),
            data: ix.data.clone(),
        };
        invoke_signed(&instruction, group, &[authority_seeds])?;
    }
    Ok(())
}
