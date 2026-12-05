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
//! instruction accounts. Every account must have the signed pubkey at the
//! signed position, nothing may be left over, and the outer transaction must
//! grant **at least** the privileges of the signed meta (see
//! [`validate_signed_accounts`]). The CPI itself is built from the *signed*
//! metas only, never from the relayer-supplied account flags.
use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke_signed;

use crate::action::{CpiAccountMeta, CpiInstruction};
use crate::errors::QVaultError;

/// Checks every signed instruction against `remaining` before anything runs.
///
/// Rules (SPEC §2, `execute` step 5):
/// - `program_id` is not the qvault program (no CPI into self);
/// - the group's first account is `program_id`;
/// - each following account has the signed pubkey, in the signed position;
/// - writable: `meta.is_writable` ⇒ `info.is_writable`. A read-only meta
///   accepts either flag;
/// - signer: the vault `authority` PDA is **never** an outer signer (it is
///   granted only by `invoke_signed`). For every other account,
///   `meta.is_signer` ⇒ `info.is_signer`, so a signed meta can only name a
///   real transaction signer as signer, and no PDA other than `authority`
///   can ever sign. A non-signer meta accepts either flag;
/// - all of `remaining` is consumed.
///
/// Why "at least" and not "equal": the outer transaction has a single set of
/// flags per key, and the fee payer is always a writable signer. With exact
/// equality, any signed meta that names the fee payer as a plain recipient
/// (for example "withdraw to my own wallet") could never be satisfied.
///
/// Why accepting extra outer privileges is safe: [`invoke_signed_all`] builds
/// each CPI from the signed metas alone. The runtime gives the callee only
/// the privileges listed in the CPI's own `AccountMeta`s (a CPI may demote but
/// never escalate the caller's privileges), plus `authority`'s signature from
/// `invoke_signed`. Extra outer flags therefore never reach the callee; the
/// callee sees exactly what the PQ key signed. The check only has to make sure
/// that the signed privileges are actually available, so that the CPI does
/// not fail with a privilege-escalation error.
///
/// A key used several times (in several metas or instructions) has one outer
/// flag set, which must cover the strongest signed use: writable if any signed
/// meta for it is writable, signer if any is a signer. Mixed flags for one key
/// are allowed.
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
            require!(grants(meta, info.is_signer, info.is_writable, authority), QVaultError::AccountFlagsMismatch);
        }
    }
    require!(cursor == remaining.len(), QVaultError::ExtraAccounts);
    Ok(())
}

/// Does an outer account with flags (`is_signer`, `is_writable`) grant at
/// least the privileges of the signed `meta`?
fn grants(meta: &CpiAccountMeta, is_signer: bool, is_writable: bool, authority: &Pubkey) -> bool {
    grants_flags(&meta.pubkey, meta.is_signer, meta.is_writable, is_signer, is_writable, authority)
}

/// [`grants`] on raw fields; shared with the buffered path (`payload.rs`),
/// which reads the signed metas straight from the action buffer.
pub(crate) fn grants_flags(
    pubkey: &Pubkey,
    meta_is_signer: bool,
    meta_is_writable: bool,
    is_signer: bool,
    is_writable: bool,
    authority: &Pubkey,
) -> bool {
    let writable_ok = !meta_is_writable || is_writable;
    let signer_ok = if *pubkey == *authority {
        // The PDA signs only via invoke_signed, never in the outer transaction.
        !is_signer
    } else {
        !meta_is_signer || is_signer
    };
    writable_ok && signer_ok
}

/// Invokes every signed instruction in order with the `authority` seeds.
///
/// The CPI `AccountMeta`s are copied from the signed metas, never from the
/// outer account flags (see [`validate_signed_accounts`]).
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

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(pubkey: Pubkey, is_signer: bool, is_writable: bool) -> CpiAccountMeta {
        CpiAccountMeta { pubkey, is_signer, is_writable }
    }

    /// Full truth table of `grants` for a non-authority account: the outer
    /// flags must be a superset of the signed ones.
    #[test]
    fn outer_flags_must_cover_signed_flags() {
        let authority = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        for m_s in [false, true] {
            for m_w in [false, true] {
                for o_s in [false, true] {
                    for o_w in [false, true] {
                        let expect = (!m_s || o_s) && (!m_w || o_w);
                        assert_eq!(grants(&meta(other, m_s, m_w), o_s, o_w, &authority), expect, "meta s={m_s} w={m_w}, outer s={o_s} w={o_w}");
                    }
                }
            }
        }
    }

    /// The authority PDA is never accepted as an outer signer, whatever the
    /// signed meta says; as a non-signer it follows the writable rule.
    #[test]
    fn authority_never_outer_signer() {
        let authority = Pubkey::new_unique();
        for m_s in [false, true] {
            for m_w in [false, true] {
                for o_w in [false, true] {
                    assert!(!grants(&meta(authority, m_s, m_w), true, o_w, &authority));
                    assert_eq!(grants(&meta(authority, m_s, m_w), false, o_w, &authority), !m_w || o_w);
                }
            }
        }
    }
}
