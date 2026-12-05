//! The buffered Execute payload (docs/EXEC-FROM-BUFFER.md §3, §4).
//!
//! `execute_from_buffer` reads the signed action from an [`ActionBuffer`]
//! instead of from its instruction data. The bytes are the same encoding as
//! the inline `execute` argument, `borsh(Vec<CpiInstruction>)`:
//!
//! ```text
//! u32 LE n_ix
//! n_ix × ( program_id [32] ‖ u32 LE n_acc ‖ n_acc × ( pubkey [32] ‖ is_signer u8 ‖ is_writable u8 )
//!          ‖ u32 LE data_len ‖ data [data_len] )
//! ```
//!
//! The payload is parsed in place (zero-copy) instead of being deserialized
//! into `Vec<CpiInstruction>`: the program heap is a fixed 32 KiB bump
//! allocator that never frees, and a Jupiter-sized payload deserialized,
//! re-serialized and cloned per CPI would use most of it.
//!
//! The parser is strict, so the signed bytes have exactly one meaning:
//! booleans must be 0 or 1 (as Borsh requires), every length is bounds
//! checked, and the payload must be consumed exactly (no trailing bytes).
//! A canonical payload therefore hashes to the same `SHA-256(borsh(ixs))`
//! that Borsh would produce for the decoded instructions.
//!
//! [`ActionBuffer`]: crate::state::ActionBuffer

use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke_signed;

use crate::dispatch::grants_flags;
use crate::errors::QVaultError;

/// Encoded size of one account meta: `pubkey [32] ‖ is_signer u8 ‖ is_writable u8`.
pub const META_LEN: usize = 34;

/// One signed instruction, borrowed from the payload bytes.
pub struct IxRef<'a> {
    pub program_id: &'a [u8],
    /// `n_acc × META_LEN` bytes; every flag byte is 0 or 1.
    pub metas: &'a [u8],
    pub data: &'a [u8],
}

impl IxRef<'_> {
    pub fn n_accounts(&self) -> usize {
        self.metas.len() / META_LEN
    }
}

fn take<'a>(p: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8]> {
    let end = pos.checked_add(n).ok_or(QVaultError::ActionPayloadMalformed)?;
    let out = p.get(*pos..end).ok_or(QVaultError::ActionPayloadMalformed)?;
    *pos = end;
    Ok(out)
}

/// Reads a Borsh `u32` length/count.
pub fn read_u32(p: &[u8], pos: &mut usize) -> Result<u32> {
    let b = take(p, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Reads one `CpiInstruction` at `pos` and advances `pos` past it.
pub fn read_ix<'a>(p: &'a [u8], pos: &mut usize) -> Result<IxRef<'a>> {
    let program_id = take(p, pos, 32)?;
    let n_acc = read_u32(p, pos)? as usize;
    let metas_len = n_acc.checked_mul(META_LEN).ok_or(QVaultError::ActionPayloadMalformed)?;
    let metas = take(p, pos, metas_len)?;
    for m in metas.chunks_exact(META_LEN) {
        // Borsh `bool` is exactly 0 or 1; anything else is not a canonical encoding.
        require!(m[32] <= 1 && m[33] <= 1, QVaultError::ActionPayloadMalformed);
    }
    let data_len = read_u32(p, pos)? as usize;
    let data = take(p, pos, data_len)?;
    Ok(IxRef { program_id, metas, data })
}

/// Checks the payload's structure and every signed instruction against
/// `remaining`, before anything runs. Same rules as the inline path
/// ([`crate::dispatch::validate_signed_accounts`]):
/// - the payload is canonical Borsh and consumed exactly (`ActionPayloadMalformed`);
/// - no CPI into qvault (`SelfCpiForbidden`);
/// - each group starts with the signed program (`ProgramMismatch`);
/// - each account has the signed pubkey at the signed position (`AccountMismatch`);
/// - the outer flags grant at least the signed ones, and `authority` is never
///   an outer signer (`AccountFlagsMismatch`);
/// - all of `remaining` is consumed (`MissingAccounts` / `ExtraAccounts`).
pub fn validate(payload: &[u8], remaining: &[AccountInfo], authority: &Pubkey) -> Result<()> {
    let mut pos = 0usize;
    let n_ix = read_u32(payload, &mut pos)?;
    let mut cursor = 0usize;
    for _ in 0..n_ix {
        let ix = read_ix(payload, &mut pos)?;
        require!(ix.program_id != crate::ID.as_ref(), QVaultError::SelfCpiForbidden);
        let group_len = ix.n_accounts().checked_add(1).ok_or(QVaultError::MissingAccounts)?;
        let end = cursor.checked_add(group_len).ok_or(QVaultError::MissingAccounts)?;
        let group = remaining.get(cursor..end).ok_or(QVaultError::MissingAccounts)?;
        cursor = end;
        let (program_info, account_infos) = group.split_first().ok_or(QVaultError::MissingAccounts)?;
        require!(program_info.key.as_ref() == ix.program_id, QVaultError::ProgramMismatch);
        for (m, info) in ix.metas.chunks_exact(META_LEN).zip(account_infos) {
            require!(info.key.as_ref() == &m[..32], QVaultError::AccountMismatch);
            require!(
                grants_flags(info.key, m[32] == 1, m[33] == 1, info.is_signer, info.is_writable, authority),
                QVaultError::AccountFlagsMismatch
            );
        }
    }
    require!(pos == payload.len(), QVaultError::ActionPayloadMalformed);
    require!(cursor == remaining.len(), QVaultError::ExtraAccounts);
    Ok(())
}

/// Invokes every instruction of the payload in order with the `authority` seeds.
///
/// `buffer` is the action buffer account and `range` the payload's byte range
/// in its data. The buffer is re-borrowed for each instruction and the borrow
/// is dropped before the CPI, so no Rust borrow of program data is held while
/// another program runs. The CPI is built from the signed metas only, never
/// from the outer account flags.
///
/// One `Instruction` is reused across CPIs (its vectors keep their capacity),
/// so the heap cost is one instruction's worth plus the copy that
/// `invoke_signed` makes per CPI.
///
/// Must only be called after [`validate`] succeeded on the same bytes and
/// accounts.
pub fn invoke_signed_from_buffer<'info>(
    buffer: &AccountInfo<'info>,
    range: core::ops::Range<usize>,
    remaining: &[AccountInfo<'info>],
    authority_seeds: &[&[u8]],
) -> Result<()> {
    let mut ix = Instruction { program_id: Pubkey::default(), accounts: Vec::new(), data: Vec::new() };
    let n_ix = {
        let d = buffer.try_borrow_data()?;
        let p = d.get(range.clone()).ok_or(QVaultError::ActionBufferModified)?;
        read_u32(p, &mut 0)?
    };
    let mut pos = 4usize;
    let mut cursor = 0usize;
    for _ in 0..n_ix {
        {
            let d = buffer.try_borrow_data()?;
            let p = d.get(range.clone()).ok_or(QVaultError::ActionBufferModified)?;
            let r = read_ix(p, &mut pos)?;
            ix.program_id = Pubkey::try_from(r.program_id).map_err(|_| QVaultError::ActionPayloadMalformed)?;
            ix.accounts.clear();
            for m in r.metas.chunks_exact(META_LEN) {
                let pubkey = Pubkey::try_from(&m[..32]).map_err(|_| QVaultError::ActionPayloadMalformed)?;
                ix.accounts.push(AccountMeta { pubkey, is_signer: m[32] == 1, is_writable: m[33] == 1 });
            }
            ix.data.clear();
            ix.data.extend_from_slice(r.data);
        } // buffer borrow released before the CPI
        let end = cursor + 1 + ix.accounts.len();
        let group = remaining.get(cursor..end).ok_or(QVaultError::MissingAccounts)?;
        cursor = end;
        invoke_signed(&ix, group, &[authority_seeds])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::action::{CpiAccountMeta, CpiInstruction};

    fn sample() -> Vec<CpiInstruction> {
        vec![
            CpiInstruction {
                program_id: Pubkey::new_from_array([1u8; 32]),
                accounts: vec![
                    CpiAccountMeta { pubkey: Pubkey::new_from_array([2u8; 32]), is_signer: true, is_writable: true },
                    CpiAccountMeta { pubkey: Pubkey::new_from_array([3u8; 32]), is_signer: false, is_writable: false },
                ],
                data: vec![9, 8, 7],
            },
            CpiInstruction { program_id: Pubkey::new_from_array([4u8; 32]), accounts: vec![], data: vec![] },
        ]
    }

    /// Walks a payload with the zero-copy reader and returns what it saw.
    fn walk(p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<(Vec<u8>, bool, bool)>, Vec<u8>)>> {
        let mut pos = 0;
        let n = read_u32(p, &mut pos)?;
        let mut out = Vec::new();
        for _ in 0..n {
            let ix = read_ix(p, &mut pos)?;
            let metas = ix.metas.chunks_exact(META_LEN).map(|m| (m[..32].to_vec(), m[32] == 1, m[33] == 1)).collect();
            out.push((ix.program_id.to_vec(), metas, ix.data.to_vec()));
        }
        require!(pos == p.len(), QVaultError::ActionPayloadMalformed);
        Ok(out)
    }

    /// The zero-copy reader decodes exactly what Borsh encoded.
    #[test]
    fn reader_matches_borsh() {
        let ixs = sample();
        let enc = borsh::to_vec(&ixs).unwrap();
        let seen = walk(&enc).unwrap();
        assert_eq!(seen.len(), 2);
        for (ix, (pid, metas, data)) in ixs.iter().zip(&seen) {
            assert_eq!(ix.program_id.as_ref(), &pid[..]);
            assert_eq!(&ix.data, data);
            assert_eq!(ix.accounts.len(), metas.len());
            for (a, (k, s, w)) in ix.accounts.iter().zip(metas) {
                assert_eq!((a.pubkey.as_ref(), a.is_signer, a.is_writable), (&k[..], *s, *w));
            }
        }
        // Empty vector: the minimum payload.
        assert!(walk(&borsh::to_vec(&Vec::<CpiInstruction>::new()).unwrap()).unwrap().is_empty());
    }

    /// Non-canonical or truncated encodings are refused.
    #[test]
    fn reader_rejects_non_canonical() {
        let enc = borsh::to_vec(&sample()).unwrap();
        // Trailing byte.
        let mut t = enc.clone();
        t.push(0);
        assert!(walk(&t).is_err());
        // Every truncation.
        for cut in 0..enc.len() {
            assert!(walk(&enc[..cut]).is_err(), "truncated at {cut}");
        }
        // A bool byte of 2 (is_signer of the first meta: 4 + 32 + 4 + 32).
        let mut b = enc.clone();
        b[4 + 32 + 4 + 32] = 2;
        assert!(walk(&b).is_err());
        // Borsh itself refuses the same byte, so canonical == Borsh-decodable.
        assert!(borsh::from_slice::<Vec<CpiInstruction>>(&b).is_err());
        // An absurd account count does not overflow.
        let mut big = 1u32.to_le_bytes().to_vec();
        big.extend_from_slice(&[0u8; 32]);
        big.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(walk(&big).is_err());
    }
}
