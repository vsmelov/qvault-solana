//! The signed Execute payload (SPEC-qvault-solana-v1 §2, Signed message).
//!
//! SPEC: `CpiInstruction { program_id: Pubkey, accounts: Vec<(Pubkey,
//! is_signer: bool, is_writable: bool)>, data: Vec<u8> }`.
//!
//! The account tuple is a named struct here (`CpiAccountMeta`) so it shows
//! up readably in the IDL. Borsh encodes a struct as its fields in order,
//! exactly like the tuple `(Pubkey, bool, bool)`: 32 + 1 + 1 bytes. So the
//! encoding, and therefore the signed `action_hash`, is identical (checked
//! by the unit tests below).

use anchor_lang::prelude::*;

/// One account of a signed CPI, in the order the callee expects.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CpiAccountMeta {
    /// Account address.
    pub pubkey: Pubkey,
    /// Whether the callee sees it as a signer. For the vault `authority`
    /// PDA this is granted by `invoke_signed`; any other signer must have
    /// signed the outer transaction.
    pub is_signer: bool,
    /// Whether the callee sees it as writable.
    pub is_writable: bool,
}

/// One signed cross-program instruction.
#[derive(AnchorSerialize, AnchorDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CpiInstruction {
    /// Callee program. Must not be the qvault program itself.
    pub program_id: Pubkey,
    /// Callee accounts, in order.
    pub accounts: Vec<CpiAccountMeta>,
    /// Callee instruction data.
    pub data: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The named struct encodes exactly like the SPEC's `(Pubkey, bool, bool)` tuple.
    #[test]
    fn meta_struct_encodes_like_spec_tuple() {
        let key = Pubkey::new_from_array([7u8; 32]);
        let as_struct = borsh::to_vec(&CpiAccountMeta { pubkey: key, is_signer: true, is_writable: false }).unwrap();
        let as_tuple = borsh::to_vec(&(key, true, false)).unwrap();
        assert_eq!(as_struct, as_tuple);
        assert_eq!(as_struct.len(), 34);
    }

    /// `Vec<CpiInstruction>` = u32 LE count, then per instruction:
    /// `program_id ‖ u32 LE n ‖ metas ‖ u32 LE len ‖ data`.
    #[test]
    fn instruction_vec_layout() {
        let ix = CpiInstruction {
            program_id: Pubkey::new_from_array([1u8; 32]),
            accounts: vec![CpiAccountMeta {
                pubkey: Pubkey::new_from_array([2u8; 32]),
                is_signer: false,
                is_writable: true,
            }],
            data: vec![0xaa, 0xbb],
        };
        let enc = borsh::to_vec(&vec![ix]).unwrap();
        let mut expected = 1u32.to_le_bytes().to_vec();
        expected.extend_from_slice(&[1u8; 32]);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[2u8; 32]);
        expected.extend_from_slice(&[0, 1]);
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(enc, expected);
    }
}
