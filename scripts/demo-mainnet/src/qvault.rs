//! Client-side encodings of the qvault program (docs/SPEC-qvault-solana-v1.md §2,
//! docs/solana-program.md §2–§4). Re-derived from the spec, like the LiteSVM
//! harness in `tests/src/lib.rs`; nothing is imported from the program crate.

use borsh::BorshSerialize;
use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");
pub const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
pub const ALG_SLH_DSA_SHA2_128S: u16 = 0x0201;
pub const TAG_EXECUTE: u8 = 1;
/// Signature bytes per `write_buffer` transaction.
///
/// The program accepts any chunk size (offset ≤ len, end ≤ SIG_LEN). The LiteSVM
/// tests use 982 B (8 transactions) because they send no ComputeBudget
/// instructions. On mainnet every transaction also carries SetComputeUnitLimit
/// and SetComputeUnitPrice, which add 52 bytes (the ComputeBudget program key
/// plus two instructions), so 982 B makes a 1,254-byte transaction, over the
/// 1,232-byte limit. 950 B fits with margin: 9 transactions of ≤ 1,222 bytes.
pub const WRITE_CHUNK: usize = 950;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Anchor instruction discriminator `sha256("global:<name>")[..8]`.
fn disc(name: &str) -> Vec<u8> {
    sha256(&[format!("global:{name}").as_bytes()])[..8].to_vec()
}

pub fn state_pda(program: &Pubkey, pk: &[u8; 32]) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault", &sha256(&[pk])], program).0
}

pub fn authority_pda(program: &Pubkey, state: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault-auth", state.as_ref()], program).0
}

pub fn buffer_pda(program: &Pubkey, state: &Pubkey, writer: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault-sig", state.as_ref(), writer.as_ref()], program).0
}

/// SPEC §2: `(Pubkey, is_signer, is_writable)`.
#[derive(BorshSerialize, Clone, Debug)]
pub struct CpiAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

/// SPEC §2: `CpiInstruction { program_id, accounts, data }`.
#[derive(BorshSerialize, Clone, Debug)]
pub struct CpiInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<CpiAccountMeta>,
    pub data: Vec<u8>,
}

impl CpiInstruction {
    pub fn from_ix(ix: &Instruction) -> Self {
        Self {
            program_id: ix.program_id.to_bytes(),
            accounts: ix
                .accounts
                .iter()
                .map(|m| CpiAccountMeta { pubkey: m.pubkey.to_bytes(), is_signer: m.is_signer, is_writable: m.is_writable })
                .collect(),
            data: ix.data.clone(),
        }
    }
}

/// SPEC §2: `SHA-256("QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ 1 ‖ nonce LE ‖ deadline LE ‖ SHA-256(borsh(ixs)))`.
pub fn execute_digest(program: &Pubkey, state: &Pubkey, nonce: u64, deadline: i64, ixs: &[CpiInstruction]) -> [u8; 32] {
    let action_hash = sha256(&[&borsh::to_vec(&ixs.to_vec()).unwrap()]);
    sha256(&[
        b"QVAULT-SOLANA-V1",
        program.as_ref(),
        state.as_ref(),
        &[TAG_EXECUTE],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        &action_hash,
    ])
}

pub fn ix_init_vault(program: &Pubkey, payer: &Pubkey, pk: &[u8; 32]) -> Instruction {
    let mut data = disc("init_vault");
    data.extend_from_slice(&ALG_SLH_DSA_SHA2_128S.to_le_bytes());
    data.extend_from_slice(pk);
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(state_pda(program, pk), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data,
    }
}

pub fn ix_open_buffer(program: &Pubkey, state: &Pubkey, writer: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*writer, true),
            AccountMeta::new_readonly(*state, false),
            AccountMeta::new(buffer_pda(program, state, writer), false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
        ],
        data: disc("open_buffer"),
    }
}

pub fn ix_write_buffer(program: &Pubkey, writer: &Pubkey, buffer: &Pubkey, offset: u16, chunk: &[u8]) -> Instruction {
    let mut data = disc("write_buffer");
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    data.extend_from_slice(chunk);
    Instruction {
        program_id: *program,
        accounts: vec![AccountMeta::new_readonly(*writer, true), AccountMeta::new(*buffer, false)],
        data,
    }
}

pub fn ix_close_buffer(program: &Pubkey, writer: &Pubkey, buffer: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![AccountMeta::new(*writer, true), AccountMeta::new(*buffer, false)],
        data: disc("close_buffer"),
    }
}

/// `execute(deadline, ixs)`; remaining accounts `[program, metas…]` per instruction.
pub fn ix_execute(program: &Pubkey, state: &Pubkey, buffer: &Pubkey, deadline: i64, ixs: &[CpiInstruction]) -> Instruction {
    let authority = authority_pda(program, state);
    let mut data = disc("execute");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(&borsh::to_vec(&ixs.to_vec()).unwrap());
    let mut accounts = vec![
        AccountMeta::new(*state, false),
        AccountMeta::new_readonly(authority, false),
        AccountMeta::new_readonly(*buffer, false),
    ];
    for ix in ixs {
        accounts.push(AccountMeta::new_readonly(Pubkey::new_from_array(ix.program_id), false));
        for m in &ix.accounts {
            let key = Pubkey::new_from_array(m.pubkey);
            let signer = m.is_signer && key != authority;
            accounts.push(AccountMeta { pubkey: key, is_signer: signer, is_writable: m.is_writable });
        }
    }
    Instruction { program_id: *program, accounts, data }
}

/// System `Transfer { lamports }`.
pub fn system_transfer(from: &Pubkey, to: &Pubkey, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

pub fn cu_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

pub fn cu_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3u8];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

/// Decoded `VaultState` (8-byte discriminator, then Borsh).
pub struct VaultView {
    pub algorithm: u16,
    pub pk: [u8; 32],
    pub nonce: u64,
}

pub fn parse_vault(d: &[u8]) -> Option<VaultView> {
    if d.len() < 53 || d[..8] != sha256(&[b"account:VaultState"])[..8] {
        return None;
    }
    Some(VaultView {
        algorithm: u16::from_le_bytes([d[9], d[10]]),
        pk: d[11..43].try_into().ok()?,
        nonce: u64::from_le_bytes(d[43..51].try_into().ok()?),
    })
}
