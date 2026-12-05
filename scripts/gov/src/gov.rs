//! Client-side encodings of the governance instructions (docs/SPEC-qvault-solana-v1.md §6).
//! Re-derived from the spec, like the LiteSVM harness (`tests/src/gov.rs`);
//! nothing is imported from the program crate.

use sha2::{Digest, Sha256};
use solana_instruction::{AccountMeta, Instruction};
use solana_pubkey::Pubkey;

pub const SYSTEM_PROGRAM_ID: Pubkey = Pubkey::from_str_const("11111111111111111111111111111111");
pub const COMPUTE_BUDGET_ID: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
pub const LOADER_ID: Pubkey = Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
pub const SLOT_HASHES_ID: Pubkey = Pubkey::from_str_const("SysvarS1otHashes111111111111111111111111111");
pub const RENT_ID: Pubkey = Pubkey::from_str_const("SysvarRent111111111111111111111111111111111");
pub const CLOCK_ID: Pubkey = Pubkey::from_str_const("SysvarC1ock11111111111111111111111111111111");
pub const ALG_SLH_DSA_SHA2_128S: u16 = 0x0201;

/// Digest tags (SPEC §6.3).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum GovKind {
    Upgrade = 1,
    Rotate = 2,
    Close = 3,
    Cancel = 4,
    Init = 5,
    Verify = 6,
}

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn disc(name: &str) -> Vec<u8> {
    sha256(&[format!("global:{name}").as_bytes()])[..8].to_vec()
}

pub fn gov_pda(program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault-gov"], program).0
}
pub fn gov_authority_pda(program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault-gov-auth"], program).0
}
pub fn programdata_pda(program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[program.as_ref()], &LOADER_ID).0
}
pub fn gov_buffer_pda(program: &Pubkey, writer: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"qvault-sig", gov_pda(program).as_ref(), writer.as_ref()], program).0
}

/// `SHA-256("QVAULT-SOL-GOV-v1" ‖ program_id ‖ cluster_id ‖ gov ‖ kind ‖ nonce LE ‖ deadline LE ‖ action_hash)`.
pub fn gov_digest(program: &Pubkey, cluster: &[u8; 32], kind: u8, nonce: u64, deadline: i64, action: &[u8; 32]) -> [u8; 32] {
    sha256(&[
        b"QVAULT-SOL-GOV-v1",
        program.as_ref(),
        cluster,
        gov_pda(program).as_ref(),
        &[kind],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        action,
    ])
}
pub fn upgrade_action_hash(buffer: &Pubkey, sha: &[u8; 32], spill: &Pubkey) -> [u8; 32] {
    sha256(&[buffer.as_ref(), sha, spill.as_ref()])
}
pub fn rotate_action_hash(new_pk: &[u8; 32]) -> [u8; 32] {
    sha256(&[&ALG_SLH_DSA_SHA2_128S.to_le_bytes(), new_pk])
}
pub fn init_action_hash(pk: &[u8; 32], authority: &Pubkey) -> [u8; 32] {
    sha256(&[&ALG_SLH_DSA_SHA2_128S.to_le_bytes(), pk, authority.as_ref()])
}

/// Decoded `GovState` (offsets documented in `programs/qvault/src/gov/state.rs`).
pub struct GovView {
    pub pk: [u8; 32],
    pub nonce: u64,
    pub cluster_id: [u8; 32],
    pub pending_kind: u8,
    pub eta: i64,
    pub proposal_digest: [u8; 32],
    pub buffer: [u8; 32],
    pub buffer_sha256: [u8; 32],
    pub spill: [u8; 32],
    pub new_pk: [u8; 32],
}

impl GovView {
    pub fn parse(d: &[u8]) -> Result<Self, String> {
        if d.len() != 256 || d[..8] != sha256(&[b"account:GovState"])[..8] {
            return Err("not a GovState account".into());
        }
        let a32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
        Ok(Self {
            pk: a32(11),
            nonce: u64::from_le_bytes(d[43..51].try_into().unwrap()),
            cluster_id: a32(51),
            pending_kind: d[85],
            eta: i64::from_le_bytes(d[86..94].try_into().unwrap()),
            proposal_digest: a32(94),
            buffer: a32(126),
            buffer_sha256: a32(158),
            spill: a32(190),
            new_pk: a32(224),
        })
    }
}

/// `ProgramData.upgrade_authority_address`.
pub fn programdata_authority(d: &[u8]) -> Option<Pubkey> {
    (d.len() >= 45 && d[0..4] == 3u32.to_le_bytes() && d[12] == 1).then(|| Pubkey::new_from_array(d[13..45].try_into().unwrap()))
}

/// A loader Buffer's authority.
pub fn buffer_authority(d: &[u8]) -> Option<Pubkey> {
    (d.len() > 37 && d[0..4] == 1u32.to_le_bytes() && d[4] == 1).then(|| Pubkey::new_from_array(d[5..37].try_into().unwrap()))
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

fn ro(k: &Pubkey) -> AccountMeta {
    AccountMeta::new_readonly(*k, false)
}
fn rw(k: &Pubkey) -> AccountMeta {
    AccountMeta::new(*k, false)
}

pub fn ix_gov_open_buffer(program: &Pubkey, writer: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![AccountMeta::new(*writer, true), ro(&gov_pda(program)), rw(&gov_buffer_pda(program, writer)), ro(&SYSTEM_PROGRAM_ID)],
        data: disc("gov_open_buffer"),
    }
}

/// `write_buffer` and `close_buffer` are the vault's own instructions, reused unchanged.
pub fn ix_write_buffer(program: &Pubkey, writer: &Pubkey, buffer: &Pubkey, offset: u16, chunk: &[u8]) -> Instruction {
    let mut data = disc("write_buffer");
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
    data.extend_from_slice(chunk);
    Instruction { program_id: *program, accounts: vec![AccountMeta::new_readonly(*writer, true), rw(buffer)], data }
}

pub fn ix_close_buffer(program: &Pubkey, writer: &Pubkey, buffer: &Pubkey) -> Instruction {
    Instruction { program_id: *program, accounts: vec![AccountMeta::new(*writer, true), rw(buffer)], data: disc("close_buffer") }
}

pub fn ix_gov_init(program: &Pubkey, authority: &Pubkey, sig_buffer: &Pubkey, deadline: i64, pk: &[u8; 32]) -> Instruction {
    let mut data = disc("gov_init");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(&ALG_SLH_DSA_SHA2_128S.to_le_bytes());
    data.extend_from_slice(pk);
    Instruction {
        program_id: *program,
        accounts: vec![
            AccountMeta::new(*authority, true),
            rw(&gov_pda(program)),
            ro(&programdata_pda(program)),
            ro(sig_buffer),
            ro(&SLOT_HASHES_ID),
            ro(&SYSTEM_PROGRAM_ID),
        ],
        data,
    }
}

pub fn ix_gov_propose_upgrade(program: &Pubkey, sig_buffer: &Pubkey, upgrade_buffer: &Pubkey, deadline: i64, sha: &[u8; 32], spill: &Pubkey) -> Instruction {
    let mut data = disc("gov_propose_upgrade");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(sha);
    data.extend_from_slice(spill.as_ref());
    Instruction {
        program_id: *program,
        accounts: vec![rw(&gov_pda(program)), ro(&gov_authority_pda(program)), ro(&programdata_pda(program)), ro(upgrade_buffer), ro(sig_buffer)],
        data,
    }
}

pub fn ix_gov_execute_upgrade(program: &Pubkey, upgrade_buffer: &Pubkey, spill: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            rw(&gov_pda(program)),
            ro(&gov_authority_pda(program)),
            rw(&programdata_pda(program)),
            rw(program),
            rw(upgrade_buffer),
            rw(spill),
            ro(&RENT_ID),
            ro(&CLOCK_ID),
            ro(&LOADER_ID),
        ],
        data: disc("gov_execute_upgrade"),
    }
}

/// `gov_cancel`. For a pending upgrade pass `Some((buffer, spill))`: the
/// program closes the buffer and returns its rent to `spill`. `None` is
/// encoded as the program id (Anchor optional accounts).
pub fn ix_gov_cancel(program: &Pubkey, sig_buffer: &Pubkey, deadline: i64, upgrade: Option<(Pubkey, Pubkey)>) -> Instruction {
    let mut data = disc("gov_cancel");
    data.extend_from_slice(&deadline.to_le_bytes());
    let (b, s, l) = match upgrade {
        Some((b, s)) => (rw(&b), rw(&s), ro(&LOADER_ID)),
        None => (ro(program), ro(program), ro(program)),
    };
    Instruction { program_id: *program, accounts: vec![rw(&gov_pda(program)), ro(sig_buffer), ro(&gov_authority_pda(program)), b, s, l], data }
}

pub fn ix_gov_propose_rotate(program: &Pubkey, sig_buffer: &Pubkey, deadline: i64, new_pk: &[u8; 32]) -> Instruction {
    let mut data = disc("gov_propose_rotate");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(&ALG_SLH_DSA_SHA2_128S.to_le_bytes());
    data.extend_from_slice(new_pk);
    Instruction { program_id: *program, accounts: vec![rw(&gov_pda(program)), ro(sig_buffer)], data }
}

pub fn ix_gov_execute_rotate(program: &Pubkey) -> Instruction {
    Instruction { program_id: *program, accounts: vec![rw(&gov_pda(program))], data: disc("gov_execute_rotate") }
}

pub fn ix_gov_propose_close(program: &Pubkey, sig_buffer: &Pubkey, deadline: i64, recipient: &Pubkey) -> Instruction {
    let mut data = disc("gov_propose_close");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(recipient.as_ref());
    Instruction {
        program_id: *program,
        accounts: vec![rw(&gov_pda(program)), ro(&gov_authority_pda(program)), ro(&programdata_pda(program)), ro(sig_buffer)],
        data,
    }
}

pub fn ix_gov_execute_close(program: &Pubkey, recipient: &Pubkey) -> Instruction {
    Instruction {
        program_id: *program,
        accounts: vec![
            rw(&gov_pda(program)),
            ro(&gov_authority_pda(program)),
            rw(&programdata_pda(program)),
            rw(program),
            rw(recipient),
            ro(&LOADER_ID),
        ],
        data: disc("gov_execute_close"),
    }
}

// ------------------------------------------------------ OtterSec verify PDA
// SPEC-qvault-solana-v1 §6.13.

/// The OtterSec verify program (same id as in `solana-verify` 0.6.1).
pub const OTTER_VERIFY_ID: Pubkey = Pubkey::from_str_const("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");
pub const OTTER_IX_INITIALIZE: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
pub const OTTER_IX_UPDATE: [u8; 8] = [219, 200, 88, 176, 158, 63, 253, 127];
pub const OTTER_IX_CLOSE: [u8; 8] = [98, 165, 201, 177, 108, 65, 206, 96];

/// The verify PDA OtterSec reads: `["otter_verify", gov_authority, program]`.
pub fn otter_build_params_pda(program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[b"otter_verify", gov_authority_pda(program).as_ref(), program.as_ref()], &OTTER_VERIFY_ID).0
}

pub fn verify_program_data_pda() -> Pubkey {
    Pubkey::find_program_address(&[OTTER_VERIFY_ID.as_ref()], &LOADER_ID).0
}

pub fn verify_action_hash(code_sha: &[u8; 32], data_sha: &[u8; 32]) -> [u8; 32] {
    sha256(&[OTTER_VERIFY_ID.as_ref(), code_sha, data_sha])
}

pub fn ix_gov_propose_verify(program: &Pubkey, sig_buffer: &Pubkey, deadline: i64, code_sha: &[u8; 32], data_sha: &[u8; 32]) -> Instruction {
    let mut data = disc("gov_propose_verify");
    data.extend_from_slice(&deadline.to_le_bytes());
    data.extend_from_slice(code_sha);
    data.extend_from_slice(data_sha);
    Instruction { program_id: *program, accounts: vec![rw(&gov_pda(program)), ro(&verify_program_data_pda()), ro(sig_buffer)], data }
}

pub fn ix_gov_execute_verify(program: &Pubkey, ix_data: &[u8]) -> Instruction {
    let mut data = disc("gov_execute_verify");
    data.extend_from_slice(&(ix_data.len() as u32).to_le_bytes());
    data.extend_from_slice(ix_data);
    Instruction {
        program_id: *program,
        accounts: vec![
            rw(&gov_pda(program)),
            rw(&gov_authority_pda(program)),
            rw(&otter_build_params_pda(program)),
            ro(program),
            ro(&OTTER_VERIFY_ID),
            ro(&verify_program_data_pda()),
            ro(&SYSTEM_PROGRAM_ID),
        ],
        data,
    }
}

/// Reads the compact-u16 length used by the wire format of transactions.
fn short_vec(b: &[u8], i: &mut usize) -> Result<usize, String> {
    let mut len = 0usize;
    for shift in [0, 7, 14] {
        let x = *b.get(*i).ok_or("truncated transaction")? as usize;
        *i += 1;
        len |= (x & 0x7f) << shift;
        if x & 0x80 == 0 {
            return Ok(len);
        }
    }
    Err("bad compact-u16".into())
}

/// The instruction `solana-verify export-pda-tx --encoding base58` built for
/// `--uploader <gov_authority>`: decodes the legacy transaction, finds the one
/// instruction to the verify program, and checks that its accounts are exactly
/// `[verify PDA (w), gov_authority (signer), program, (System program)]`.
/// Returns the instruction data (discriminator ‖ borsh `InputParams`).
pub fn otter_ix_from_pda_tx(tx_b58: &str, program: &Pubkey) -> Result<Vec<u8>, String> {
    let b = bs58::decode(tx_b58.trim()).into_vec().map_err(|e| format!("--pda-tx is not base58: {e}"))?;
    let mut i = 0;
    let nsig = short_vec(&b, &mut i)?;
    i += 64 * nsig;
    let header = b.get(i..i + 3).ok_or("truncated transaction")?;
    if header[0] & 0x80 != 0 {
        return Err("versioned transaction; export-pda-tx builds a legacy one".into());
    }
    i += 3;
    let nkeys = short_vec(&b, &mut i)?;
    let mut keys = Vec::with_capacity(nkeys);
    for _ in 0..nkeys {
        keys.push(Pubkey::new_from_array(b.get(i..i + 32).ok_or("truncated transaction")?.try_into().unwrap()));
        i += 32;
    }
    i += 32; // recent blockhash
    let nix = short_vec(&b, &mut i)?;
    let mut found = None;
    for _ in 0..nix {
        let pid = *keys.get(*b.get(i).ok_or("truncated transaction")? as usize).ok_or("bad program index")?;
        i += 1;
        let na = short_vec(&b, &mut i)?;
        let accs: Vec<Pubkey> = (0..na).map(|k| b.get(i + k).and_then(|x| keys.get(*x as usize)).copied().ok_or("bad account index")).collect::<Result<_, _>>()?;
        i += na;
        let nd = short_vec(&b, &mut i)?;
        let data = b.get(i..i + nd).ok_or("truncated transaction")?.to_vec();
        i += nd;
        if pid == OTTER_VERIFY_ID {
            if found.is_some() {
                return Err("more than one verify instruction".into());
            }
            found = Some((accs, data));
        }
    }
    let (accs, data) = found.ok_or("no instruction to the OtterSec verify program in --pda-tx")?;
    let auth = gov_authority_pda(program);
    let disc: [u8; 8] = data.get(..8).ok_or("verify instruction data too short")?.try_into().unwrap();
    let mut want = vec![otter_build_params_pda(program), auth, *program];
    match disc {
        OTTER_IX_INITIALIZE | OTTER_IX_UPDATE => want.push(SYSTEM_PROGRAM_ID),
        OTTER_IX_CLOSE => {}
        _ => return Err("not initialize/update/close of the verify program".into()),
    }
    if accs != want {
        return Err(format!("--pda-tx accounts {accs:?} are not [verify PDA, {auth} (gov authority), {program}, …]; run export-pda-tx with --uploader {auth}"));
    }
    Ok(data)
}
