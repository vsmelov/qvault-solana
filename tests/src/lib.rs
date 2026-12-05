//! LiteSVM test harness for the qvault program (SPEC-qvault-solana-v1 §2, Tests).
//!
//! Everything the program computes is recomputed here *from the spec*, not
//! imported from the program crate:
//! - Anchor instruction discriminators `sha256("global:<name>")[..8]`;
//! - PDAs `["qvault", sha256(pk)]`, `["qvault-auth", state]`,
//!   `["qvault-sig", state, writer]`;
//! - the signed digest (SPEC §2, Signed message) and the Borsh encoding of
//!   `Vec<CpiInstruction>`.
//!
//! Signatures are real FIPS 205 SLH-DSA-SHA2-128s signatures from RustCrypto
//! `slh-dsa` (pure mode, empty context, deterministic), over the 32-byte
//! digest. With the `mock-verify` feature the harness instead produces the
//! mock scheme of the program's `mock-verify` build.

use std::path::PathBuf;

use borsh::BorshSerialize;
use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm::LiteSVM;
use sha2::{Digest, Sha256};
use slh_dsa::{Sha2_128s, SigningKey};
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

// ---------------------------------------------------------------- constants

/// Program id (matches `declare_id!` and Anchor.toml).
pub const PROGRAM_ID: Address = Address::from_str_const("7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL");
pub const SYSTEM_PROGRAM_ID: Address = Address::from_str_const("11111111111111111111111111111111");
pub const COMPUTE_BUDGET_ID: Address = Address::from_str_const("ComputeBudget111111111111111111111111111111");
pub const TOKEN_PROGRAM_ID: Address = Address::from_str_const("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
pub const TOKEN_2022_PROGRAM_ID: Address = Address::from_str_const("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
pub const ATA_PROGRAM_ID: Address = Address::from_str_const("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

pub const ALG_SLH_DSA_SHA2_128S: u16 = 0x0201;
pub const SIG_LEN: usize = 7_856;
pub const TAG_EXECUTE: u8 = 1;
pub const TAG_ROTATE: u8 = 2;
/// docs/EXEC-FROM-BUFFER.md §3: Execute with the payload read from an action buffer.
pub const TAG_EXECUTE_FROM_BUFFER: u8 = 3;
/// `ActionBuffer` header after the discriminator: version, bump, 2 reserved, payload_len u32, written u32, writer.
pub const ACTION_HEADER: usize = 44;
pub const ACTION_PAYLOAD_OFFSET: usize = 8 + ACTION_HEADER;
/// 10,240 (one instruction's account growth limit) − 8 − 44.
pub const MAX_ACTION_PAYLOAD: usize = 10_188;
pub const ALT_PROGRAM_ID: Address = Address::from_str_const("AddressLookupTab1e1111111111111111111111111");
pub const MEMO_PROGRAM_ID: Address = Address::from_str_const("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
/// Max serialized transaction size (legacy / v0 packet).
pub const PACKET_DATA_SIZE: usize = 1232;
/// Bytes of signature per `write_buffer` transaction. Chosen so the
/// transaction stays within `PACKET_DATA_SIZE` (asserted in the tests).
pub const WRITE_CHUNK: usize = 982;
/// `Clock::unix_timestamp` the harness starts at.
pub const NOW: i64 = 1_800_000_000;
/// Base offset of Anchor custom errors (`#[error_code]`).
pub const ANCHOR_ERROR_OFFSET: u32 = 6000;

/// QVault error codes, in `errors.rs` declaration order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QErr {
    UnsupportedAlgorithm = 6000,
    Expired,
    BadSignature,
    BufferIncomplete,
    BufferOverflow,
    BufferGap,
    WrongWriter,
    BufferVaultMismatch,
    MissingAccounts,
    ExtraAccounts,
    ProgramMismatch,
    AccountMismatch,
    AccountFlagsMismatch,
    SelfCpiForbidden,
    NonceOverflow,
    UnsupportedVersion,
    // governance (SPEC §6), appended after the v1 codes
    NotUpgradeAuthority,
    AuthorityNotGovernance,
    BadProgramData,
    ClusterIdUnavailable,
    PendingExists,
    NoPending,
    WrongPendingKind,
    TimelockActive,
    BadUpgradeBuffer,
    BufferAuthorityMismatch,
    BufferHashMismatch,
    PendingAccountMismatch,
    VerifyCodeMismatch,
    VerifyInstructionMismatch,
    CancelAccountsMissing,
    SpillIsBuffer,
    // execute from buffer (docs/EXEC-FROM-BUFFER.md), appended after governance
    ActionLengthInvalid,
    ActionBufferIncomplete,
    ActionBufferOverflow,
    ActionBufferGap,
    ActionBufferVersion,
    ActionPayloadMalformed,
    ActionBufferModified,
}

/// Anchor framework error `ConstraintSeeds`.
pub const ANCHOR_CONSTRAINT_SEEDS: u32 = 2006;
/// Anchor framework error `ConstraintRaw` / custom constraint code is our own.
pub const ANCHOR_ACCOUNT_DISCRIMINATOR_MISMATCH: u32 = 3002;
/// Anchor framework error `AccountOwnedByWrongProgram`.
pub const ANCHOR_ACCOUNT_OWNED_BY_WRONG_PROGRAM: u32 = 3007;

// ------------------------------------------------------------------ hashing

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Anchor instruction discriminator: `sha256("global:<name>")[..8]`.
pub fn ix_discriminator(name: &str) -> [u8; 8] {
    let h = sha256(&[format!("global:{name}").as_bytes()]);
    h[..8].try_into().unwrap()
}

/// Anchor account discriminator: `sha256("account:<Name>")[..8]`.
pub fn account_discriminator(name: &str) -> [u8; 8] {
    let h = sha256(&[format!("account:{name}").as_bytes()]);
    h[..8].try_into().unwrap()
}

pub mod exec_buffer;
pub mod gov;

pub use exec_buffer::*;

// --------------------------------------------------------------------- PDAs

pub fn state_pda(initial_pk: &[u8; 32]) -> (Address, u8) {
    Address::find_program_address(&[b"qvault", &sha256(&[initial_pk])], &PROGRAM_ID)
}

pub fn authority_pda(state: &Address) -> (Address, u8) {
    Address::find_program_address(&[b"qvault-auth", state.as_ref()], &PROGRAM_ID)
}

pub fn buffer_pda(state: &Address, writer: &Address) -> (Address, u8) {
    Address::find_program_address(&[b"qvault-sig", state.as_ref(), writer.as_ref()], &PROGRAM_ID)
}

/// docs/EXEC-FROM-BUFFER.md §2: `["qvault-act", state, writer]`.
pub fn action_buffer_pda(state: &Address, writer: &Address) -> (Address, u8) {
    Address::find_program_address(&[b"qvault-act", state.as_ref(), writer.as_ref()], &PROGRAM_ID)
}

// ------------------------------------------------------- signed payload/digest

/// Test-side mirror of the program's `CpiAccountMeta` (SPEC: `(Pubkey,
/// is_signer, is_writable)`); `[u8; 32]` Borsh-encodes like `Pubkey`.
#[derive(BorshSerialize, Clone, Debug)]
pub struct CpiAccountMeta {
    pub pubkey: [u8; 32],
    pub is_signer: bool,
    pub is_writable: bool,
}

/// Test-side mirror of the program's `CpiInstruction`.
#[derive(BorshSerialize, Clone, Debug)]
pub struct CpiInstruction {
    pub program_id: [u8; 32],
    pub accounts: Vec<CpiAccountMeta>,
    pub data: Vec<u8>,
}

impl CpiInstruction {
    /// Converts a regular instruction into the signed form.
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

/// SPEC §2: `SHA-256("QVAULT-SOLANA-V1" ‖ program_id ‖ state ‖ tag ‖ nonce LE ‖ deadline LE ‖ action_hash)`.
pub fn digest(state: &Address, tag: u8, nonce: u64, deadline: i64, action_hash: &[u8; 32]) -> [u8; 32] {
    sha256(&[
        b"QVAULT-SOLANA-V1",
        PROGRAM_ID.as_ref(),
        state.as_ref(),
        &[tag],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        action_hash,
    ])
}

pub fn execute_digest(state: &Address, nonce: u64, deadline: i64, ixs: &[CpiInstruction]) -> [u8; 32] {
    let encoded = borsh::to_vec(&ixs.to_vec()).unwrap();
    digest(state, TAG_EXECUTE, nonce, deadline, &sha256(&[&encoded]))
}

/// The buffered payload: `borsh(Vec<CpiInstruction>)`, the same bytes as the inline `execute` argument.
pub fn payload_bytes(ixs: &[CpiInstruction]) -> Vec<u8> {
    borsh::to_vec(&ixs.to_vec()).unwrap()
}

/// docs/EXEC-FROM-BUFFER.md §3: tag 3, `action_hash = SHA-256(executor ‖ payload)`.
pub fn execute_from_buffer_digest(state: &Address, nonce: u64, deadline: i64, executor: &Address, payload: &[u8]) -> [u8; 32] {
    digest(state, TAG_EXECUTE_FROM_BUFFER, nonce, deadline, &sha256(&[executor.as_ref(), payload]))
}

pub fn rotate_digest(state: &Address, nonce: u64, deadline: i64, new_alg: u16, new_pk: &[u8; 32]) -> [u8; 32] {
    digest(state, TAG_ROTATE, nonce, deadline, &sha256(&[&new_alg.to_le_bytes(), new_pk]))
}

// ------------------------------------------------------------------ PQ keys

/// A test-only SLH-DSA-SHA2-128s key, derived deterministically from a label.
/// TEST ONLY: the seeds are public.
pub struct PqKey {
    sk: SigningKey<Sha2_128s>,
    pub pk: [u8; 32],
}

impl PqKey {
    pub fn from_label(label: &str) -> Self {
        let seed = sha256(&[b"qvault test-only key ", label.as_bytes()]);
        let more = sha256(&[b"qvault test-only key (2) ", label.as_bytes()]);
        // FIPS 205, Algorithm 18 slh_keygen_internal(SK.seed, SK.prf, PK.seed), n = 16.
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&seed[..16], &seed[16..], &more[..16]);
        let pk: [u8; 32] = sk.as_ref().to_bytes().as_slice().try_into().unwrap();
        Self { sk, pk }
    }

    /// Pure SLH-DSA (FIPS 205, Algorithm 22) over the 32-byte digest with an
    /// empty context, deterministic variant. Mock builds use the mock scheme.
    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        if cfg!(feature = "mock-verify") {
            let mut sig = vec![0u8; SIG_LEN];
            sig[..32].copy_from_slice(&sha256(&[b"QVAULT-MOCK-SIG", &self.pk, digest]));
            sig
        } else {
            let sig = self.sk.try_sign_with_context(digest, &[], None).expect("sign");
            let bytes = sig.to_vec();
            assert_eq!(bytes.len(), SIG_LEN);
            bytes
        }
    }
}

// ------------------------------------------------------------------ results

/// Extracts the custom error code of a failed transaction, if any.
pub fn custom_error(res: &Result<TransactionMetadata, FailedTransactionMetadata>) -> Option<u32> {
    use solana_transaction_error::TransactionError;
    match res {
        Err(f) => match &f.err {
            TransactionError::InstructionError(_, solana_instruction::error::InstructionError::Custom(c)) => Some(*c),
            _ => None,
        },
        Ok(_) => None,
    }
}

/// Asserts that `res` failed with custom error `code`, printing logs otherwise.
#[track_caller]
pub fn assert_custom_err(res: &Result<TransactionMetadata, FailedTransactionMetadata>, code: u32) {
    match res {
        Ok(m) => panic!("expected error {code}, got success. Logs:\n{}", m.logs.join("\n")),
        Err(f) => {
            assert_eq!(custom_error(res), Some(code), "unexpected error {:?}. Logs:\n{}", f.err, f.meta.logs.join("\n"));
        }
    }
}

#[track_caller]
pub fn assert_qerr(res: &Result<TransactionMetadata, FailedTransactionMetadata>, err: QErr) {
    assert_custom_err(res, err as u32)
}

/// Unwraps a successful transaction, printing the logs on failure.
#[track_caller]
pub fn ok(res: Result<TransactionMetadata, FailedTransactionMetadata>) -> TransactionMetadata {
    match res {
        Ok(m) => m,
        Err(f) => panic!("transaction failed: {:?}\nLogs:\n{}", f.err, f.meta.logs.join("\n")),
    }
}

/// CU consumed by the verifier, from the two `sol_log_compute_units` lines
/// that bracket it ("Program consumption: N units remaining"). The second
/// syscall's own 100 CU is subtracted.
pub fn verify_cu_from_logs(logs: &[String]) -> Option<u64> {
    let begin = logs.iter().position(|l| l.contains("qvault: verify begin"))?;
    let mut remaining = logs[begin..]
        .iter()
        .filter_map(|l| l.strip_prefix("Program consumption: "))
        .filter_map(|l| l.strip_suffix(" units remaining"))
        .filter_map(|n| n.trim().parse::<u64>().ok());
    let a = remaining.next()?;
    let b = remaining.next()?;
    Some(a - b - 100)
}

// ------------------------------------------------------------------ harness

pub struct Env {
    pub svm: LiteSVM,
    /// Fee payer / relayer. Has no rights over any vault.
    pub payer: Keypair,
}

/// Path of the program binary under test.
pub fn program_so() -> PathBuf {
    let name = if cfg!(feature = "mock-verify") { "qvault_mock.so" } else { "qvault.so" };
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy").join(name)
}

impl Env {
    pub fn new() -> Self {
        let mut svm = LiteSVM::new().with_transaction_history(0);
        svm.add_program_from_file(PROGRAM_ID, program_so())
            .unwrap_or_else(|e| panic!("load {}: {e:?} (build it first, see docs/solana-program.md)", program_so().display()));
        let mut clock: Clock = svm.get_sysvar();
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        Self { svm, payer }
    }

    pub fn set_time(&mut self, unix_timestamp: i64) {
        let mut clock: Clock = self.svm.get_sysvar();
        clock.unix_timestamp = unix_timestamp;
        self.svm.set_sysvar(&clock);
    }

    pub fn funded_keypair(&mut self, lamports: u64) -> Keypair {
        let kp = Keypair::new();
        self.svm.airdrop(&kp.pubkey(), lamports).unwrap();
        kp
    }

    pub fn lamports(&self, a: &Address) -> u64 {
        self.svm.get_account(a).map(|a| a.lamports).unwrap_or(0)
    }

    /// Builds, signs (payer first) and sends a transaction.
    pub fn send(&mut self, ixs: &[Instruction], extra_signers: &[&Keypair]) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        self.svm.expire_blockhash();
        let tx = self.build_tx(ixs, extra_signers);
        self.svm.send_transaction(tx)
    }

    pub fn build_tx(&self, ixs: &[Instruction], extra_signers: &[&Keypair]) -> Transaction {
        let mut signers: Vec<&Keypair> = vec![&self.payer];
        signers.extend_from_slice(extra_signers);
        let msg = Message::new(ixs, Some(&self.payer.pubkey()));
        Transaction::new(&signers, msg, self.svm.latest_blockhash())
    }

    // ------------------------------------------------------ qvault instructions

    pub fn ix_init_vault(&self, algorithm: u16, pk: &[u8; 32]) -> Instruction {
        let (state, _) = state_pda(pk);
        let mut data = ix_discriminator("init_vault").to_vec();
        data.extend_from_slice(&algorithm.to_le_bytes());
        data.extend_from_slice(pk);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(state, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data,
        }
    }

    pub fn init_vault(&mut self, pk: &[u8; 32]) -> Address {
        let ix = self.ix_init_vault(ALG_SLH_DSA_SHA2_128S, pk);
        ok(self.send(&[ix], &[]));
        state_pda(pk).0
    }

    pub fn ix_open_buffer(state: &Address, writer: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*writer, true),
                AccountMeta::new_readonly(*state, false),
                AccountMeta::new(buffer_pda(state, writer).0, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data: ix_discriminator("open_buffer").to_vec(),
        }
    }

    /// `write_buffer(offset, chunk)`: accounts `[writer (signer), sig_buffer (mut)]`.
    pub fn ix_write_buffer(writer: &Address, buffer: &Address, offset: u16, chunk: &[u8]) -> Instruction {
        let mut data = ix_discriminator("write_buffer").to_vec();
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        data.extend_from_slice(chunk);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(*writer, true), AccountMeta::new(*buffer, false)],
            data,
        }
    }

    /// `close_buffer`: accounts `[writer (signer, mut), sig_buffer (mut)]`.
    pub fn ix_close_buffer(writer: &Address, buffer: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(*writer, true), AccountMeta::new(*buffer, false)],
            data: ix_discriminator("close_buffer").to_vec(),
        }
    }

    /// Opens `writer`'s buffer if needed and uploads `sig` in
    /// `WRITE_CHUNK`-byte transactions, with `writer` as fee payer.
    /// Returns the buffer address and the number of write transactions.
    pub fn upload_sig(&mut self, state: &Address, writer: &Keypair, sig: &[u8]) -> (Address, usize) {
        let (buffer, _) = buffer_pda(state, &writer.pubkey());
        if self.svm.get_account(&buffer).map(|a| a.lamports > 0) != Some(true) {
            let ix = Self::ix_open_buffer(state, &writer.pubkey());
            ok(self.send_as(writer, &[ix]));
        }
        let mut txs = 0;
        for (i, chunk) in sig.chunks(WRITE_CHUNK).enumerate() {
            let ix = Self::ix_write_buffer(&writer.pubkey(), &buffer, (i * WRITE_CHUNK) as u16, chunk);
            self.svm.expire_blockhash();
            let tx = self.build_tx_as(writer, &[ix]);
            let size = bincode::serialize(&tx).unwrap().len();
            assert!(size <= PACKET_DATA_SIZE, "write_buffer tx is {size} bytes > {PACKET_DATA_SIZE}");
            ok(self.svm.send_transaction(tx));
            txs += 1;
        }
        (buffer, txs)
    }

    /// Transaction with `who` as the only signer and fee payer.
    pub fn build_tx_as(&self, who: &Keypair, ixs: &[Instruction]) -> Transaction {
        let msg = Message::new(ixs, Some(&who.pubkey()));
        Transaction::new(&[who], msg, self.svm.latest_blockhash())
    }

    pub fn send_as(&mut self, who: &Keypair, ixs: &[Instruction]) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        self.svm.expire_blockhash();
        let tx = self.build_tx_as(who, ixs);
        self.svm.send_transaction(tx)
    }

    /// `execute(deadline, ixs)` with `remaining_accounts` laid out as
    /// `[program, metas…]` per instruction, mirroring the signed metas.
    pub fn ix_execute(state: &Address, buffer: &Address, deadline: i64, ixs: &[CpiInstruction]) -> Instruction {
        let mut data = ix_discriminator("execute").to_vec();
        data.extend_from_slice(&deadline.to_le_bytes());
        data.extend_from_slice(&borsh::to_vec(&ixs.to_vec()).unwrap());
        let mut accounts = vec![
            AccountMeta::new(*state, false),
            AccountMeta::new_readonly(authority_pda(state).0, false),
            AccountMeta::new_readonly(*buffer, false),
        ];
        for ix in ixs {
            accounts.push(AccountMeta::new_readonly(Address::from(ix.program_id), false));
            for m in &ix.accounts {
                let key = Address::from(m.pubkey);
                // The vault PDA never signs the outer transaction.
                let signer = m.is_signer && key != authority_pda(state).0;
                accounts.push(AccountMeta { pubkey: key, is_signer: signer, is_writable: m.is_writable });
            }
        }
        Instruction { program_id: PROGRAM_ID, accounts, data }
    }

    pub fn ix_rotate(state: &Address, buffer: &Address, deadline: i64, new_alg: u16, new_pk: &[u8; 32]) -> Instruction {
        let mut data = ix_discriminator("rotate").to_vec();
        data.extend_from_slice(&deadline.to_le_bytes());
        data.extend_from_slice(&new_alg.to_le_bytes());
        data.extend_from_slice(new_pk);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(*state, false), AccountMeta::new_readonly(*buffer, false)],
            data,
        }
    }

    /// The full Execute flow: read nonce, sign the digest, upload, execute.
    /// Returns the execute transaction result (and leaves the buffer open).
    pub fn sign_and_execute(
        &mut self,
        key: &PqKey,
        state: &Address,
        deadline: i64,
        ixs: &[CpiInstruction],
    ) -> Result<TransactionMetadata, FailedTransactionMetadata> {
        let nonce = self.vault(state).nonce;
        let sig = key.sign(&execute_digest(state, nonce, deadline, ixs));
        let writer = self.funded_keypair(1_000_000_000);
        let (buffer, _) = self.upload_sig(state, &writer, &sig);
        let ix = Self::ix_execute(state, &buffer, deadline, ixs);
        self.send(&[cu_limit(1_400_000), ix], &[])
    }

    pub fn vault(&self, state: &Address) -> VaultView {
        let acc = self.svm.get_account(state).expect("state account");
        VaultView::parse(&acc.data)
    }
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

/// Decoded `VaultState` (Borsh after the 8-byte discriminator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultView {
    pub version: u8,
    pub algorithm: u16,
    pub pk: [u8; 32],
    pub nonce: u64,
    pub bump: u8,
    pub auth_bump: u8,
}

impl VaultView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d[..8], account_discriminator("VaultState"), "VaultState discriminator");
        Self {
            version: d[8],
            algorithm: u16::from_le_bytes([d[9], d[10]]),
            pk: d[11..43].try_into().unwrap(),
            nonce: u64::from_le_bytes(d[43..51].try_into().unwrap()),
            bump: d[51],
            auth_bump: d[52],
        }
    }
}

// --------------------------------------------- other programs' instructions

/// ComputeBudget `SetComputeUnitLimit(units)`.
pub fn cu_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

/// System `Transfer { lamports }` (bincode enum index 2).
pub fn system_transfer(from: &Address, to: &Address, lamports: u64) -> Instruction {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, false)],
        data,
    }
}

/// System `CreateAccount { lamports, space, owner }` (index 0).
pub fn system_create_account(from: &Address, to: &Address, lamports: u64, space: u64, owner: &Address) -> Instruction {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![AccountMeta::new(*from, true), AccountMeta::new(*to, true)],
        data,
    }
}

/// SPL Token / Token-2022 `InitializeMint2` (tag 20), no freeze authority.
pub fn token_init_mint2(token_program: &Address, mint: &Address, decimals: u8, authority: &Address) -> Instruction {
    let mut data = vec![20u8, decimals];
    data.extend_from_slice(authority.as_ref());
    data.push(0);
    Instruction { program_id: *token_program, accounts: vec![AccountMeta::new(*mint, false)], data }
}

/// SPL Token / Token-2022 `InitializeAccount3` (tag 18).
pub fn token_init_account3(token_program: &Address, account: &Address, mint: &Address, owner: &Address) -> Instruction {
    let mut data = vec![18u8];
    data.extend_from_slice(owner.as_ref());
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*account, false), AccountMeta::new_readonly(*mint, false)],
        data,
    }
}

/// SPL Token / Token-2022 `MintTo` (tag 7).
pub fn token_mint_to(token_program: &Address, mint: &Address, to: &Address, authority: &Address, amount: u64) -> Instruction {
    let mut data = vec![7u8];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: *token_program,
        accounts: vec![AccountMeta::new(*mint, false), AccountMeta::new(*to, false), AccountMeta::new_readonly(*authority, true)],
        data,
    }
}

/// SPL Token / Token-2022 `TransferChecked` (tag 12).
pub fn token_transfer_checked(
    token_program: &Address,
    from: &Address,
    mint: &Address,
    to: &Address,
    owner: &Address,
    amount: u64,
    decimals: u8,
) -> Instruction {
    let mut data = vec![12u8];
    data.extend_from_slice(&amount.to_le_bytes());
    data.push(decimals);
    Instruction {
        program_id: *token_program,
        accounts: vec![
            AccountMeta::new(*from, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*to, false),
            AccountMeta::new_readonly(*owner, true),
        ],
        data,
    }
}

/// Token account `amount` field (offset 64, same in SPL Token and Token-2022).
pub fn token_amount(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[64..72].try_into().unwrap())
}

/// Token account `owner` field (offset 32).
pub fn token_owner(data: &[u8]) -> Address {
    Address::from(<[u8; 32]>::try_from(&data[32..64]).unwrap())
}

/// Associated token account of `wallet` for `mint` under `token_program`.
pub fn ata_address(wallet: &Address, mint: &Address, token_program: &Address) -> Address {
    Address::find_program_address(&[wallet.as_ref(), token_program.as_ref(), mint.as_ref()], &ATA_PROGRAM_ID).0
}

/// Associated Token Account `CreateIdempotent` (tag 1). `funder` pays the rent.
pub fn ata_create_idempotent(funder: &Address, wallet: &Address, mint: &Address, token_program: &Address) -> Instruction {
    Instruction {
        program_id: ATA_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*funder, true),
            AccountMeta::new(ata_address(wallet, mint, token_program), false),
            AccountMeta::new_readonly(*wallet, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            AccountMeta::new_readonly(*token_program, false),
        ],
        data: vec![1],
    }
}
