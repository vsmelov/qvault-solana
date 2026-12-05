//! Governance harness (SPEC-qvault-solana-v1 §6): like the vault harness in
//! `lib.rs`, everything the program computes is recomputed here from the
//! spec, not imported from the program crate.
//!
//! The program is installed through the **BPF Upgradeable Loader** (Program +
//! ProgramData accounts with an upgrade authority), not LiteSVM's plain
//! `add_program`, because governance acts on exactly those accounts. The
//! loader itself is the real builtin, so `Upgrade`, `Close` and
//! `SetAuthority` run unmodified.

use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::*;

pub type TxResult = Result<TransactionMetadata, FailedTransactionMetadata>;

pub const LOADER_ID: Address = Address::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
pub const SLOT_HASHES_ID: Address = Address::from_str_const("SysvarS1otHashes111111111111111111111111111");
pub const RENT_ID: Address = Address::from_str_const("SysvarRent111111111111111111111111111111111");
pub const CLOCK_ID: Address = Address::from_str_const("SysvarC1ock11111111111111111111111111111111");
pub const SYSVAR_OWNER: Address = Address::from_str_const("Sysvar1111111111111111111111111111111111111");

pub const GOV_DELAY: i64 = 60;
pub const KIND_UPGRADE: u8 = 1;
pub const KIND_ROTATE: u8 = 2;
pub const KIND_CLOSE: u8 = 3;
pub const KIND_CANCEL: u8 = 4;
pub const KIND_INIT: u8 = 5;
/// Bytes before the program bytes of a loader Buffer / ProgramData account.
pub const BUFFER_HEADER: usize = 37;
pub const PROGRAMDATA_HEADER: usize = 45;
/// Deadline used by the tests unless they test expiry.
pub const GOV_DEADLINE: i64 = NOW + 3_600;

// --------------------------------------------------------------------- PDAs

pub fn gov_pda() -> Address {
    Address::find_program_address(&[b"qvault-gov"], &PROGRAM_ID).0
}
pub fn gov_authority_pda() -> Address {
    Address::find_program_address(&[b"qvault-gov-auth"], &PROGRAM_ID).0
}
pub fn programdata_pda() -> Address {
    Address::find_program_address(&[PROGRAM_ID.as_ref()], &LOADER_ID).0
}
/// The OtterSec verify program (SPEC §6.13).
pub const OTTER_VERIFY_ID: Address = Address::from_str_const("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");
pub const KIND_VERIFY: u8 = 6;
/// `otter_verify` instruction discriminators, as hard-coded in `solana-verify` 0.6.1.
pub const OTTER_IX_INITIALIZE: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
pub const OTTER_IX_UPDATE: [u8; 8] = [219, 200, 88, 176, 158, 63, 253, 127];
pub const OTTER_IX_CLOSE: [u8; 8] = [98, 165, 201, 177, 108, 65, 206, 96];

pub fn programdata_of(program: &Address) -> Address {
    Address::find_program_address(&[program.as_ref()], &LOADER_ID).0
}
/// The verify PDA OtterSec reads for (upgrade authority = gov_authority, this program).
pub fn otter_build_params_pda() -> Address {
    Address::find_program_address(&[b"otter_verify", gov_authority_pda().as_ref(), PROGRAM_ID.as_ref()], &OTTER_VERIFY_ID).0
}
/// `action_hash` of a verify-PDA write.
pub fn verify_action(code_sha: &[u8; 32], data_sha: &[u8; 32]) -> [u8; 32] {
    sha256(&[OTTER_VERIFY_ID.as_ref(), code_sha, data_sha])
}
/// Borsh `InputParams { version, git_url, commit, args, deployed_slot }` after `disc`,
/// byte for byte what `solana-verify export-pda-tx` puts in the instruction.
pub fn otter_ix_data(disc: [u8; 8], git_url: &str, commit: &str, args: &[&str], deployed_slot: u64) -> Vec<u8> {
    fn s(out: &mut Vec<u8>, v: &str) {
        out.extend_from_slice(&(v.len() as u32).to_le_bytes());
        out.extend_from_slice(v.as_bytes());
    }
    let mut d = disc.to_vec();
    s(&mut d, "0.6.1");
    s(&mut d, git_url);
    s(&mut d, commit);
    d.extend_from_slice(&(args.len() as u32).to_le_bytes());
    for a in args {
        s(&mut d, a);
    }
    d.extend_from_slice(&deployed_slot.to_le_bytes());
    d
}

/// Installs an upgradeable program (Program + ProgramData accounts) from `elf`.
pub fn install_upgradeable(svm: &mut LiteSVM, program: &Address, authority: &Address, elf: &[u8]) {
    let pda = programdata_of(program);
    let mut pd = 3u32.to_le_bytes().to_vec();
    pd.extend_from_slice(&1u64.to_le_bytes());
    pd.push(1);
    pd.extend_from_slice(authority.as_ref());
    pd.extend_from_slice(elf);
    let lamports = svm.minimum_balance_for_rent_exemption(pd.len());
    svm.set_account(pda, Account { lamports, data: pd, owner: LOADER_ID, executable: false, rent_epoch: 0 }).unwrap();
    let mut prog = 2u32.to_le_bytes().to_vec();
    prog.extend_from_slice(pda.as_ref());
    let lamports = svm.minimum_balance_for_rent_exemption(prog.len());
    svm.set_account(*program, Account { lamports, data: prog, owner: LOADER_ID, executable: true, rent_epoch: 0 }).unwrap();
}

pub fn gov_buffer_pda(writer: &Address) -> Address {
    Address::find_program_address(&[b"qvault-sig", gov_pda().as_ref(), writer.as_ref()], &PROGRAM_ID).0
}

// ------------------------------------------------------------------- digests

/// `SHA-256("QVAULT-SOL-GOV-v1" ‖ program_id ‖ cluster_id ‖ gov ‖ kind ‖ nonce LE ‖ deadline LE ‖ action_hash)`.
pub fn gov_digest(cluster: &[u8; 32], kind: u8, nonce: u64, deadline: i64, action: &[u8; 32]) -> [u8; 32] {
    sha256(&[
        b"QVAULT-SOL-GOV-v1",
        PROGRAM_ID.as_ref(),
        cluster,
        gov_pda().as_ref(),
        &[kind],
        &nonce.to_le_bytes(),
        &deadline.to_le_bytes(),
        action,
    ])
}
pub fn cluster_id(slot: u64, hash: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"QVAULT-SOL-GOV-CLUSTER-v1", PROGRAM_ID.as_ref(), &slot.to_le_bytes(), hash])
}
pub fn upgrade_action(buffer: &Address, sha: &[u8; 32], spill: &Address) -> [u8; 32] {
    sha256(&[buffer.as_ref(), sha, spill.as_ref()])
}
pub fn rotate_action(alg: u16, pk: &[u8; 32]) -> [u8; 32] {
    sha256(&[&alg.to_le_bytes(), pk])
}
pub fn close_action(recipient: &Address) -> [u8; 32] {
    sha256(&[recipient.as_ref()])
}
pub fn cancel_action(proposal_digest: &[u8; 32]) -> [u8; 32] {
    sha256(&[proposal_digest])
}
pub fn init_action(alg: u16, pk: &[u8; 32], authority: &Address) -> [u8; 32] {
    sha256(&[&alg.to_le_bytes(), pk, authority.as_ref()])
}

// -------------------------------------------------------------- state views

/// Decoded `GovState` (offsets documented in `gov/state.rs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovView {
    pub algorithm: u16,
    pub pk: [u8; 32],
    pub nonce: u64,
    pub cluster_id: [u8; 32],
    pub pending_kind: u8,
    pub eta: i64,
    pub proposal_digest: [u8; 32],
    pub buffer: [u8; 32],
    pub buffer_sha256: [u8; 32],
    pub spill: [u8; 32],
    pub new_algorithm: u16,
    pub new_pk: [u8; 32],
}

impl GovView {
    pub fn parse(d: &[u8]) -> Self {
        assert_eq!(d.len(), 256, "GovState is 256 bytes");
        assert_eq!(d[..8], account_discriminator("GovState"));
        let a32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
        Self {
            algorithm: u16::from_le_bytes([d[9], d[10]]),
            pk: a32(11),
            nonce: u64::from_le_bytes(d[43..51].try_into().unwrap()),
            cluster_id: a32(51),
            pending_kind: d[85],
            eta: i64::from_le_bytes(d[86..94].try_into().unwrap()),
            proposal_digest: a32(94),
            buffer: a32(126),
            buffer_sha256: a32(158),
            spill: a32(190),
            new_algorithm: u16::from_le_bytes([d[222], d[223]]),
            new_pk: a32(224),
        }
    }
}

// ---------------------------------------------------------------- harness

pub struct GovEnv {
    pub env: Env,
    /// The Ed25519 upgrade authority the program is deployed with.
    pub old_authority: Keypair,
    /// The governance SLH-DSA key.
    pub gov_key: PqKey,
    /// What `gov_init` must derive as the cluster id of this chain.
    pub cluster: [u8; 32],
    /// The deployed program bytes.
    pub elf: Vec<u8>,
}

pub fn deploy_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/deploy")
}

pub fn read_so(name: &str) -> Vec<u8> {
    let p = deploy_dir().join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e} (build first, see docs/solana-program.md)", p.display()))
}

/// A loader Buffer account holding `elf`, with `authority` as its authority.
pub fn buffer_account(svm: &LiteSVM, authority: &Address, elf: &[u8]) -> Account {
    let mut data = 1u32.to_le_bytes().to_vec();
    data.push(1);
    data.extend_from_slice(authority.as_ref());
    data.extend_from_slice(elf);
    Account { lamports: svm.minimum_balance_for_rent_exemption(data.len()), data, owner: LOADER_ID, executable: false, rent_epoch: 0 }
}

impl GovEnv {
    /// A chain whose newest slot hash is derived from `chain_seed`, with the
    /// program (real verifier) deployed through the upgradeable loader, upgrade
    /// authority = a fresh Ed25519 key.
    pub fn new(chain_seed: u8) -> Self {
        let elf = read_so("qvault.so");
        let mut svm = LiteSVM::new().with_transaction_history(0);
        let old_authority = Keypair::new();

        // ProgramData: tag 3 ‖ slot ‖ Some(authority) ‖ elf
        let deploy_slot = 1u64;
        let mut pd = 3u32.to_le_bytes().to_vec();
        pd.extend_from_slice(&deploy_slot.to_le_bytes());
        pd.push(1);
        pd.extend_from_slice(old_authority.pubkey().as_ref());
        pd.extend_from_slice(&elf);
        let pd_lamports = svm.minimum_balance_for_rent_exemption(pd.len());
        svm.set_account(programdata_pda(), Account { lamports: pd_lamports, data: pd, owner: LOADER_ID, executable: false, rent_epoch: 0 })
            .unwrap();
        // Program: tag 2 ‖ programdata address
        let mut prog = 2u32.to_le_bytes().to_vec();
        prog.extend_from_slice(programdata_pda().as_ref());
        svm.set_account(
            PROGRAM_ID,
            Account { lamports: svm.minimum_balance_for_rent_exemption(prog.len()), data: prog, owner: LOADER_ID, executable: true, rent_epoch: 0 },
        )
        .unwrap();

        // Clock after the deploy slot (the loader refuses to act in the deploy slot).
        svm.warp_to_slot(100);
        let mut clock: Clock = svm.get_sysvar();
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);

        // SlotHashes: bincode Vec<(u64, Hash)>, newest first. Per-chain content.
        let slot = 99u64;
        let hash = sha256(&[b"test chain slot hash", &[chain_seed]]);
        let mut sh = 2u64.to_le_bytes().to_vec();
        sh.extend_from_slice(&slot.to_le_bytes());
        sh.extend_from_slice(&hash);
        sh.extend_from_slice(&98u64.to_le_bytes());
        sh.extend_from_slice(&[0xee; 32]);
        svm.set_account(SLOT_HASHES_ID, Account { lamports: 1, data: sh, owner: SYSVAR_OWNER, executable: false, rent_epoch: 0 }).unwrap();

        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100_000_000_000).unwrap();
        svm.airdrop(&old_authority.pubkey(), 10_000_000_000).unwrap();
        Self {
            env: Env { svm, payer },
            old_authority,
            gov_key: PqKey::from_label("gov-key-A"),
            cluster: cluster_id(slot, &hash),
            elf,
        }
    }

    pub fn gov(&self) -> GovView {
        GovView::parse(&self.env.svm.get_account(&gov_pda()).expect("gov account").data)
    }

    pub fn programdata_authority(&self) -> Option<Address> {
        let d = self.env.svm.get_account(&programdata_pda()).expect("programdata").data;
        (d[12] == 1).then(|| Address::from(<[u8; 32]>::try_from(&d[13..45]).unwrap()))
    }

    // ----------------------------------------------------------- instructions

    pub fn ix_open_buffer(writer: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*writer, true),
                AccountMeta::new_readonly(gov_pda(), false),
                AccountMeta::new(gov_buffer_pda(writer), false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data: ix_discriminator("gov_open_buffer").to_vec(),
        }
    }

    /// Uploads `sig` into a fresh governance buffer of a new funded writer; returns the buffer.
    pub fn upload(&mut self, sig: &[u8]) -> Address {
        let writer = self.env.funded_keypair(1_000_000_000);
        let buffer = gov_buffer_pda(&writer.pubkey());
        ok(self.env.send_as(&writer, &[Self::ix_open_buffer(&writer.pubkey())]));
        for (i, chunk) in sig.chunks(WRITE_CHUNK).enumerate() {
            let ix = Env::ix_write_buffer(&writer.pubkey(), &buffer, (i * WRITE_CHUNK) as u16, chunk);
            ok(self.env.send_as(&writer, &[ix]));
        }
        buffer
    }

    /// Signs `(kind, action)` with `key` at the *current* nonce and uploads the signature.
    pub fn sign_upload(&mut self, key: &PqKey, kind: u8, deadline: i64, action: &[u8; 32]) -> Address {
        let digest = gov_digest(&self.gov().cluster_id, kind, self.gov().nonce, deadline, action);
        let sig = key.sign(&digest);
        self.upload(&sig)
    }

    fn data(name: &str, args: &[&[u8]]) -> Vec<u8> {
        let mut d = ix_discriminator(name).to_vec();
        for a in args {
            d.extend_from_slice(a);
        }
        d
    }

    pub fn ix_init(authority: &Address, sig_buffer: &Address, deadline: i64, alg: u16, pk: &[u8; 32]) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*authority, true),
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(programdata_pda(), false),
                AccountMeta::new_readonly(*sig_buffer, false),
                AccountMeta::new_readonly(SLOT_HASHES_ID, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data: Self::data("gov_init", &[&deadline.to_le_bytes(), &alg.to_le_bytes(), pk]),
        }
    }

    pub fn ix_propose_upgrade(sig_buffer: &Address, upgrade_buffer: &Address, deadline: i64, sha: &[u8; 32], spill: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new_readonly(programdata_pda(), false),
                AccountMeta::new_readonly(*upgrade_buffer, false),
                AccountMeta::new_readonly(*sig_buffer, false),
            ],
            data: Self::data("gov_propose_upgrade", &[&deadline.to_le_bytes(), sha, spill.as_ref()]),
        }
    }

    pub fn ix_execute_upgrade(upgrade_buffer: &Address, spill: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new(programdata_pda(), false),
                AccountMeta::new(PROGRAM_ID, false),
                AccountMeta::new(*upgrade_buffer, false),
                AccountMeta::new(*spill, false),
                AccountMeta::new_readonly(RENT_ID, false),
                AccountMeta::new_readonly(CLOCK_ID, false),
                AccountMeta::new_readonly(LOADER_ID, false),
            ],
            data: ix_discriminator("gov_execute_upgrade").to_vec(),
        }
    }

    /// `gov_cancel` without the upgrade-reclaim accounts (Anchor `None` = the program id).
    pub fn ix_cancel(sig_buffer: &Address, deadline: i64) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(*sig_buffer, false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new_readonly(PROGRAM_ID, false),
                AccountMeta::new_readonly(PROGRAM_ID, false),
                AccountMeta::new_readonly(PROGRAM_ID, false),
            ],
            data: Self::data("gov_cancel", &[&deadline.to_le_bytes()]),
        }
    }

    /// `gov_cancel` of a pending upgrade: closes `upgrade_buffer` into `spill`.
    pub fn ix_cancel_upgrade(sig_buffer: &Address, deadline: i64, upgrade_buffer: &Address, spill: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(*sig_buffer, false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new(*upgrade_buffer, false),
                AccountMeta::new(*spill, false),
                AccountMeta::new_readonly(LOADER_ID, false),
            ],
            data: Self::data("gov_cancel", &[&deadline.to_le_bytes()]),
        }
    }

    pub fn ix_propose_verify(sig_buffer: &Address, deadline: i64, code_sha: &[u8; 32], data_sha: &[u8; 32]) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(programdata_of(&OTTER_VERIFY_ID), false),
                AccountMeta::new_readonly(*sig_buffer, false),
            ],
            data: Self::data("gov_propose_verify", &[&deadline.to_le_bytes(), code_sha, data_sha]),
        }
    }

    pub fn ix_execute_verify(data: &[u8]) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new(gov_authority_pda(), false),
                AccountMeta::new(otter_build_params_pda(), false),
                AccountMeta::new_readonly(PROGRAM_ID, false),
                AccountMeta::new_readonly(OTTER_VERIFY_ID, false),
                AccountMeta::new_readonly(programdata_of(&OTTER_VERIFY_ID), false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data: Self::data("gov_execute_verify", &[&(data.len() as u32).to_le_bytes(), data]),
        }
    }

    pub fn ix_propose_rotate(sig_buffer: &Address, deadline: i64, alg: u16, pk: &[u8; 32]) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(gov_pda(), false), AccountMeta::new_readonly(*sig_buffer, false)],
            data: Self::data("gov_propose_rotate", &[&deadline.to_le_bytes(), &alg.to_le_bytes(), pk]),
        }
    }

    pub fn ix_execute_rotate() -> Instruction {
        Instruction { program_id: PROGRAM_ID, accounts: vec![AccountMeta::new(gov_pda(), false)], data: ix_discriminator("gov_execute_rotate").to_vec() }
    }

    pub fn ix_propose_close(sig_buffer: &Address, deadline: i64, recipient: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new_readonly(programdata_pda(), false),
                AccountMeta::new_readonly(*sig_buffer, false),
            ],
            data: Self::data("gov_propose_close", &[&deadline.to_le_bytes(), recipient.as_ref()]),
        }
    }

    pub fn ix_execute_close(recipient: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(gov_pda(), false),
                AccountMeta::new_readonly(gov_authority_pda(), false),
                AccountMeta::new(programdata_pda(), false),
                AccountMeta::new(PROGRAM_ID, false),
                AccountMeta::new(*recipient, false),
                AccountMeta::new_readonly(LOADER_ID, false),
            ],
            data: ix_discriminator("gov_execute_close").to_vec(),
        }
    }

    /// The loader's `SetAuthority` (what `solana program set-upgrade-authority
    /// … --skip-new-upgrade-authority-signer-check` sends): the current authority
    /// signs, the new one is only named.
    pub fn ix_set_authority(current: &Address, new: &Address) -> Instruction {
        Instruction {
            program_id: LOADER_ID,
            accounts: vec![
                AccountMeta::new(programdata_pda(), false),
                AccountMeta::new_readonly(*current, true),
                AccountMeta::new_readonly(*new, false),
            ],
            data: 4u32.to_le_bytes().to_vec(),
        }
    }

    /// The loader's `Upgrade` signed directly by `authority` (the pre-governance path).
    pub fn ix_loader_upgrade(buffer: &Address, spill: &Address, authority: &Address) -> Instruction {
        Instruction {
            program_id: LOADER_ID,
            accounts: vec![
                AccountMeta::new(programdata_pda(), false),
                AccountMeta::new(PROGRAM_ID, false),
                AccountMeta::new(*buffer, false),
                AccountMeta::new(*spill, false),
                AccountMeta::new_readonly(RENT_ID, false),
                AccountMeta::new_readonly(CLOCK_ID, false),
                AccountMeta::new_readonly(*authority, true),
            ],
            data: 3u32.to_le_bytes().to_vec(),
        }
    }

    // ------------------------------------------------------------- flows

    pub fn send_cu(&mut self, ix: Instruction) -> TxResult {
        self.env.send(&[cu_limit(1_400_000), ix], &[])
    }

    /// `gov_init` for `self.gov_key`, signed by `authority` (proof of possession included).
    pub fn init_with(&mut self, authority: &Keypair, pop_key: &PqKey, deadline: i64) -> TxResult {
        let pk = self.gov_key.pk;
        let digest = gov_digest(&[0u8; 32], KIND_INIT, 0, deadline, &init_action(ALG_SLH_DSA_SHA2_128S, &pk, &authority.pubkey()));
        let buffer = self.upload(&pop_key.sign(&digest));
        let ix = Self::ix_init(&authority.pubkey(), &buffer, deadline, ALG_SLH_DSA_SHA2_128S, &pk);
        self.env.send_as(authority, &[cu_limit(1_400_000), ix])
    }

    /// The happy-path init by the real upgrade authority.
    pub fn init(&mut self) {
        let auth = self.old_authority.insecure_clone();
        let key = PqKey::from_label("gov-key-A");
        ok(self.init_with(&auth, &key, GOV_DEADLINE));
    }

    /// Moves the upgrade authority to the governance PDA (runbook step 3).
    pub fn move_authority(&mut self) {
        let auth = self.old_authority.insecure_clone();
        let ix = Self::ix_set_authority(&auth.pubkey(), &gov_authority_pda());
        ok(self.env.send_as(&auth, &[ix]));
        assert_eq!(self.programdata_authority(), Some(gov_authority_pda()));
    }

    /// `init` then `move_authority`.
    pub fn setup(&mut self) {
        self.init();
        self.move_authority();
    }

    /// Installs a loader Buffer with `elf` whose authority is `authority`; returns its address.
    pub fn new_upgrade_buffer(&mut self, authority: &Address, elf: &[u8]) -> Address {
        let addr = Keypair::new().pubkey();
        let acc = buffer_account(&self.env.svm, authority, elf);
        self.env.svm.set_account(addr, acc).unwrap();
        addr
    }

    /// Signs and sends `gov_propose_upgrade` for `buffer` / `spill`.
    pub fn propose_upgrade(&mut self, buffer: &Address, spill: &Address) -> TxResult {
        let data = self.env.svm.get_account(buffer).unwrap().data;
        let sha = sha256(&[&data[BUFFER_HEADER..]]);
        let key = PqKey::from_label("gov-key-A");
        let sb = self.sign_upload(&key, KIND_UPGRADE, GOV_DEADLINE, &upgrade_action(buffer, &sha, spill));
        self.send_cu(Self::ix_propose_upgrade(&sb, buffer, GOV_DEADLINE, &sha, spill))
    }

    /// Moves the clock to `unix_timestamp` and a later slot.
    pub fn warp(&mut self, unix_timestamp: i64) {
        let slot = self.env.svm.get_sysvar::<Clock>().slot;
        self.env.svm.warp_to_slot(slot + 10);
        self.env.set_time(unix_timestamp);
    }
}
