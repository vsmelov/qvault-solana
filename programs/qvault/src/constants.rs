//! Protocol constants: PDA seeds, the signed-message domain and the
//! algorithm/size parameters (SPEC-qvault-solana-v1 §2).

/// Seed prefix of the `state` PDA: `["qvault", sha256(initial_pk)]` (SPEC §2, Accounts).
pub const STATE_SEED: &[u8] = b"qvault";

/// Seed prefix of the `authority` PDA: `["qvault-auth", state]` (SPEC §2, Accounts).
pub const AUTHORITY_SEED: &[u8] = b"qvault-auth";

/// Seed prefix of the `sig_buffer` PDA: `["qvault-sig", state, writer]` (SPEC §2, Accounts).
pub const SIG_BUFFER_SEED: &[u8] = b"qvault-sig";

/// Domain-separation prefix of every signed digest (SPEC §2, Signed message).
pub const DIGEST_DOMAIN: &[u8; 16] = b"QVAULT-SOLANA-V1";

/// Algorithm id of SLH-DSA-SHA2-128s. Same value as the EVM vault's
/// `PQAlgorithms.SLH_DSA_SHA2_128S` (SPEC-qvault-v1 §2).
pub const ALG_SLH_DSA_SHA2_128S: u16 = 0x0201;

/// SLH-DSA-SHA2-128s public key length: `PK.seed ‖ PK.root`, 2·n with n = 16
/// (FIPS 205, Algorithm 18, line 4 (§9.1, p. 34); Table 2 (§11, p. 43)).
pub const PK_LEN: usize = 32;

/// SLH-DSA-SHA2-128s signature length: (1 + k(1 + a) + h + d·len)·n
/// = (1 + 14·13 + 63 + 7·35)·16 = 7,856 bytes (FIPS 205, Table 2 (§11, p. 43)).
pub const SIG_LEN: usize = 7_856;

/// Layout version stored in `VaultState::version`.
pub const STATE_VERSION: u8 = 1;

/// Digest tag of an `execute` authorization (SPEC §2, Signed message).
pub const TAG_EXECUTE: u8 = 1;

/// Digest tag of a `rotate` authorization (SPEC §2, Signed message).
pub const TAG_ROTATE: u8 = 2;

// ------------------------------------------------------- execute from buffer
// docs/EXEC-FROM-BUFFER.md. Added after the governance release; nothing above
// this line changed.

/// Digest tag of an `execute_from_buffer` authorization (EXEC-FROM-BUFFER §3).
/// Different from [`TAG_EXECUTE`], so a signature made for one mode never
/// verifies in the other, even for byte-identical CPI payloads.
pub const TAG_EXECUTE_FROM_BUFFER: u8 = 3;

/// Seed prefix of the action buffer PDA: `["qvault-act", state, writer]` (EXEC-FROM-BUFFER §2).
pub const ACTION_BUFFER_SEED: &[u8] = b"qvault-act";

/// Layout version stored in `ActionBuffer::version`.
pub const ACTION_BUFFER_VERSION: u8 = 1;

/// The runtime lets one instruction grow an account by at most 10 KiB
/// (`MAX_PERMITTED_DATA_INCREASE`). `open_action_buffer` creates the buffer
/// with one System `CreateAccount` CPI, so the whole account (discriminator,
/// header and payload) must fit in it.
pub const MAX_PERMITTED_DATA_INCREASE: usize = 10_240;

/// Smallest payload: `borsh(Vec<CpiInstruction>)` of an empty vector (the u32 count).
pub const MIN_ACTION_PAYLOAD: usize = 4;

/// Returns whether `algorithm` can be verified by this build. Only
/// SLH-DSA-SHA2-128s exists in v1; `rotate` to another id is refused so a
/// vault can never be locked under a key the program cannot check.
pub fn is_supported_algorithm(algorithm: u16) -> bool {
    algorithm == ALG_SLH_DSA_SHA2_128S
}

// ------------------------------------------------------------------ governance
// SPEC-qvault-solana-v1 §6 (program governance). Everything below is new in
// the governance release; nothing above this line changed.

/// Seed of the governance state PDA: `["qvault-gov"]` (SPEC §6.1). One per program.
pub const GOV_SEED: &[u8] = b"qvault-gov";

/// Seed of the governance authority PDA: `["qvault-gov-auth"]` (SPEC §6.1).
/// System-owned, zero data. It is the program's upgrade authority and the
/// authority of every upgrade buffer, and it signs the BPF Upgradeable
/// Loader CPIs through `invoke_signed`.
pub const GOV_AUTHORITY_SEED: &[u8] = b"qvault-gov-auth";

/// Domain-separation prefix of every governance digest (SPEC §6.3). Different
/// from [`DIGEST_DOMAIN`], so a vault signature can never be read as a
/// governance signature even if the same key were used for both.
pub const GOV_DIGEST_DOMAIN: &[u8] = b"QVAULT-SOL-GOV-v1";

/// Domain of the cluster id computed once in `gov_init` (SPEC §6.4).
pub const GOV_CLUSTER_DOMAIN: &[u8] = b"QVAULT-SOL-GOV-CLUSTER-v1";

// PROTOTYPE: 60 s. Production target: 180 days (users get an exit window to migrate).
/// Public delay between a governance proposal and the earliest execution (seconds).
pub const GOV_DELAY_SECS: i64 = 60;

/// Layout version stored in `GovState::version`.
pub const GOV_STATE_VERSION: u8 = 1;

/// Governance action kinds (SPEC §6.3). Used both as the digest tag and, for
/// 1..=3 and 6, as `PendingAction::kind`.
pub const GOV_KIND_NONE: u8 = 0;
/// `gov_propose_upgrade` / `gov_execute_upgrade`.
pub const GOV_KIND_UPGRADE: u8 = 1;
/// `gov_propose_rotate` / `gov_execute_rotate`.
pub const GOV_KIND_ROTATE: u8 = 2;
/// `gov_propose_close` / `gov_execute_close`.
pub const GOV_KIND_CLOSE: u8 = 3;
/// `gov_cancel` (digest tag only; never stored as pending).
pub const GOV_KIND_CANCEL: u8 = 4;
/// `gov_init` proof of possession (digest tag only).
pub const GOV_KIND_INIT: u8 = 5;
/// `gov_propose_verify` / `gov_execute_verify`: one OtterSec verify-PDA write
/// signed by `gov_authority` (SPEC §6.13).
pub const GOV_KIND_VERIFY: u8 = 6;

// ----------------------------------------------------- OtterSec verify badge
// SPEC-qvault-solana-v1 §6.13. The only foreign program `gov_authority` ever
// signs for. Pinned: program id, instruction discriminators, account list.

/// The OtterSec verify program (`otter-verify`). Same id as
/// `OTTER_VERIFY_PROGRAM_ID` in `solana-verify` 0.6.1 (`src/solana_program.rs`).
pub const OTTER_VERIFY_ID: anchor_lang::prelude::Pubkey = anchor_lang::prelude::Pubkey::from_str_const("verifycLy8mB96wd9wqq3WDXQwM4oU6r42Th37Db9fC");

/// Seed of the verify PDA: `["otter_verify", authority, program]` under [`OTTER_VERIFY_ID`].
pub const OTTER_VERIFY_SEED: &[u8] = b"otter_verify";

/// Anchor discriminators of `otter_verify::{initialize, update, close}`
/// (`sha256("global:<name>")[..8]`, as hard-coded in `solana-verify`).
pub const OTTER_IX_INITIALIZE: [u8; 8] = [175, 175, 109, 31, 13, 152, 155, 237];
pub const OTTER_IX_UPDATE: [u8; 8] = [219, 200, 88, 176, 158, 63, 253, 127];
pub const OTTER_IX_CLOSE: [u8; 8] = [98, 165, 201, 177, 108, 65, 206, 96];
