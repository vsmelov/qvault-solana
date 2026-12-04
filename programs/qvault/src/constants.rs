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

/// Returns whether `algorithm` can be verified by this build. Only
/// SLH-DSA-SHA2-128s exists in v1; `rotate` to another id is refused so a
/// vault can never be locked under a key the program cannot check.
pub fn is_supported_algorithm(algorithm: u16) -> bool {
    algorithm == ALG_SLH_DSA_SHA2_128S
}
