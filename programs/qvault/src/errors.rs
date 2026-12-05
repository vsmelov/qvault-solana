//! Program errors (Anchor custom error codes start at 6000).

use anchor_lang::prelude::*;

#[error_code]
pub enum QVaultError {
    /// The algorithm id is not supported by this build (only 0x0201).
    #[msg("unsupported algorithm id")]
    UnsupportedAlgorithm,
    /// `Clock::unix_timestamp > deadline` (SPEC §2, execute step 1).
    #[msg("authorization expired")]
    Expired,
    /// The SLH-DSA signature in the buffer does not verify over the digest.
    #[msg("bad SLH-DSA signature")]
    BadSignature,
    /// The buffer does not yet hold all 7,856 signature bytes.
    #[msg("signature buffer incomplete")]
    BufferIncomplete,
    /// `offset + chunk.len()` would exceed the signature length.
    #[msg("write past the end of the signature buffer")]
    BufferOverflow,
    /// `offset > len`: writes must be contiguous so that `len` means "complete prefix".
    #[msg("non-contiguous buffer write")]
    BufferGap,
    /// The signer is not the buffer's `writer`.
    #[msg("only the buffer writer may do this")]
    WrongWriter,
    /// The buffer is not the `["qvault-sig", state, writer]` PDA of this vault.
    #[msg("signature buffer does not belong to this vault")]
    BufferVaultMismatch,
    /// Fewer remaining accounts than the signed instructions need.
    #[msg("missing CPI accounts")]
    MissingAccounts,
    /// More remaining accounts than the signed instructions use.
    #[msg("unexpected extra CPI accounts")]
    ExtraAccounts,
    /// A remaining account is not the program the signed instruction targets.
    #[msg("CPI program account does not match the signed program id")]
    ProgramMismatch,
    /// A remaining account's pubkey differs from the signed meta at that position.
    #[msg("CPI account does not match the signed account meta")]
    AccountMismatch,
    /// A remaining account lacks a signer/writable privilege that the signed
    /// meta requires, or the `authority` PDA appears as an outer signer.
    #[msg("CPI account does not grant the signed signer/writable privileges")]
    AccountFlagsMismatch,
    /// A signed instruction targets the qvault program itself.
    #[msg("CPI into the qvault program is forbidden")]
    SelfCpiForbidden,
    /// The nonce would overflow `u64`.
    #[msg("nonce overflow")]
    NonceOverflow,
    /// The state account has an unknown layout version.
    #[msg("unsupported state version")]
    UnsupportedVersion,

    // ---- governance (SPEC §6). Appended after the v1 codes, so 6000..=6015 are unchanged.
    /// `gov_init` signer is not the program's current upgrade authority.
    #[msg("signer is not the program's upgrade authority")]
    NotUpgradeAuthority,
    /// The program's upgrade authority is not the governance authority PDA.
    #[msg("the program's upgrade authority is not the governance PDA")]
    AuthorityNotGovernance,
    /// The ProgramData account is malformed or not owned by the upgradeable loader.
    #[msg("bad ProgramData account")]
    BadProgramData,
    /// SlotHashes is empty or malformed, so no cluster id can be derived.
    #[msg("cluster id unavailable")]
    ClusterIdUnavailable,
    /// A governance action is already pending (one at a time).
    #[msg("a governance action is already pending")]
    PendingExists,
    /// No governance action is pending.
    #[msg("no governance action pending")]
    NoPending,
    /// The pending action is of another kind than this instruction executes.
    #[msg("pending action has another kind")]
    WrongPendingKind,
    /// `now < eta`.
    #[msg("timelock has not elapsed")]
    TimelockActive,
    /// The upgrade buffer is not a loader Buffer account.
    #[msg("bad upgrade buffer account")]
    BadUpgradeBuffer,
    /// The upgrade buffer's authority is not the governance authority PDA.
    #[msg("upgrade buffer authority is not the governance PDA")]
    BufferAuthorityMismatch,
    /// SHA-256 of the upgrade buffer's program bytes differs from the signed / recorded one.
    #[msg("upgrade buffer hash mismatch")]
    BufferHashMismatch,
    /// A passed account (buffer or spill/recipient) differs from the pending action.
    #[msg("account does not match the pending action")]
    PendingAccountMismatch,
    /// The OtterSec verify program's code differs from the signed / recorded hash (SPEC §6.13).
    #[msg("OtterSec verify program code hash mismatch")]
    VerifyCodeMismatch,
    /// The verify instruction data differs from the signed one, or is not
    /// `initialize` / `update` / `close` of the OtterSec verify program.
    #[msg("verify instruction mismatch")]
    VerifyInstructionMismatch,
    /// Cancelling an upgrade needs the buffer, the spill and the loader, so the
    /// buffer rent goes back instead of staying locked under the governance PDA.
    #[msg("cancel of an upgrade needs the buffer, spill and loader accounts")]
    CancelAccountsMissing,
    /// `spill` equals the upgrade buffer (the loader could neither upgrade nor close it).
    #[msg("spill must differ from the upgrade buffer")]
    SpillIsBuffer,
    // ---- execute from buffer (docs/EXEC-FROM-BUFFER.md). Appended, so every code above is unchanged.
    /// `open_action_buffer`: `payload_len` is below 4 or above `MAX_ACTION_PAYLOAD`.
    #[msg("action payload length out of range")]
    ActionLengthInvalid,
    /// The action buffer does not yet hold all `payload_len` bytes.
    #[msg("action buffer incomplete")]
    ActionBufferIncomplete,
    /// `offset + chunk.len()` would exceed the declared payload length.
    #[msg("write past the end of the action buffer")]
    ActionBufferOverflow,
    /// `offset > written`: writes must be contiguous.
    #[msg("non-contiguous action buffer write")]
    ActionBufferGap,
    /// The action buffer has an unknown layout version or a header that does not fit the account.
    #[msg("unsupported action buffer layout")]
    ActionBufferVersion,
    /// The payload is not a canonical `borsh(Vec<CpiInstruction>)` that is consumed exactly.
    #[msg("malformed action payload")]
    ActionPayloadMalformed,
    /// The payload bytes changed while the action ran. Unreachable on Solana
    /// (only qvault can write the buffer and it cannot be re-entered); kept as a post-condition.
    #[msg("action buffer changed during execution")]
    ActionBufferModified,
}
