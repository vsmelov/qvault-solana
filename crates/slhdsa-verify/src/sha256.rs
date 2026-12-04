//! Pluggable SHA-256 backend (not a FIPS 205 component).
//!
//! Every hash in SLH-DSA-SHA2-128s verification is one SHA-256 evaluation over
//! a concatenation of byte strings (FIPS 205 §11.2.1, pp. 45–46). The backend
//! therefore only has to hash a list of parts as if they were concatenated:
//!
//! * [`NativeSha256`]: the RustCrypto `sha2` crate, for hosts (tests, tools).
//! * [`SolanaSha256`]: the Solana `sol_sha256` syscall through
//!   `solana_sha256_hasher::hashv`. The syscall takes the list of slices and
//!   hashes their concatenation with full SHA-256 padding; there is no way to
//!   resume from a precomputed midstate, so every call hashes its complete
//!   input (PK.seed ‖ toByte(0, 48) ‖ ADRSc ‖ M for F/H/T). Our hash layer never
//!   relies on midstates, so both backends compute byte-identical results.
//!
//! [`DefaultSha256`] is `SolanaSha256` when compiled for `target_os = "solana"`
//! and `NativeSha256` otherwise.

/// A SHA-256 implementation that hashes the concatenation of `parts`.
pub trait Sha256Backend {
    /// Returns `SHA-256(parts[0] ‖ parts[1] ‖ … )`.
    fn hash(parts: &[&[u8]]) -> [u8; 32];
}

/// SHA-256 from the RustCrypto `sha2` crate (host builds).
#[cfg(not(target_os = "solana"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeSha256;

#[cfg(not(target_os = "solana"))]
impl Sha256Backend for NativeSha256 {
    #[inline]
    fn hash(parts: &[&[u8]]) -> [u8; 32] {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        for p in parts {
            h.update(p);
        }
        h.finalize().into()
    }
}

/// SHA-256 through the Solana `sol_sha256` syscall (`solana_sha256_hasher::hashv`).
///
/// Available on `target_os = "solana"`, and on hosts with the `solana-syscall`
/// feature, where `hashv` falls back to the `sha2` crate. The host build lets
/// the test-suite run every vector through this exact backend code.
#[cfg(any(target_os = "solana", feature = "solana-syscall"))]
#[derive(Clone, Copy, Debug, Default)]
pub struct SolanaSha256;

#[cfg(any(target_os = "solana", feature = "solana-syscall"))]
impl Sha256Backend for SolanaSha256 {
    #[inline]
    fn hash(parts: &[&[u8]]) -> [u8; 32] {
        solana_sha256_hasher::hashv(parts).to_bytes()
    }
}

/// The backend used by the crate-level `verify_*` functions.
#[cfg(target_os = "solana")]
pub type DefaultSha256 = SolanaSha256;

/// The backend used by the crate-level `verify_*` functions.
#[cfg(not(target_os = "solana"))]
pub type DefaultSha256 = NativeSha256;
