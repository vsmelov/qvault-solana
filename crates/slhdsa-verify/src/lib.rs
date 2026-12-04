//! # slhdsa-verify
//!
//! A `no_std`, allocation-free verifier for **SLH-DSA-SHA2-128s** (NIST FIPS 205,
//! August 2024) for hosts and Solana SBF programs. Verify path only.
//!
//! Source of truth: FIPS 205 (`docs/standards/NIST.FIPS.205.pdf`). Page numbers
//! in citations are the printed page numbers of that document.
//!
//! | Module        | FIPS 205                                   | Algorithms (verify path)  |
//! |---------------|--------------------------------------------|---------------------------|
//! | [`params`]    | Table 2 (§11, p. 43), Eq. 5.1–5.4 (p. 17)  | –                         |
//! | [`utils`]     | §3.1, §4.4 (pp. 10, 15–16)                 | 1, 2, 3, 4                |
//! | [`adrs`]      | §4.2–4.3, §11.2 ADRSc (pp. 11–14, 45)      | member functions, Table 3 |
//! | [`hash_sha2`] | §11.2.1 (pp. 45–46)                        | H_msg, F, H, T_l          |
//! | [`wots`]      | §5, §5.3 (pp. 18, 21)                      | 5, 8                      |
//! | [`xmss`]      | §6.3 (p. 25)                               | 11                        |
//! | [`hypertree`] | §7.2 (p. 28)                               | 13                        |
//! | [`fors`]      | §8.4 (p. 32)                               | 17                        |
//! | [`slhdsa`]    | §9.3, §10.3 (pp. 36, 41)                   | 20, 24                    |
//! | [`sha256`]    | (backend plumbing, not in FIPS 205)        | –                         |
//!
//! Every deviation from the pseudocode is marked `DEVIATION:` in the source,
//! with the argument why it is equivalent.
//!
//! ## SHA-256 backends
//!
//! The hash functions are generic over [`Sha256Backend`]. On `target_os =
//! "solana"` the default backend is the `sol_sha256` syscall; elsewhere it is
//! the `sha2` crate. Inputs are always hashed in full (no midstate tricks), so
//! both backends agree byte for byte.
//!
//! ## Provenance
//!
//! Written from FIPS 205 for this project. RustCrypto `slh-dsa` 0.1.0 and the
//! SKALE Solidity verifier were read as references only; no code was copied.
//! RustCrypto `slh-dsa` is used as a dev-dependency oracle in differential tests.
//!
//! Prototype, not audited.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod adrs;
pub mod fors;
pub mod hash_sha2;
pub mod hypertree;
pub mod params;
pub mod sha256;
pub mod slhdsa;
pub mod utils;
pub mod wots;
pub mod xmss;

pub use params::{PK_BYTES, SIG_BYTES};
#[cfg(not(target_os = "solana"))]
pub use sha256::NativeSha256;
#[cfg(any(target_os = "solana", feature = "solana-syscall"))]
pub use sha256::SolanaSha256;
pub use sha256::{DefaultSha256, Sha256Backend};

/// Verifies a **pure** SLH-DSA-SHA2-128s signature with an **empty context**.
///
/// FIPS 205, Algorithm 24 `slh_verify(M, SIG, ctx = "", PK)` (§10.3, p. 41).
/// `pk` is `PK.seed ‖ PK.root` (32 bytes); `sig` must be 7,856 bytes.
/// Returns `false` for any malformed input; never panics, never allocates.
#[must_use]
pub fn verify_sha2_128s(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool {
    slhdsa::slh_verify::<DefaultSha256>(msg, sig, &[], pk)
}

/// Verifies a **pure** SLH-DSA-SHA2-128s signature with context string `ctx`.
///
/// FIPS 205, Algorithm 24 `slh_verify(M, SIG, ctx, PK)` (§10.3, p. 41).
/// Returns `false` if `ctx.len() > 255` or for any malformed input; never panics.
#[must_use]
pub fn verify_sha2_128s_with_context(pk: &[u8; 32], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    slhdsa::slh_verify::<DefaultSha256>(msg, sig, ctx, pk)
}

/// Verifies an SLH-DSA-SHA2-128s signature through the **internal** interface,
/// i.e. on the raw message `m` (no domain-separation prefix).
///
/// FIPS 205, Algorithm 20 `slh_verify_internal(M, SIG, PK)` (§9.3, p. 36).
/// Returns `false` for any malformed input; never panics.
#[must_use]
pub fn verify_sha2_128s_internal(pk: &[u8; 32], m: &[u8], sig: &[u8]) -> bool {
    slhdsa::slh_verify_internal::<DefaultSha256>(&[m, &[], &[]], sig, pk)
}
