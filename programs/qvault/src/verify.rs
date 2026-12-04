//! Signature verification backend (SPEC-qvault-solana-v1 §1, §2).
//!
//! The vault signs a 32-byte digest (see `digest.rs`) with pure SLH-DSA and
//! an empty context, i.e. FIPS 205, Algorithm 24 `slh_verify(M, SIG, ctx, PK)`
//! (§10.3, p. 41) with `M = digest` and `ctx = ""`. Algorithm 24, line 4 then
//! forms `M' = toByte(0, 1) ‖ toByte(0, 1) ‖ M` and line 5 calls
//! `slh_verify_internal` (Algorithm 20 (§9.3, p. 36)). Both steps are done by
//! stream 4's `slhdsa_verify::verify_sha2_128s`, which never panics and
//! returns `false` for any malformed input.
//!
//! The `mock-verify` feature swaps in a cheap stand-in for development only.

use crate::constants::{ALG_SLH_DSA_SHA2_128S, PK_LEN, SIG_LEN};

/// Verifies `sig` over the 32-byte `digest` under `pk` for `algorithm`.
///
/// Pure FIPS 205 `slh_verify` with an empty context
/// (FIPS 205, Algorithm 24 (§10.3, p. 41)). Unknown algorithm ids and wrong
/// lengths return `false`.
#[cfg(not(feature = "mock-verify"))]
pub fn verify_signature(algorithm: u16, pk: &[u8; PK_LEN], digest: &[u8; 32], sig: &[u8]) -> bool {
    match algorithm {
        ALG_SLH_DSA_SHA2_128S => sig.len() == SIG_LEN && slhdsa_verify::verify_sha2_128s(pk, digest, sig),
        _ => false,
    }
}

/// Domain tag of the mock signature (development builds only).
#[cfg(feature = "mock-verify")]
pub const MOCK_SIG_DOMAIN: &[u8] = b"QVAULT-MOCK-SIG";

/// DEVIATION (development only, `mock-verify` feature, SPEC §2): NOT a
/// signature check. Accepts iff `sig.len() == SIG_LEN` and
/// `sig[..32] == SHA-256("QVAULT-MOCK-SIG" ‖ pk ‖ digest)`. Anyone who knows
/// the public key can forge this, so a mock build must never be deployed.
/// It exists so that every non-crypto path of the program (digest binding,
/// nonce, deadline, CPI account checks, buffers) can be tested before the
/// real verifier is wired in.
#[cfg(feature = "mock-verify")]
pub fn verify_signature(algorithm: u16, pk: &[u8; PK_LEN], digest: &[u8; 32], sig: &[u8]) -> bool {
    anchor_lang::prelude::msg!("WARNING: mock-verify build, signatures are NOT checked");
    if algorithm != ALG_SLH_DSA_SHA2_128S || sig.len() != SIG_LEN {
        return false;
    }
    let expected = solana_sha256_hasher::hashv(&[MOCK_SIG_DOMAIN, pk, digest]).to_bytes();
    sig[..32] == expected
}
