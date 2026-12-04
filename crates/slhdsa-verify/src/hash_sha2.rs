//! SHA2 instantiation of the SLH-DSA hash functions for security category 1
//! (SLH-DSA-SHA2-128s/128f).
//!
//! FIPS 205 §11.2.1 (pp. 45–46), with ADRSc from §11.2 (p. 45) and MGF1 from
//! RFC 8017 Appendix B.2.1 (referenced in §11.2, p. 44):
//!
//! ```text
//! H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R ‖ PK.seed ‖ SHA-256(R ‖ PK.seed ‖ PK.root ‖ M), m)
//! F(PK.seed, ADRS, M1)          = Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ M1))
//! H(PK.seed, ADRS, M2)          = Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ M2))
//! T_l(PK.seed, ADRS, M)         = Trunc_n(SHA-256(PK.seed ‖ toByte(0, 64 − n) ‖ ADRSc ‖ M))
//! ```
//!
//! PRF and PRF_msg (also in §11.2.1) are used only for key generation and
//! signing and are deliberately not implemented in this verify-only crate.
//!
//! Every function hands the *complete* input to the backend as a list of parts
//! (the zero padding `toByte(0, 64 − n)` included). No SHA-256 midstate is
//! precomputed, so the Solana `sol_sha256` syscall backend, which cannot resume
//! from a midstate, computes exactly the same values as the native backend.
//!
//! Hash calls per function (one call = one SHA-256 evaluation):
//! F, H, T_l: 1 call each. H_msg: 2 calls (the inner SHA-256 plus one MGF1 block,
//! because m = 30 ≤ 32).

use crate::adrs::Adrs;
use crate::params::{M, N};
use crate::sha256::Sha256Backend;

/// `toByte(0, 64 − n)`: the zero block that pads PK.seed to one SHA-256 block.
const ZERO_PAD: [u8; 64 - N] = [0u8; 64 - N];

/// A message given as three fragments hashed as `m[0] ‖ m[1] ‖ m[2]`.
///
/// DEVIATION: FIPS 205 passes `M′ = toByte(0, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖ M`
/// (Algorithm 24, line 4) as one byte string. We pass the fragments instead so
/// that `M′` is never copied into a buffer (no allocation, no size limit).
/// SHA-256 of the concatenated fragments is the same value, so H_msg is
/// unchanged. The internal interface uses `[M, b"", b""]`.
pub type MsgParts<'a> = [&'a [u8]; 3];

#[inline(always)]
fn trunc_n(x: [u8; 32]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&x[..N]);
    out
}

/// `H_msg(R, PK.seed, PK.root, M)` for security category 1: returns `m = 30` bytes.
///
/// FIPS 205 §11.2.1 (p. 45); MGF1 per RFC 8017 Appendix B.2.1 with SHA-256.
pub fn h_msg<B: Sha256Backend>(r: &[u8; N], pk_seed: &[u8; N], pk_root: &[u8; N], m: &MsgParts<'_>) -> [u8; M] {
    // Inner digest SHA-256(R ‖ PK.seed ‖ PK.root ‖ M).
    let inner = B::hash(&[r, pk_seed, pk_root, m[0], m[1], m[2]]);
    // MGF1-SHA-256(mgfSeed = R ‖ PK.seed ‖ inner, maskLen = m) (RFC 8017 B.2.1):
    // T ← T ‖ SHA-256(mgfSeed ‖ I2OSP(counter, 4)) for counter = 0 .. ceil(m/32) − 1,
    // output the leading m bytes of T.
    let mut out = [0u8; M];
    for (counter, block) in (0u32..).zip(out.chunks_mut(32)) {
        let t = B::hash(&[r, pk_seed, &inner, &counter.to_be_bytes()]);
        block.copy_from_slice(&t[..block.len()]);
    }
    out
}

/// `F(PK.seed, ADRS, M1)` for security category 1.
///
/// FIPS 205 §11.2.1 (p. 46). `m1` is the n-byte input; every caller passes
/// exactly `n` bytes (a chain value or a FORS secret value from the signature).
#[inline]
pub fn f<B: Sha256Backend>(pk_seed: &[u8; N], adrs: &Adrs, m1: &[u8]) -> [u8; N] {
    trunc_n(B::hash(&[pk_seed, &ZERO_PAD, adrs.as_bytes(), m1]))
}

/// `H(PK.seed, ADRS, M2)` for security category 1, with `M2 = left ‖ right`.
///
/// FIPS 205 §11.2.1 (p. 46).
///
/// DEVIATION: the 2n-byte input `M2` is passed as its two n-byte halves, which
/// is how both callers form it (`node ‖ AUTH[j]` or `AUTH[j] ‖ node`, Algorithm 11
/// lines 12/15 and Algorithm 17 lines 12/15); the hashed bytes are identical.
#[inline]
pub fn h<B: Sha256Backend>(pk_seed: &[u8; N], adrs: &Adrs, left: &[u8], right: &[u8]) -> [u8; N] {
    trunc_n(B::hash(&[pk_seed, &ZERO_PAD, adrs.as_bytes(), left, right]))
}

/// `T_l(PK.seed, ADRS, M)` for security category 1, `M` of `l·n` bytes.
///
/// FIPS 205 §11.2.1 (p. 46). Called with `l = len = 35` (WOTS+ public key,
/// Algorithm 8 line 15) and `l = k = 14` (FORS public key, Algorithm 17 line 24).
#[inline]
pub fn t_l<B: Sha256Backend>(pk_seed: &[u8; N], adrs: &Adrs, m: &[u8]) -> [u8; N] {
    trunc_n(B::hash(&[pk_seed, &ZERO_PAD, adrs.as_bytes(), m]))
}
