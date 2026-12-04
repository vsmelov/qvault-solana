//! Parameter set SLH-DSA-SHA2-128s.
//!
//! FIPS 205, Table 2 (§11, p. 43) for `n, h, d, h', a, k, lg_w, m`;
//! Equations 5.1–5.4 (§5, p. 17) for `w, len1, len2, len`;
//! Algorithm 20 (§9.3, p. 36), lines 1 and 9–13, for the signature and digest layout.
//!
//! Only this one parameter set is implemented, so every size is a compile-time
//! constant and the verify path works on fixed-size arrays (no allocation).

use crate::utils::gen_len2;

/// Security parameter `n` in bytes (Table 2).
pub const N: usize = 16;
/// Total hypertree height `h` (Table 2).
pub const H: usize = 63;
/// Number of hypertree layers `d` (Table 2).
pub const D: usize = 7;
/// Height of one XMSS tree `h' = h / d` (Table 2).
pub const HP: usize = 9;
/// Height of one FORS tree `a` (Table 2).
pub const A: usize = 12;
/// Number of FORS trees `k` (Table 2).
pub const K: usize = 14;
/// Bits per WOTS+ chain digit `lg_w` (Table 2).
pub const LG_W: usize = 4;
/// Message digest length `m` in bytes (Table 2).
pub const M: usize = 30;

/// `w = 2^lg_w` (Equation 5.1, §5, p. 17).
pub const W: usize = 1 << LG_W;
/// `len1 = ceil(8n / lg_w)` (Equation 5.2, §5, p. 17).
pub const LEN1: usize = (8 * N).div_ceil(LG_W);
/// `len2` (Equation 5.3, §5, p. 17), computed with Algorithm 1 at compile time.
pub const LEN2: usize = gen_len2(N, LG_W);
/// `len = len1 + len2` (Equation 5.4, §5, p. 17).
pub const LEN: usize = LEN1 + LEN2;

/// Public key size `2n` = `PK.seed ‖ PK.root` (Figure 16, §9.1, p. 33).
pub const PK_BYTES: usize = 2 * N;
/// WOTS+ signature size `len·n` (§5.2).
pub const WOTS_SIG_BYTES: usize = LEN * N;
/// XMSS signature size `(h' + len)·n` (Figure 11, §6, p. 22).
pub const XMSS_SIG_BYTES: usize = (HP + LEN) * N;
/// FORS signature size `k(1 + a)·n` (Figure 14, §8, p. 29).
pub const FORS_SIG_BYTES: usize = K * (1 + A) * N;
/// Hypertree signature size `(h + d·len)·n` (Figure 13, §7, p. 26).
pub const HT_SIG_BYTES: usize = (H + D * LEN) * N;
/// SLH-DSA signature size `(1 + k(1 + a) + h + d·len)·n` (Algorithm 20, line 1; Figure 17).
pub const SIG_BYTES: usize = N + FORS_SIG_BYTES + HT_SIG_BYTES;

/// `ceil(k·a / 8)`: bytes of the digest that select FORS leaves (Algorithm 20, line 9).
pub const MD_BYTES: usize = (K * A).div_ceil(8);
/// `ceil((h − h/d) / 8)`: bytes of the digest that give `idx_tree` (Algorithm 20, line 10).
pub const TREE_IDX_BYTES: usize = (H - H / D).div_ceil(8);
/// `ceil(h / (8d))`: bytes of the digest that give `idx_leaf` (Algorithm 20, line 11).
pub const LEAF_IDX_BYTES: usize = HP.div_ceil(8);
/// `ceil(len2 · lg_w / 8)`: bytes of the shifted WOTS+ checksum (Algorithm 8, line 7).
pub const CSUM_BYTES: usize = (LEN2 * LG_W).div_ceil(8);

// Compile-time cross-checks against the published values of Table 2 (§11, p. 43)
// and the derived values stated in §5, p. 17.
const _: () = assert!(HP * D == H);
const _: () = assert!(W == 16 && LEN1 == 32 && LEN2 == 3 && LEN == 35);
const _: () = assert!(SIG_BYTES == 7856 && PK_BYTES == 32);
const _: () = assert!(MD_BYTES + TREE_IDX_BYTES + LEAF_IDX_BYTES == M);
const _: () = assert!(MD_BYTES == 21 && TREE_IDX_BYTES == 7 && LEAF_IDX_BYTES == 2);
// idx_tree has h − h/d = 54 bits: it fits the 8-byte tree address of the
// compressed ADRS (§11.2, p. 45) and a u64.
const _: () = assert!(H - HP <= 64);
