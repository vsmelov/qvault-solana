//! SLH-DSA verification: internal (FIPS 205 §9.3, Algorithm 20) and pure
//! external (§10.3, Algorithm 24) interfaces.
//!
//! Key generation, signing (Algorithms 18–19, 21–23) and pre-hash verification
//! (HashSLH-DSA, Algorithm 25) are out of scope for this crate.

use crate::adrs::{Adrs, FORS_TREE};
use crate::fors::fors_pk_from_sig;
use crate::hash_sha2::{h_msg, MsgParts};
use crate::hypertree::ht_verify;
use crate::params::{
    FORS_SIG_BYTES, H, HP, HT_SIG_BYTES, LEAF_IDX_BYTES, MD_BYTES, N, PK_BYTES, SIG_BYTES, TREE_IDX_BYTES,
};
use crate::sha256::Sha256Backend;
use crate::utils::{as_array, to_int};

/// Verifies an SLH-DSA signature `sig` on the message `M = m[0] ‖ m[1] ‖ m[2]`
/// under the public key `pk = PK.seed ‖ PK.root`.
///
/// FIPS 205, Algorithm 20 `slh_verify_internal(M, SIG, PK)` (§9.3, p. 36).
///
/// Returns `false` (never panics) for a signature of the wrong length.
///
/// Hash calls: 2 (H_msg) + 183 (FORS) + 7·(1 + 9) + Σ WOTS+ chain steps
/// = 255 + chain steps. Per layer the chain steps are `csum + 45 − digitsum16(csum)`
/// with `csum ∈ [0, 480]`, i.e. 45 ..= 510, so a verify makes 570 ..= 3825 calls
/// (≈ 2,130 on average for random digests).
#[must_use]
pub fn slh_verify_internal<B: Sha256Backend>(m: &MsgParts<'_>, sig: &[u8], pk: &[u8; PK_BYTES]) -> bool {
    // Alg 20, lines 1–3: if |SIG| ≠ (1 + k(1 + a) + h + d·len)·n then return false
    let sig: &[u8; SIG_BYTES] = match sig.try_into() {
        Ok(s) => s,
        Err(_) => return false,
    };
    // PK = (PK.seed, PK.root) (Figure 16, §9.1, p. 33)
    let pk_seed: &[u8; N] = as_array::<N>(&pk[..N]);
    let pk_root: &[u8; N] = as_array::<N>(&pk[N..]);

    // Alg 20, line 4: ADRS ← toByte(0, 32)
    let mut adrs = Adrs::new();
    // Alg 20, line 5: R ← SIG.getR() = SIG[0 : n]
    let r: &[u8; N] = as_array::<N>(&sig[..N]);
    // Alg 20, line 6: SIG_FORS ← SIG.getSIG_FORS() = SIG[n : (1 + k(1 + a))·n]
    let sig_fors: &[u8; FORS_SIG_BYTES] = as_array::<FORS_SIG_BYTES>(&sig[N..N + FORS_SIG_BYTES]);
    // Alg 20, line 7: SIG_HT ← SIG.getSIG_HT() = SIG[(1 + k(1 + a))·n : (1 + k(1 + a) + h + d·len)·n]
    let sig_ht: &[u8; HT_SIG_BYTES] = as_array::<HT_SIG_BYTES>(&sig[N + FORS_SIG_BYTES..]);

    // Alg 20, line 8: digest ← H_msg(R, PK.seed, PK.root, M)
    let digest = h_msg::<B>(r, pk_seed, pk_root, m);
    // Alg 20, line 9: md ← digest[0 : ceil(k·a / 8)]
    let md: &[u8; MD_BYTES] = as_array::<MD_BYTES>(&digest[..MD_BYTES]);
    // Alg 20, line 10: tmp_idx_tree ← next ceil((h − h/d) / 8) bytes
    let tmp_idx_tree = &digest[MD_BYTES..MD_BYTES + TREE_IDX_BYTES];
    // Alg 20, line 11: tmp_idx_leaf ← next ceil(h / 8d) bytes
    let tmp_idx_leaf = &digest[MD_BYTES + TREE_IDX_BYTES..MD_BYTES + TREE_IDX_BYTES + LEAF_IDX_BYTES];
    // Alg 20, line 12: idx_tree ← toInt(tmp_idx_tree, ceil((h − h/d) / 8)) mod 2^(h − h/d)
    let idx_tree: u64 = to_int(tmp_idx_tree) % (1u64 << (H - HP));
    // Alg 20, line 13: idx_leaf ← toInt(tmp_idx_leaf, ceil(h / 8d)) mod 2^(h/d)
    let idx_leaf: u32 = (to_int(tmp_idx_leaf) % (1u64 << HP)) as u32;

    adrs.set_tree_address(idx_tree); // Alg 20, line 14
    adrs.set_type_and_clear(FORS_TREE); // Alg 20, line 15
    adrs.set_key_pair_address(idx_leaf); // Alg 20, line 16
    let pk_fors = fors_pk_from_sig::<B>(sig_fors, md, pk_seed, &mut adrs); // Alg 20, line 17
    ht_verify::<B>(&pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root) // Alg 20, line 18
}

/// Verifies a pure SLH-DSA signature `sig` on message `m` with context string `ctx`.
///
/// FIPS 205, Algorithm 24 `slh_verify(M, SIG, ctx, PK)` (§10.3, p. 41).
///
/// Returns `false` (never panics) if `|ctx| > 255` or the signature is invalid.
#[must_use]
pub fn slh_verify<B: Sha256Backend>(m: &[u8], sig: &[u8], ctx: &[u8], pk: &[u8; PK_BYTES]) -> bool {
    // Alg 24, lines 1–3: if |ctx| > 255 then return false
    let ctx_len: u8 = match u8::try_from(ctx.len()) {
        Ok(l) => l,
        Err(_) => return false,
    };
    // Alg 24, line 4: M′ ← toByte(0, 1) ‖ toByte(|ctx|, 1) ‖ ctx ‖ M
    // DEVIATION: M′ is passed as fragments [toByte(0,1) ‖ toByte(|ctx|,1), ctx, M]
    // and hashed in place by H_msg (see `hash_sha2::MsgParts`); same bytes, no copy.
    let prefix = [0u8, ctx_len];
    // Alg 24, line 5: return slh_verify_internal(M′, SIG, PK)
    slh_verify_internal::<B>(&[&prefix, ctx, m], sig, pk)
}
