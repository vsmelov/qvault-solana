//! Hypertree verification: FIPS 205 §7.2 (Algorithm 13).
//!
//! Hypertree signing (Algorithm 12) is not needed by a verifier.

use crate::adrs::Adrs;
use crate::params::{D, HP, HT_SIG_BYTES, N, XMSS_SIG_BYTES};
use crate::sha256::Sha256Backend;
use crate::utils::as_array;
use crate::xmss::xmss_pk_from_sig;

/// `SIG_HT.getXMSSSignature(j)` = `SIG_HT[j·(h' + len)·n : (j + 1)·(h' + len)·n]`
/// (Algorithm 13, lines 3 and 10; Figure 13, p. 26). Requires `j < d`.
#[inline(always)]
fn get_xmss_signature(sig_ht: &[u8; HT_SIG_BYTES], j: usize) -> &[u8; XMSS_SIG_BYTES] {
    as_array::<XMSS_SIG_BYTES>(&sig_ht[j * XMSS_SIG_BYTES..(j + 1) * XMSS_SIG_BYTES])
}

/// Verifies the hypertree signature `sig_ht` on the n-byte message `m`.
///
/// FIPS 205, Algorithm 13 `ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)`
/// (§7.2, p. 28).
///
/// `idx_tree < 2^(h − h')` and `idx_leaf < 2^h'` (Algorithm 20, lines 12–13).
///
/// Hash calls: `d = 7` times those of Algorithm 11.
#[must_use]
pub fn ht_verify<B: Sha256Backend>(
    m: &[u8; N],
    sig_ht: &[u8; HT_SIG_BYTES],
    pk_seed: &[u8; N],
    idx_tree: u64,
    idx_leaf: u32,
    pk_root: &[u8; N],
) -> bool {
    let mut adrs = Adrs::new(); // Alg 13, line 1: ADRS ← toByte(0, 32)
    adrs.set_tree_address(idx_tree); // Alg 13, line 2
    let sig_tmp = get_xmss_signature(sig_ht, 0); // Alg 13, line 3
    let mut node = xmss_pk_from_sig::<B>(idx_leaf, sig_tmp, m, pk_seed, &mut adrs); // Alg 13, line 4

    let mut idx_tree = idx_tree;
    for j in 1..D {
        // Alg 13, line 5
        let idx_leaf = (idx_tree % (1u64 << HP)) as u32; // Alg 13, line 6: idx_leaf ← idx_tree mod 2^h'
        idx_tree >>= HP; // Alg 13, line 7: remove the least significant h' bits
        adrs.set_layer_address(j as u8); // Alg 13, line 8 (j < d = 7 fits one byte)
        adrs.set_tree_address(idx_tree); // Alg 13, line 9
        let sig_tmp = get_xmss_signature(sig_ht, j); // Alg 13, line 10: SIG_tmp ← SIG_HT.getXMSSSignature(j)
        node = xmss_pk_from_sig::<B>(idx_leaf, sig_tmp, &node, pk_seed, &mut adrs);
        // Alg 13, line 11
    }
    // Alg 13, lines 13–17: return node = PK.root.
    // Only public data is compared, so a variable-time comparison is fine.
    node == *pk_root
}
