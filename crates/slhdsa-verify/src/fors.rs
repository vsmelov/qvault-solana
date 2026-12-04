//! FORS verification side: FIPS 205 §8.4 (Algorithm 17).
//!
//! Secret-value generation, tree generation and signing (Algorithms 14–16) are
//! not needed by a verifier.

use crate::adrs::{Adrs, FORS_ROOTS};
use crate::hash_sha2::{f, h, t_l};
use crate::params::{A, FORS_SIG_BYTES, K, MD_BYTES, N};
use crate::sha256::Sha256Backend;
use crate::utils::base_2b;

/// Computes a candidate FORS public key from the FORS signature `sig_fors` on the digest `md`.
///
/// FIPS 205, Algorithm 17 `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)` (§8.4, p. 32).
///
/// `adrs` must have type FORS_TREE with tree address and key pair address set
/// (Algorithm 20, lines 14–16); it is modified in place, as in the spec.
/// `sig_fors` is `k` blocks of `sk ‖ AUTH` (Figure 14, p. 29).
///
/// Hash calls: `k·(1 + a) = 182` (F and H) + 1 (T_k) = 183.
pub fn fors_pk_from_sig<B: Sha256Backend>(
    sig_fors: &[u8; FORS_SIG_BYTES],
    md: &[u8; MD_BYTES],
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    // Alg 17, line 1: indices ← base_2b(md, a, k)
    let indices: [u32; K] = base_2b::<A, MD_BYTES, K>(md);
    // DEVIATION: `root` is kept as one contiguous k·n byte string, the input of
    // T_k in line 24; root[i] is its i-th n-byte block.
    let mut root = [0u8; K * N];
    // Alg 17, line 2: for i from 0 to k − 1
    for (i, ((block, root_i), &idx)) in sig_fors
        .chunks_exact((1 + A) * N)
        .zip(root.chunks_exact_mut(N))
        .zip(&indices)
        .enumerate()
    {
        // Alg 17, line 3: sk ← SIG_FORS.getSK(i)     = SIG_FORS[i·(a + 1)·n : (i·(a + 1) + 1)·n]
        // Alg 17, line 7: auth ← SIG_FORS.getAUTH(i) = SIG_FORS[(i·(a + 1) + 1)·n : (i + 1)·(a + 1)·n]
        let (sk, auth) = block.split_at(N);
        adrs.set_tree_height(0); // Alg 17, line 4
        adrs.set_tree_index(((i as u32) << A) + idx); // Alg 17, line 5: i·2^a + indices[i]  (< k·2^a = 57344)
        let mut node = f::<B>(pk_seed, adrs, sk); // Alg 17, line 6: node[0] ← F(PK.seed, ADRS, sk)

        // Alg 17, line 8: for j from 0 to a − 1
        for (j, auth_j) in auth.chunks_exact(N).take(A).enumerate() {
            adrs.set_tree_height(j as u32 + 1); // Alg 17, line 9
            if (idx >> j) & 1 == 0 {
                // Alg 17, line 10: floor(indices[i] / 2^j) is even
                adrs.set_tree_index(adrs.get_tree_index() / 2); // Alg 17, line 11
                node = h::<B>(pk_seed, adrs, &node, auth_j); // Alg 17, line 12: H(PK.seed, ADRS, node ‖ auth[j])
            } else {
                // Alg 17, line 14. The tree index i·2^(a−j) + floor(indices[i]/2^j) is odd
                // here (j < a, so its parity is bit j of indices[i]), hence ≥ 1.
                adrs.set_tree_index((adrs.get_tree_index() - 1) / 2);
                node = h::<B>(pk_seed, adrs, auth_j, &node); // Alg 17, line 15: H(PK.seed, ADRS, auth[j] ‖ node)
            }
            // Alg 17, line 17: node[0] ← node[1] (implicit: `node` is overwritten)
        }
        root_i.copy_from_slice(&node); // Alg 17, line 19: root[i] ← node[0]
    }

    let mut forspk_adrs = *adrs; // Alg 17, line 21: copy address to create a FORS public-key address
    forspk_adrs.set_type_and_clear(FORS_ROOTS); // Alg 17, line 22
    forspk_adrs.set_key_pair_address(adrs.get_key_pair_address()); // Alg 17, line 23
    t_l::<B>(pk_seed, &forspk_adrs, &root) // Alg 17, lines 24–25: pk ← T_k(PK.seed, forspkADRS, root)
}
