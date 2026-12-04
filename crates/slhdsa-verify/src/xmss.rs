//! XMSS verification side: FIPS 205 §6.3 (Algorithm 11).
//!
//! Tree generation and signing (Algorithms 9–10) are not needed by a verifier.

use crate::adrs::{Adrs, TREE, WOTS_HASH};
use crate::hash_sha2::h;
use crate::params::{HP, N, WOTS_SIG_BYTES, XMSS_SIG_BYTES};
use crate::sha256::Sha256Backend;
use crate::utils::as_array;
use crate::wots::wots_pk_from_sig;

/// Computes a candidate XMSS root from the XMSS signature `sig_xmss` on the n-byte message `m`.
///
/// FIPS 205, Algorithm 11 `xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)` (§6.3, p. 25).
///
/// `idx < 2^h'` is the leaf index; `adrs` must carry the layer and tree address
/// of the XMSS tree (it is modified in place, as in the spec).
/// `sig_xmss = sig ‖ AUTH` (Figure 11, p. 22).
///
/// Hash calls: those of Algorithm 8, plus `h' = 9` (H).
pub fn xmss_pk_from_sig<B: Sha256Backend>(
    idx: u32,
    sig_xmss: &[u8; XMSS_SIG_BYTES],
    m: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    // Alg 11, lines 1–2: compute the WOTS+ pk from the WOTS+ signature.
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_key_pair_address(idx);
    // Alg 11, line 3: sig ← SIG_XMSS.getWOTSSig()   = SIG_XMSS[0 : len·n]
    // Alg 11, line 4: AUTH ← SIG_XMSS.getXMSSAUTH() = SIG_XMSS[len·n : (len + h')·n]
    let (sig, auth) = sig_xmss.split_at(WOTS_SIG_BYTES);
    // Alg 11, line 5: node[0] ← wots_pkFromSig(sig, M, PK.seed, ADRS)
    let mut node = wots_pk_from_sig::<B>(as_array::<WOTS_SIG_BYTES>(sig), m, pk_seed, adrs);

    // Alg 11, lines 6–7: compute the root from the WOTS+ pk and AUTH.
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    // Alg 11, line 8: for k from 0 to h' − 1
    for (k, auth_k) in auth.chunks_exact(N).take(HP).enumerate() {
        adrs.set_tree_height(k as u32 + 1); // Alg 11, line 9
        if (idx >> k) & 1 == 0 {
            // Alg 11, line 10: floor(idx / 2^k) is even
            adrs.set_tree_index(adrs.get_tree_index() / 2); // Alg 11, line 11
            node = h::<B>(pk_seed, adrs, &node, auth_k); // Alg 11, line 12: H(PK.seed, ADRS, node ‖ AUTH[k])
        } else {
            // Alg 11, line 14. The tree index is odd here (its parity is bit k of idx), so ≥ 1.
            adrs.set_tree_index((adrs.get_tree_index() - 1) / 2);
            node = h::<B>(pk_seed, adrs, auth_k, &node); // Alg 11, line 15: H(PK.seed, ADRS, AUTH[k] ‖ node)
        }
        // Alg 11, line 17: node[0] ← node[1] (implicit: `node` is overwritten)
    }
    node // Alg 11, line 19
}
