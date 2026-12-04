//! WOTS+ verification side: FIPS 205 §5 (Algorithms 5 and 8).
//!
//! Key generation and signing (Algorithms 6–7) are not needed by a verifier.

use crate::adrs::{Adrs, WOTS_PK};
use crate::hash_sha2::{f, t_l};
use crate::params::{CSUM_BYTES, LEN, LEN1, LEN2, LG_W, N, W, WOTS_SIG_BYTES};
use crate::sha256::Sha256Backend;
use crate::utils::{base_2b, to_byte};

/// Chaining function: applies F `s` times to `x`, starting at chain index `i`.
///
/// FIPS 205, Algorithm 5 `chain(X, i, s, PK.seed, ADRS)` (§5, p. 18).
///
/// Hash calls: `s`. `x` is the n-byte start value (a signature block).
#[inline]
pub fn chain<B: Sha256Backend>(x: &[u8], i: u32, s: u32, pk_seed: &[u8; N], adrs: &mut Adrs) -> [u8; N] {
    // Alg 5, line 1: tmp ← X
    let mut tmp = [0u8; N];
    for (t, b) in tmp.iter_mut().zip(x) {
        *t = *b;
    }
    // Alg 5, lines 2–5: for j from i to i + s − 1
    for j in i..i + s {
        adrs.set_hash_address(j); // Alg 5, line 3
        tmp = f::<B>(pk_seed, adrs, &tmp); // Alg 5, line 4: tmp ← F(PK.seed, ADRS, tmp)
    }
    tmp // Alg 5, line 6
}

/// Computes a candidate WOTS+ public key from a signature `sig` on the n-byte message `m`.
///
/// FIPS 205, Algorithm 8 `wots_pkFromSig(sig, M, PK.seed, ADRS)` (§5.3, p. 21).
///
/// `adrs` must have type WOTS_HASH with layer, tree and key pair address set;
/// the chain and hash address words are overwritten (as in the spec, ADRS is
/// passed by reference, §4.2 p. 11).
///
/// Hash calls: `Σ_i (w − 1 − msg[i])` (F, between 0 and `len·(w−1) = 525`) + 1 (T_len).
pub fn wots_pk_from_sig<B: Sha256Backend>(
    sig: &[u8; WOTS_SIG_BYTES],
    m: &[u8; N],
    pk_seed: &[u8; N],
    adrs: &mut Adrs,
) -> [u8; N] {
    let mut csum: u32 = 0; // Alg 8, line 1
    let msg1: [u32; LEN1] = base_2b::<LG_W, N, LEN1>(m); // Alg 8, line 2: msg ← base_2b(M, lg_w, len1)
    for &d in &msg1 {
        // Alg 8, lines 3–5: csum ← csum + w − 1 − msg[i]   (d ≤ w − 1, no underflow)
        csum += (W as u32 - 1) - d;
    }
    // Alg 8, line 6: csum ← csum ≪ ((8 − ((len2·lg_w) mod 8)) mod 8)   (= 4 for lg_w = 4)
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8;
    // Alg 8, line 7: msg ← msg ‖ base_2b(toByte(csum, ceil(len2·lg_w / 8)), lg_w, len2)
    let msg2: [u32; LEN2] = base_2b::<LG_W, CSUM_BYTES, LEN2>(&to_byte::<CSUM_BYTES>(u64::from(csum)));
    let mut msg = [0u32; LEN];
    msg[..LEN1].copy_from_slice(&msg1);
    msg[LEN1..].copy_from_slice(&msg2);

    // Alg 8, lines 8–11: tmp[i] ← chain(sig[i], msg[i], w − 1 − msg[i], PK.seed, ADRS)
    // DEVIATION: tmp is kept as one contiguous len·n byte string, which is the
    // input of T_len in line 15; sig[i] / tmp[i] are its n-byte blocks.
    let mut tmp = [0u8; LEN * N];
    for (i, ((out, sig_i), &msg_i)) in tmp.chunks_exact_mut(N).zip(sig.chunks_exact(N)).zip(&msg).enumerate() {
        // Alg 8, line 9
        adrs.set_chain_address(i as u32);
        // Alg 8, line 10 (msg_i ≤ w − 1, so the step count does not underflow)
        out.copy_from_slice(&chain::<B>(sig_i, msg_i, W as u32 - 1 - msg_i, pk_seed, adrs));
    }

    let mut wotspk_adrs = *adrs; // Alg 8, line 12: copy address to create the WOTS+ public-key address
    wotspk_adrs.set_type_and_clear(WOTS_PK); // Alg 8, line 13
    wotspk_adrs.set_key_pair_address(adrs.get_key_pair_address()); // Alg 8, line 14
    t_l::<B>(pk_seed, &wotspk_adrs, &tmp) // Alg 8, lines 15–16: pk_sig ← T_len(PK.seed, wotspkADRS, tmp)
}
