//! Helper functions: FIPS 205 Algorithms 1–4 (§3.1 and §4.4).
//!
//! All functions are total (no panics) for the argument ranges they are
//! called with; the ranges are fixed by compile-time constants.

/// Computes `len2` (Equation 5.3).
///
/// FIPS 205, Algorithm 1 `gen_len2(n, lg_w)` (§3.1, p. 10).
/// Evaluated at compile time only (see `params::LEN2`).
pub const fn gen_len2(n: usize, lg_w: usize) -> usize {
    let w = 1usize << lg_w; // Alg 1, line 1: w ← 2^lg_w
    let len1 = (8 * n).div_ceil(lg_w); // Alg 1, line 2: len1 ← ceil(8n / lg_w)
    let max_checksum = len1 * (w - 1); // Alg 1, line 3
    let mut len2 = 1; // Alg 1, line 4
    let mut capacity = w; // Alg 1, line 5
    while capacity <= max_checksum {
        // Alg 1, lines 6–9
        len2 += 1;
        capacity *= w;
    }
    len2 // Alg 1, line 10
}

/// Converts a big-endian byte string of at most 8 bytes to an integer.
///
/// FIPS 205, Algorithm 2 `toInt(X, n)` (§4.4, p. 15). Here `n = x.len()`.
///
/// DEVIATION: the result is a `u64`, so only `x.len() <= 8` is meaningful
/// (longer inputs keep the low 64 bits). The verify path calls it with 7 and
/// 2 bytes (Algorithm 20, lines 12–13), so the result is exact.
#[inline]
pub fn to_int(x: &[u8]) -> u64 {
    let mut total: u64 = 0; // Alg 2, line 1
    for &byte in x {
        // Alg 2, lines 2–4: total ← 256·total + X[i]
        total = (total << 8) | u64::from(byte);
    }
    total // Alg 2, line 5
}

/// Converts an integer to a big-endian byte string of length `L`.
///
/// FIPS 205, Algorithm 3 `toByte(x, n)` (§4.4, p. 15), with `n = L` fixed at
/// compile time.
#[inline]
pub fn to_byte<const L: usize>(x: u64) -> [u8; L] {
    let mut s = [0u8; L];
    let mut total = x; // Alg 3, line 1
    let mut i = 0;
    while i < L {
        // Alg 3, lines 2–5: S[n−1−i] ← total mod 256; total ← total ≫ 8
        s[L - 1 - i] = (total & 0xff) as u8;
        total >>= 8;
        i += 1;
    }
    s // Alg 3, line 6
}

/// Computes the base-2^B representation of `x`: `OUT` integers in `[0, 2^B − 1]`.
///
/// FIPS 205, Algorithm 4 `base_2b(X, b, out_len)` (§4.4, p. 16), with
/// `b = B` and `out_len = OUT` fixed at compile time.
///
/// The precondition `|X| ≥ ceil(out_len·b / 8)` is enforced at compile time,
/// so the byte index `in` never leaves `x`.
#[inline]
pub fn base_2b<const B: usize, const XLEN: usize, const OUT: usize>(x: &[u8; XLEN]) -> [u32; OUT] {
    const { assert!(B >= 1 && B <= 24 && XLEN * 8 >= OUT * B) };
    let mask: u32 = (1u32 << B) - 1;
    let mut out = [0u32; OUT];
    let mut inp = 0usize; // Alg 4, line 1
    let mut bits = 0usize; // Alg 4, line 2
    let mut total: u32 = 0; // Alg 4, line 3
    for o in out.iter_mut() {
        // Alg 4, line 4
        while bits < B {
            // Alg 4, lines 5–9: total ← (total ≪ 8) + X[in]; in ← in + 1; bits ← bits + 8
            // DEVIATION: `total` is a u32 and the shift drops high bits. Only the
            // low `bits ≤ b + 7 ≤ 31` bits are ever read (§4.4, p. 16 notes that a
            // (b + 7)-bit integer suffices), so this is equivalent.
            total = (total << 8) | u32::from(x[inp]);
            inp += 1;
            bits += 8;
        }
        bits -= B; // Alg 4, line 10
        *o = (total >> bits) & mask; // Alg 4, line 11: baseb[out] ← (total ≫ bits) mod 2^b
    }
    out // Alg 4, line 13
}

/// Views a slice of exactly `L` bytes as `&[u8; L]` (Rust plumbing, not in FIPS 205).
///
/// Every caller passes a sub-slice whose length is `L` by construction: a
/// `chunks_exact(L)` item, or a constant-bounds sub-range of a fixed-size array.
/// The mismatch arm is therefore unreachable; no input can trigger it, because
/// the only input-dependent length (`|SIG|`) is checked before any slicing
/// (Algorithm 20, line 1).
#[inline(always)]
pub(crate) fn as_array<const L: usize>(s: &[u8]) -> &[u8; L] {
    match s.try_into() {
        Ok(a) => a,
        Err(_) => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen_len2_matches_table() {
        // §5, p. 17: for lg_w = 4, len2 = 3 for n = 16, 24, 32.
        assert_eq!(gen_len2(16, 4), 3);
        assert_eq!(gen_len2(24, 4), 3);
        assert_eq!(gen_len2(32, 4), 3);
    }

    #[test]
    fn to_int_to_byte_roundtrip() {
        assert_eq!(to_int(&[0x01, 0x02]), 0x0102);
        assert_eq!(to_byte::<3>(0x010203), [1, 2, 3]);
        assert_eq!(to_byte::<2>(0x010203), [2, 3]);
        assert_eq!(to_int(&to_byte::<8>(u64::MAX)), u64::MAX);
    }

    #[test]
    fn base_2b_examples() {
        assert_eq!(base_2b::<4, 2, 4>(&[0xab, 0xcd]), [0xa, 0xb, 0xc, 0xd]);
        assert_eq!(base_2b::<12, 3, 2>(&[0xab, 0xcd, 0xef]), [0xabc, 0xdef]);
        assert_eq!(base_2b::<4, 2, 3>(&[0x12, 0x30]), [1, 2, 3]);
    }
}
