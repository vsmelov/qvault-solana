//! Addresses (ADRS), stored in the 22-byte compressed form ADRSc.
//!
//! FIPS 205 §4.2 (pp. 11–14, Figures 2–9) defines the 32-byte ADRS and §4.3
//! (Table 1, p. 14) its member functions. §11.2 (p. 45, Figure 18, Table 3)
//! defines the compressed address used by every SHA2 parameter set:
//!
//! ```text
//! ADRSc = ADRS[3] ‖ ADRS[8:16] ‖ ADRS[19] ‖ ADRS[20:32]
//!         layer(1)  tree(8)      type(1)    keypair(4) ‖ chain/height(4) ‖ hash/index(4)
//! ```
//!
//! DEVIATION: we never materialise the 32-byte ADRS. FIPS 205 §11.2 explicitly
//! allows implementations of the SHA2 sets to "store addresses in compressed
//! form" with the member functions of Table 3 instead of Table 1, which is
//! what this module does. The hash functions (§11.2.1) consume ADRSc directly.

/// Address type WOTS_HASH (Figure 3, p. 12).
pub const WOTS_HASH: u8 = 0;
/// Address type WOTS_PK (Figure 4, p. 12).
pub const WOTS_PK: u8 = 1;
/// Address type TREE (Figure 5, p. 13).
pub const TREE: u8 = 2;
/// Address type FORS_TREE (Figure 6, p. 13).
pub const FORS_TREE: u8 = 3;
/// Address type FORS_ROOTS (Figure 7, p. 13).
pub const FORS_ROOTS: u8 = 4;
// WOTS_PRF (5) and FORS_PRF (6) are used only for key/signature generation
// (Figures 8–9) and are not needed by the verifier.

/// Length of the compressed address ADRSc (§11.2, p. 45).
pub const ADRSC_BYTES: usize = 22;

/// A compressed address ADRSc (FIPS 205 §11.2, Figure 18, p. 45).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adrs([u8; ADRSC_BYTES]);

impl Default for Adrs {
    fn default() -> Self {
        Self::new()
    }
}

impl Adrs {
    /// `ADRS ← toByte(0, 32)` in compressed form, i.e. 22 zero bytes
    /// (Algorithm 13, line 1; Algorithm 20, line 4).
    #[inline]
    pub const fn new() -> Self {
        Self([0u8; ADRSC_BYTES])
    }

    /// The 22 bytes that the SHA2 hash functions consume (§11.2.1, p. 45–46).
    #[inline]
    pub fn as_bytes(&self) -> &[u8; ADRSC_BYTES] {
        &self.0
    }

    #[inline]
    fn set_word(&mut self, offset: usize, v: u32) {
        self.0[offset..offset + 4].copy_from_slice(&v.to_be_bytes());
    }

    #[inline]
    fn get_word(&self, offset: usize) -> u32 {
        u32::from_be_bytes([
            self.0[offset],
            self.0[offset + 1],
            self.0[offset + 2],
            self.0[offset + 3],
        ])
    }

    /// `ADRS.setLayerAddress(l)`: `ADRSc ← toByte(l, 1) ‖ ADRSc[1:22]`
    /// (Table 3, §11.2, p. 45).
    ///
    /// The layer is `< d = 7`, so one byte holds it exactly.
    #[inline]
    pub fn set_layer_address(&mut self, l: u8) {
        self.0[0] = l;
    }

    /// `ADRS.setTreeAddress(t)`: `ADRSc ← ADRSc[0:1] ‖ toByte(t, 8) ‖ ADRSc[9:22]`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_tree_address(&mut self, t: u64) {
        self.0[1..9].copy_from_slice(&t.to_be_bytes());
    }

    /// `ADRS.setTypeAndClear(Y)`: `ADRSc ← ADRSc[0:9] ‖ toByte(Y, 1) ‖ toByte(0, 12)`
    /// (Table 3, §11.2, p. 45; cf. §4.3, p. 14).
    #[inline]
    pub fn set_type_and_clear(&mut self, y: u8) {
        self.0[9] = y;
        self.0[10..22].fill(0);
    }

    /// `ADRS.setKeyPairAddress(i)`: `ADRSc ← ADRSc[0:10] ‖ toByte(i, 4) ‖ ADRSc[14:22]`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_key_pair_address(&mut self, i: u32) {
        self.set_word(10, i);
    }

    /// `ADRS.getKeyPairAddress()`: `toInt(ADRSc[10:14], 4)` (Table 3, §11.2, p. 45).
    #[inline]
    pub fn get_key_pair_address(&self) -> u32 {
        self.get_word(10)
    }

    /// `ADRS.setChainAddress(i)`: `ADRSc ← ADRSc[0:14] ‖ toByte(i, 4) ‖ ADRSc[18:22]`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_chain_address(&mut self, i: u32) {
        self.set_word(14, i);
    }

    /// `ADRS.setTreeHeight(z)`: same bytes as the chain address, `ADRSc[14:18]`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_tree_height(&mut self, z: u32) {
        self.set_word(14, z);
    }

    /// `ADRS.setHashAddress(i)`: `ADRSc ← ADRSc[0:18] ‖ toByte(i, 4)`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_hash_address(&mut self, i: u32) {
        self.set_word(18, i);
    }

    /// `ADRS.setTreeIndex(i)`: same bytes as the hash address, `ADRSc[18:22]`
    /// (Table 3, §11.2, p. 45).
    #[inline]
    pub fn set_tree_index(&mut self, i: u32) {
        self.set_word(18, i);
    }

    /// `ADRS.getTreeIndex()`: `toInt(ADRSc[18:22], 4)` (Table 3, §11.2, p. 45).
    #[inline]
    pub fn get_tree_index(&self) -> u32 {
        self.get_word(18)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_figure_18() {
        let mut a = Adrs::new();
        a.set_layer_address(0x11);
        a.set_tree_address(0x2233_4455_6677_8899);
        a.set_type_and_clear(FORS_TREE);
        a.set_key_pair_address(0xaabb_ccdd);
        a.set_tree_height(0x0102_0304);
        a.set_tree_index(0x0506_0708);
        assert_eq!(
            a.as_bytes(),
            &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 3, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(a.get_key_pair_address(), 0xaabb_ccdd);
        assert_eq!(a.get_tree_index(), 0x0506_0708);
        a.set_type_and_clear(TREE);
        assert_eq!(&a.as_bytes()[9..], &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(a.as_bytes()[0], 0x11);
    }
}
