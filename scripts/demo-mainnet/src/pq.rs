//! The vault's SLH-DSA-SHA2-128s key: loading, signing, export.
//!
//! Key file format (shared with the project's Python signer `qvault_keys.py`):
//! JSON with `"seed": "0x<32 bytes>"` and `"pk": "0x<32 bytes>"`.
//! Derivation: `HKDF-SHA256(ikm = seed, salt = empty, info = "QVault
//! SLH-DSA-SHA2-128s v1", L = 48)` (RFC 5869) → `SK.seed ‖ SK.prf ‖ PK.seed`
//! (16 bytes each) → `slh_keygen_internal` (FIPS 205, Algorithm 18 (§9.1, p. 34)).
//! The derived public key must equal the stored `pk`, otherwise loading fails.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use slh_dsa::{Sha2_128s, SigningKey, VerifyingKey};

/// HKDF `info` string of the QVault key derivation.
pub const KDF_INFO: &[u8] = b"QVault SLH-DSA-SHA2-128s v1";
/// SLH-DSA-SHA2-128s signature length (FIPS 205, Table 2 (§11, p. 43)).
pub const SIG_LEN: usize = 7_856;

/// HKDF-SHA256, RFC 5869 §2.2 (extract, empty salt = 32 zero bytes) and §2.3 (expand).
fn hkdf_sha256(ikm: &[u8], info: &[u8], len: usize) -> Vec<u8> {
    let mut ext = <Hmac<Sha256> as Mac>::new_from_slice(&[0u8; 32]).unwrap();
    ext.update(ikm);
    let prk = ext.finalize().into_bytes();
    let (mut okm, mut t, mut counter) = (Vec::new(), Vec::new(), 1u8);
    while okm.len() < len {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&prk).unwrap();
        m.update(&t);
        m.update(info);
        m.update(&[counter]);
        t = m.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter += 1;
    }
    okm.truncate(len);
    okm
}

fn json_hex_field(json: &str, field: &str) -> Result<Vec<u8>, String> {
    let key = format!("\"{field}\"");
    let at = json.find(&key).ok_or(format!("key file: no \"{field}\""))?;
    let rest = &json[at + key.len()..];
    let open = rest.find('"').ok_or("key file: malformed")? + 1;
    let close = rest[open..].find('"').ok_or("key file: malformed")? + open;
    let hex = rest[open..close].trim_start_matches("0x");
    decode_hex(hex)
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The vault key. Never printed; only `pk` is public.
pub struct VaultKey {
    sk: SigningKey<Sha2_128s>,
    pub pk: [u8; 32],
}

impl VaultKey {
    pub fn load(path: &str) -> Result<Self, String> {
        let json = std::fs::read_to_string(path).map_err(|e| format!("read vault key: {e}"))?;
        let seed = json_hex_field(&json, "seed")?;
        if seed.len() != 32 {
            return Err("vault key: seed must be 32 bytes".into());
        }
        let stored_pk = json_hex_field(&json, "pk")?;
        let okm = hkdf_sha256(&seed, KDF_INFO, 48);
        // FIPS 205, Algorithm 18 slh_keygen_internal(SK.seed, SK.prf, PK.seed) (§9.1, p. 34).
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&okm[0..16], &okm[16..32], &okm[32..48]);
        let pk: [u8; 32] = sk.as_ref().to_bytes().as_slice().try_into().unwrap();
        if stored_pk != pk {
            return Err("vault key: stored pk does not match the pk derived from the seed".into());
        }
        Ok(Self { sk, pk })
    }

    /// Pure SLH-DSA over the 32-byte digest with an empty context, deterministic
    /// variant (FIPS 205, Algorithm 22 slh_sign (§10.2.1, p. 39); opt_rand = PK.seed).
    pub fn sign(&self, digest: &[u8; 32]) -> Vec<u8> {
        let sig = self.sk.try_sign_with_context(digest, &[], None).expect("ctx is empty");
        let bytes = sig.to_vec();
        assert_eq!(bytes.len(), SIG_LEN);
        bytes
    }
}

/// Independent off-chain check with RustCrypto: pure `slh_verify` with an
/// empty context (FIPS 205, Algorithm 24 (§10.3, p. 41)).
pub fn verify(pk: &[u8], digest: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::<Sha2_128s>::try_from(pk) else { return false };
    let Ok(sig) = slh_dsa::Signature::<Sha2_128s>::try_from(sig) else { return false };
    vk.try_verify_with_context(digest, &[], &sig).is_ok()
}

/// DER SubjectPublicKeyInfo for OpenSSL 3.5+: `SEQUENCE { SEQUENCE { OID
/// id-slh-dsa-sha2-128s (2.16.840.1.101.3.4.3.20) }, BIT STRING pk }`
/// (OID from the NIST CSOR algorithm registry; the same encoding OpenSSL 3.5 emits).
pub fn spki_der(pk: &[u8; 32]) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x30, // SEQUENCE, 48 bytes
        0x30, 0x0b, // SEQUENCE (AlgorithmIdentifier), 11 bytes
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x14, // OID 2.16.840.1.101.3.4.3.20
        0x03, 0x21, 0x00, // BIT STRING, 33 bytes, 0 unused bits
    ];
    der.extend_from_slice(pk);
    der
}

/// PEM wrapping of `spki_der`.
pub fn spki_pem(pk: &[u8; 32]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let der = spki_der(pk);
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                b64.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 Appendix A.3 (Test Case 3: zero-length salt and info).
    #[test]
    fn hkdf_rfc5869_case3() {
        let ikm = [0x0bu8; 22];
        let okm = hkdf_sha256(&ikm, b"", 42);
        assert_eq!(
            hex(&okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn sign_verify_roundtrip_and_pem() {
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&[1u8; 16], &[2u8; 16], &[3u8; 16]);
        let pk: [u8; 32] = sk.as_ref().to_bytes().as_slice().try_into().unwrap();
        let key = VaultKey { sk, pk };
        let d = [9u8; 32];
        let sig = key.sign(&d);
        assert!(verify(&pk, &d, &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1;
        assert!(!verify(&pk, &d, &bad));
        assert_eq!(spki_der(&pk).len(), 50);
        assert!(spki_pem(&pk).starts_with("-----BEGIN PUBLIC KEY-----\nMDAwCwYJYIZIAWUDBAMUAyEA"));
    }
}
