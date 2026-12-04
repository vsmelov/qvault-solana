//! Malformed input never panics and never verifies (hand-rolled fuzzing with a
//! deterministic test-only byte stream; no extra dependencies).

mod common;

use common::{load_acvp, TestRng};
use slhdsa_verify::{verify_sha2_128s, verify_sha2_128s_internal, verify_sha2_128s_with_context, SIG_BYTES};

fn valid_case() -> ([u8; 32], Vec<u8>, Vec<u8>) {
    // An ACVP sigVer "valid" case with the internal interface.
    let c = load_acvp()
        .into_iter()
        .find(|c| c.kind == "sigVer" && c.interface == "internal" && c.expected)
        .unwrap();
    (c.pk.as_slice().try_into().unwrap(), c.msg, c.sig)
}

#[test]
fn wrong_lengths_are_rejected() {
    let (pk, msg, sig) = valid_case();
    assert!(verify_sha2_128s_internal(&pk, &msg, &sig));
    for len in [0usize, 1, 16, 32, 2928, 7855, 7857, 8000, 16384] {
        let mut s = sig.clone();
        s.resize(len, 0xa5);
        assert!(!verify_sha2_128s_internal(&pk, &msg, &s), "len {len}");
        assert!(!verify_sha2_128s(&pk, &msg, &s), "len {len}");
    }
    // A valid signature followed by extra bytes, or with the last byte cut off.
    let mut s = sig.clone();
    s.extend_from_slice(&[0; 32]);
    assert!(!verify_sha2_128s_internal(&pk, &msg, &s));
    assert!(!verify_sha2_128s_internal(&pk, &msg, &sig[..SIG_BYTES - 1]));
}

#[test]
fn context_length_limit() {
    let (pk, msg, sig) = valid_case();
    let ctx255 = vec![7u8; 255];
    let ctx256 = vec![7u8; 256];
    let big = vec![0u8; 1 << 20];
    // No panic for any length; > 255 is rejected (Alg 24, lines 1–3).
    assert!(!verify_sha2_128s_with_context(&pk, &msg, &ctx255, &sig));
    assert!(!verify_sha2_128s_with_context(&pk, &msg, &ctx256, &sig));
    assert!(!verify_sha2_128s_with_context(&pk, &msg, &big, &sig));
    assert!(!verify_sha2_128s_with_context(&pk, &big, &big, &big));
}

#[test]
fn random_inputs_never_verify() {
    let mut rng = TestRng::new("slhdsa-verify fuzz random");
    for i in 0..2000u64 {
        let pk: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let msg = rng.bytes_below(64);
        let len = if i % 4 == 0 {
            rng.below(9000) as usize
        } else {
            SIG_BYTES
        };
        let sig = rng.bytes(len);
        let ctx = rng.bytes_below(300);
        assert!(!verify_sha2_128s(&pk, &msg, &sig));
        assert!(!verify_sha2_128s_internal(&pk, &msg, &sig));
        assert!(!verify_sha2_128s_with_context(&pk, &msg, &ctx, &sig));
    }
}

#[test]
fn extreme_byte_patterns() {
    // All-0x00 and all-0xff signatures/keys exercise every base_2b digit extreme
    // (chain lengths 0 and w − 1, all-left / all-right auth paths).
    for (pk_b, sig_b) in [(0u8, 0u8), (0xff, 0xff), (0, 0xff), (0xff, 0)] {
        let pk = [pk_b; 32];
        let sig = vec![sig_b; SIG_BYTES];
        for msg in [&[][..], &[0u8; 32][..], &[0xffu8; 32][..]] {
            assert!(!verify_sha2_128s(&pk, msg, &sig));
            assert!(!verify_sha2_128s_internal(&pk, msg, &sig));
        }
    }
}

#[test]
fn heavy_mutations_of_a_valid_signature() {
    let (pk, msg, sig) = valid_case();
    let mut rng = TestRng::new("slhdsa-verify fuzz mutate");
    for _ in 0..1500 {
        let mut s = sig.clone();
        let flips = 1 + rng.below(16);
        for _ in 0..flips {
            let pos = rng.below(SIG_BYTES as u64) as usize;
            let v = rng.bytes(1)[0];
            s[pos] ^= if v == 0 { 1 } else { v };
        }
        assert!(!verify_sha2_128s_internal(&pk, &msg, &s));
    }
}
