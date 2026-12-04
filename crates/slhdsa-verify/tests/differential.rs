//! Differential tests against RustCrypto `slh-dsa` 0.1.0 (an independent FIPS 205
//! implementation, dev-dependency only).
//!
//! Keys come from `slh_keygen_internal` with deterministic test-only seeds
//! (SHA-256 counter stream, label "slhdsa-verify differential"), so no RNG
//! crate is needed and failures are reproducible.

mod common;

use common::{reset_stats, stats, CountingSha256, TestRng};
use slh_dsa::{Sha2_128s, Signature, SigningKey, VerifyingKey};
use slhdsa_verify::{slhdsa, verify_sha2_128s, verify_sha2_128s_internal, verify_sha2_128s_with_context};

const KEYS: usize = 12;
const MSGS_PER_KEY: usize = 5; // 60 signed messages in total

struct Case {
    pk: [u8; 32],
    vk: VerifyingKey<Sha2_128s>,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
}

fn oracle_verify(c: &Case, msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match Signature::<Sha2_128s>::try_from(sig) {
        Ok(s) => c.vk.try_verify_with_context(msg, ctx, &s).is_ok(),
        Err(_) => false,
    }
}

fn make_cases() -> Vec<Case> {
    let mut rng = TestRng::new("slhdsa-verify differential");
    let mut out = Vec::new();
    for k in 0..KEYS {
        let (sk_seed, sk_prf, pk_seed) = (rng.bytes(16), rng.bytes(16), rng.bytes(16));
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);
        let vk: VerifyingKey<Sha2_128s> = sk.as_ref().clone();
        let pk: [u8; 32] = vk.to_bytes().as_slice().try_into().unwrap();
        for j in 0..MSGS_PER_KEY {
            // Mix of 32-byte digests (the QVault use case), empty and longer messages.
            let msg_len = match j {
                0 => 32,
                1 => 0,
                _ => rng.below(300) as usize,
            };
            let msg = rng.bytes(msg_len);
            // Every other key uses a non-empty context; QVault itself uses the empty one.
            let ctx = if k % 2 == 1 && j % 2 == 0 {
                rng.bytes_below(256)
            } else {
                Vec::new()
            };
            // Alternate hedged (random addrnd) and deterministic signing.
            let addrnd = rng.bytes(16);
            let opt_rand = if j % 2 == 0 { Some(addrnd.as_slice()) } else { None };
            let sig = sk.try_sign_with_context(&msg, &ctx, opt_rand).expect("sign").to_vec();
            out.push(Case {
                pk,
                vk: vk.clone(),
                msg,
                ctx,
                sig,
            });
        }
    }
    out
}

#[test]
fn differential_valid_and_mutated() {
    let cases = make_cases();
    let mut rng = TestRng::new("slhdsa-verify mutations");
    let (mut valid, mut mutated) = (0u32, 0u32);
    for c in &cases {
        // Valid signatures verify with ours and with the oracle.
        assert!(oracle_verify(c, &c.msg, &c.ctx, &c.sig));
        assert!(verify_sha2_128s_with_context(&c.pk, &c.msg, &c.ctx, &c.sig));
        if c.ctx.is_empty() {
            assert!(verify_sha2_128s(&c.pk, &c.msg, &c.sig));
        } else {
            assert!(
                !verify_sha2_128s(&c.pk, &c.msg, &c.sig),
                "empty ctx must not accept a ctx signature"
            );
        }
        valid += 1;

        // Mutations: one bit flip in each signature region (R, SIG_FORS, SIG_HT
        // incl. the last byte), in the message, in PK.seed / PK.root, a changed
        // context, wrong lengths. Ours must reject and agree with the oracle.
        let regions = [(0usize, 16usize), (16, 16 + 2912), (16 + 2912, 7856), (7855, 7856)];
        for &(lo, hi) in &regions {
            for _ in 0..2 {
                let mut s = c.sig.clone();
                let pos = lo + rng.below((hi - lo) as u64) as usize;
                s[pos] ^= 1 << rng.below(8);
                let ours = verify_sha2_128s_with_context(&c.pk, &c.msg, &c.ctx, &s);
                assert!(!ours, "bit flip at sig[{pos}] accepted");
                assert_eq!(ours, oracle_verify(c, &c.msg, &c.ctx, &s));
                mutated += 1;
            }
        }
        let mut m = c.msg.clone();
        if m.is_empty() {
            m.push(0);
        } else {
            let pos = rng.below(m.len() as u64) as usize;
            m[pos] ^= 0x80;
        }
        assert!(!verify_sha2_128s_with_context(&c.pk, &m, &c.ctx, &c.sig));
        assert!(!oracle_verify(c, &m, &c.ctx, &c.sig));
        mutated += 1;

        for pk_byte in [0usize, 15, 16, 31] {
            let mut pk = c.pk;
            pk[pk_byte] ^= 0x01;
            assert!(
                !verify_sha2_128s_with_context(&pk, &c.msg, &c.ctx, &c.sig),
                "pk[{pk_byte}] flip accepted"
            );
            mutated += 1;
        }

        let mut ctx2 = c.ctx.clone();
        ctx2.push(0);
        assert!(!verify_sha2_128s_with_context(&c.pk, &c.msg, &ctx2, &c.sig));
        assert!(!oracle_verify(c, &c.msg, &ctx2, &c.sig));
        mutated += 1;

        // Same bytes through the internal interface must fail (no M′ prefix).
        assert!(!verify_sha2_128s_internal(&c.pk, &c.msg, &c.sig));
        mutated += 1;

        let mut longer = c.sig.clone();
        longer.push(0);
        assert!(!verify_sha2_128s_with_context(&c.pk, &c.msg, &c.ctx, &longer));
        assert!(!verify_sha2_128s_with_context(&c.pk, &c.msg, &c.ctx, &c.sig[..7855]));
        mutated += 2;
    }
    println!(
        "differential: {valid} valid signatures accepted, {mutated} mutations rejected (agreeing with RustCrypto)"
    );
    assert!(valid >= 50);
}

#[test]
fn differential_internal_interface() {
    let mut rng = TestRng::new("slhdsa-verify internal");
    for _ in 0..6 {
        let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&rng.bytes(16), &rng.bytes(16), &rng.bytes(16));
        let vk: &VerifyingKey<Sha2_128s> = sk.as_ref();
        let pk: [u8; 32] = vk.to_bytes().as_slice().try_into().unwrap();
        let msg = rng.bytes_below(100);
        let addrnd = rng.bytes(16);
        let sig = sk.slh_sign_internal(&msg, Some(&addrnd)).to_vec();
        assert!(vk
            .slh_verify_internal(&msg, &Signature::try_from(sig.as_slice()).unwrap())
            .is_ok());
        assert!(verify_sha2_128s_internal(&pk, &msg, &sig));
        assert!(!verify_sha2_128s(&pk, &msg, &sig));
        let mut bad = sig.clone();
        bad[4000] ^= 4;
        assert!(!verify_sha2_128s_internal(&pk, &msg, &bad));
    }
}

/// Counts SHA-256 calls / compressions per verify; these predict on-chain CU.
#[test]
fn hash_call_counts() {
    let cases = make_cases();
    let mut all = Vec::new();
    for c in &cases {
        reset_stats();
        assert!(slhdsa::slh_verify::<CountingSha256>(&c.msg, &c.sig, &c.ctx, &c.pk));
        all.push(stats());
    }
    let n = all.len() as u64;
    let f = |g: fn(&common::HashStats) -> u64| {
        let v: Vec<u64> = all.iter().map(g).collect();
        (
            *v.iter().min().unwrap(),
            v.iter().sum::<u64>() / n,
            *v.iter().max().unwrap(),
        )
    };
    let (cmin, cavg, cmax) = f(|s| s.calls);
    let (bmin, bavg, bmax) = f(|s| s.blocks);
    let (umin, uavg, umax) = f(|s| s.syscall_cu);
    println!("per verify over {n} signatures (min / avg / max):");
    println!("  SHA-256 calls (sol_sha256 syscalls): {cmin} / {cavg} / {cmax}");
    println!("  SHA-256 compressions:                {bmin} / {bavg} / {bmax}");
    println!("  est. sol_sha256 CU (85 + Σ max(10, len/2)): {umin} / {uavg} / {umax}");
    // Structural bounds: 2 (H_msg) + 183 (FORS) + 7·(1 T_len + 9 H) = 255 fixed,
    // plus WOTS+ chain steps (45 ..= 510 per layer, see slhdsa::slh_verify_internal).
    assert!(cmin >= 255 + 7 * 45 && cmax <= 255 + 7 * 510);
}
