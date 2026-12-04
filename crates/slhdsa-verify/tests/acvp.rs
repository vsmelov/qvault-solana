//! NIST ACVP SLH-DSA vectors (sigVer and sigGen), filtered to SLH-DSA-SHA2-128s.
//!
//! Source: usnistgov/ACVP-Server @ c719d09ba78c58c8a2083f0967c23fafb2e088bc,
//! gen-val/json-files/SLH-DSA-{sigVer,sigGen}-FIPS205/internalProjection.json
//! (see tests/vectors/README.md). sigGen signatures must verify; sigVer cases
//! must match `testPassed`. Pre-hash (HashSLH-DSA) cases are out of scope and
//! are counted as skipped.

mod common;

use common::{load_acvp, AcvpCase};
use slhdsa_verify::{slhdsa, Sha256Backend};

fn run_case<B: Sha256Backend>(c: &AcvpCase) -> bool {
    let pk: [u8; 32] = c.pk.as_slice().try_into().expect("pk is 32 bytes");
    match &c.ctx {
        Some(ctx) => slhdsa::slh_verify::<B>(&c.msg, &c.sig, ctx, &pk),
        None => slhdsa::slh_verify_internal::<B>(&[&c.msg, &[], &[]], &c.sig, &pk),
    }
}

fn run_all<B: Sha256Backend>(backend: &str) {
    let cases = load_acvp();
    let mut passed = std::collections::BTreeMap::<(String, String, String), u32>::new();
    let mut skipped = 0;
    for c in &cases {
        if c.pre_hash == "preHash" {
            skipped += 1;
            continue;
        }
        let got = run_case::<B>(c);
        assert_eq!(
            got, c.expected,
            "{backend}: {} tcId {} (tg {}) {}: got {got}",
            c.kind, c.tc_id, c.tg_id, c.interface
        );
        // Cross-check the public wrappers for the same case.
        if c.ctx.as_deref() == Some(&[]) {
            let pk: [u8; 32] = c.pk.as_slice().try_into().unwrap();
            assert_eq!(slhdsa_verify::verify_sha2_128s(&pk, &c.msg, &c.sig), c.expected);
        }
        *passed
            .entry((c.kind.clone(), c.interface.clone(), format!("expected={}", c.expected)))
            .or_default() += 1;
    }
    let total: u32 = passed.values().sum();
    println!("[{backend}] ACVP SLH-DSA-SHA2-128s: {total} cases passed, {skipped} pre-hash cases skipped");
    for (k, v) in &passed {
        println!("  {k:?}: {v}");
    }
    assert_eq!(total, 56);
    assert_eq!(skipped, 38);
}

#[test]
fn acvp_native_backend() {
    run_all::<slhdsa_verify::NativeSha256>("native");
}

#[test]
fn acvp_public_wrappers() {
    for c in load_acvp().iter().filter(|c| c.pre_hash != "preHash") {
        let pk: [u8; 32] = c.pk.as_slice().try_into().unwrap();
        let got = match &c.ctx {
            Some(ctx) => slhdsa_verify::verify_sha2_128s_with_context(&pk, &c.msg, ctx, &c.sig),
            None => slhdsa_verify::verify_sha2_128s_internal(&pk, &c.msg, &c.sig),
        };
        assert_eq!(got, c.expected, "tcId {}", c.tc_id);
    }
}

#[cfg(feature = "solana-syscall")]
#[test]
fn acvp_solana_backend_on_host() {
    run_all::<slhdsa_verify::SolanaSha256>("solana-sha256-hasher host fallback");
}
