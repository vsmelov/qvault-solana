//! Shared helpers for the integration tests (std is fine here).
#![allow(dead_code)]

use std::cell::Cell;

use sha2::{Digest, Sha256};
use slhdsa_verify::Sha256Backend;

/// Decodes a hex string; "-" and "=" mean the empty string.
pub fn unhex(s: &str) -> Vec<u8> {
    if s == "-" || s == "=" {
        return Vec::new();
    }
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Deterministic test-only byte stream: SHA-256(label || counter) blocks.
pub struct TestRng {
    label: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl TestRng {
    pub fn new(label: &str) -> Self {
        Self {
            label: label.as_bytes().to_vec(),
            counter: 0,
            buf: Vec::new(),
        }
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.buf.len() < n {
            let mut h = Sha256::new();
            h.update(&self.label);
            h.update(self.counter.to_be_bytes());
            self.counter += 1;
            self.buf.extend_from_slice(&h.finalize());
        }
        self.buf.drain(..n).collect()
    }
    /// A random-length (0 ..= n - 1) random byte string.
    pub fn bytes_below(&mut self, n: u64) -> Vec<u8> {
        let len = self.below(n) as usize;
        self.bytes(len)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        let b = self.bytes(8);
        u64::from_be_bytes(b.try_into().unwrap()) % n
    }
}

thread_local! {
    static CALLS: Cell<u64> = const { Cell::new(0) };
    static BLOCKS: Cell<u64> = const { Cell::new(0) };
    static SOL_CU: Cell<u64> = const { Cell::new(0) };
}

/// Hash-call statistics of one verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct HashStats {
    /// SHA-256 evaluations (= `sol_sha256` syscalls on-chain).
    pub calls: u64,
    /// SHA-256 compression-function invocations (64-byte blocks incl. padding).
    pub blocks: u64,
    /// Estimated `sol_sha256` CU: per call 85 + sum over slices of max(10, len/2)
    /// (agave: sha256_base_cost = 85, sha256_byte_cost = 1 per 2 bytes, mem_op_base_cost = 10).
    pub syscall_cu: u64,
}

/// Native SHA-256 that counts calls, compressions and estimated syscall CU (per thread).
pub struct CountingSha256;

impl Sha256Backend for CountingSha256 {
    fn hash(parts: &[&[u8]]) -> [u8; 32] {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        CALLS.with(|c| c.set(c.get() + 1));
        BLOCKS.with(|c| c.set(c.get() + (len as u64 + 9).div_ceil(64)));
        let cu: u64 = 85 + parts.iter().map(|p| std::cmp::max(10, p.len() as u64 / 2)).sum::<u64>();
        SOL_CU.with(|c| c.set(c.get() + cu));
        slhdsa_verify::NativeSha256::hash(parts)
    }
}

pub fn reset_stats() {
    CALLS.with(|c| c.set(0));
    BLOCKS.with(|c| c.set(0));
    SOL_CU.with(|c| c.set(0));
}

pub fn stats() -> HashStats {
    HashStats {
        calls: CALLS.with(|c| c.get()),
        blocks: BLOCKS.with(|c| c.get()),
        syscall_cu: SOL_CU.with(|c| c.get()),
    }
}

/// One ACVP test case (see tests/vectors/convert_acvp.py for the line format).
#[derive(Debug)]
pub struct AcvpCase {
    pub kind: String,
    pub tc_id: u32,
    pub tg_id: u32,
    pub interface: String,
    pub pre_hash: String,
    pub expected: bool,
    pub pk: Vec<u8>,
    /// `None` for the internal interface.
    pub ctx: Option<Vec<u8>>,
    pub msg: Vec<u8>,
    pub sig: Vec<u8>,
}

pub fn load_acvp() -> Vec<AcvpCase> {
    let text = include_str!("../vectors/acvp_sha2_128s.txt");
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 10, "bad vector line");
            AcvpCase {
                kind: f[0].to_string(),
                tc_id: f[1].parse().unwrap(),
                tg_id: f[2].parse().unwrap(),
                interface: f[3].to_string(),
                pre_hash: f[4].to_string(),
                expected: f[5] == "1",
                pk: unhex(f[6]),
                ctx: if f[3] == "external" { Some(unhex(f[7])) } else { None },
                msg: unhex(f[8]),
                sig: unhex(f[9]),
            }
        })
        .collect()
}
