# slhdsa-verify: SLH-DSA-SHA2-128s verifier for Solana (stream 4)

Crate: `solana/crates/slhdsa-verify`. It is a `no_std`, `forbid(unsafe_code)` and allocation-free verifier for **SLH-DSA-SHA2-128s** (FIPS 205). It covers the verify path only. It is standalone (its own `[workspace]`) and is usable as a path dependency. Prototype, not audited.

Source of truth: `docs/standards/NIST.FIPS.205.pdf`. Page numbers are the printed page numbers, checked against the PDF (printed page = PDF page − 10).

## Public API

```rust
// Pure slh_verify, EMPTY context (FIPS 205 Alg 24). Never panics.
pub fn verify_sha2_128s(pk: &[u8; 32], msg: &[u8], sig: &[u8]) -> bool;
// Pure slh_verify with context (|ctx| > 255 → false).
pub fn verify_sha2_128s_with_context(pk: &[u8; 32], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool;
// slh_verify_internal (Alg 20).
pub fn verify_sha2_128s_internal(pk: &[u8; 32], m: &[u8], sig: &[u8]) -> bool;

pub trait Sha256Backend { fn hash(parts: &[&[u8]]) -> [u8; 32]; }
pub struct NativeSha256;   // sha2 crate; not on target_os = "solana"
pub struct SolanaSha256;   // sol_sha256 via solana_sha256_hasher::hashv; target_os = "solana" or feature "solana-syscall"
pub type DefaultSha256;    // SolanaSha256 on-chain, NativeSha256 elsewhere
// Generic entry points: slhdsa::slh_verify::<B>(m, sig, ctx, pk), slhdsa::slh_verify_internal::<B>(&[m, b"", b""], sig, pk)
```

## Module → FIPS 205 mapping

| Module | FIPS 205 | Contents |
|---|---|---|
| `params` | Table 2 (§11, p. 43); Eq. 5.1–5.4 (§5, p. 17) | constants plus compile-time checks (sig 7,856 B, len 35, m 30) |
| `utils` | Alg 1 (§3.1, p. 10); Alg 2–3 (§4.4, p. 15); Alg 4 (§4.4, p. 16) | `gen_len2` (const), `to_int`, `to_byte`, `base_2b` |
| `adrs` | §4.2–4.3 (pp. 11–14); §11.2 Fig. 18 / Table 3 (p. 45) | 22-byte compressed ADRSc and its member functions |
| `hash_sha2` | §11.2.1 (pp. 45–46); MGF1 per RFC 8017 B.2.1 | `h_msg`, `f`, `h`, `t_l` |
| `wots` | Alg 5 (§5, p. 18); Alg 8 (§5.3, p. 21) | `chain`, `wots_pk_from_sig` |
| `xmss` | Alg 11 (§6.3, p. 25) | `xmss_pk_from_sig` |
| `hypertree` | Alg 13 (§7.2, p. 28) | `ht_verify` |
| `fors` | Alg 17 (§8.4, p. 32) | `fors_pk_from_sig` |
| `slhdsa` | Alg 20 (§9.3, p. 36); Alg 24 (§10.3, p. 41) | `slh_verify_internal`, `slh_verify` |
| `sha256` | not part of FIPS 205 | backend trait and the two backends |

Every function has a `FIPS 205, Algorithm N (§x.y, p. P)` doc citation and `// Alg N, line k` comments. The deviations are all marked `DEVIATION:` and are equivalent:

- ADRS is stored only in compressed form. §11.2 permits this explicitly.
- M′ is passed as fragments `[0x00‖|ctx|, ctx, M]` and is never concatenated, so nothing is allocated. The SHA-256 input is identical.
- H's `M2` is passed as two halves.
- `tmp` (Alg 8) and `root` (Alg 17) are each one contiguous buffer.
- `to_int` returns a u64; it is only called with 7 and 2 bytes.
- `base_2b` uses a u32 accumulator, as permitted on p. 16.

PRF, PRF_msg, HMAC, keygen, signing and HashSLH-DSA are not implemented, because verification does not need them.

## SHA-256 cost per verify (predicts CU)

The fixed cost is 255 SHA-256 calls:

| Step | Calls |
|---|---|
| H_msg (inner hash plus one MGF1 block) | 2 |
| FORS (14·(1 + 12) + T_k) | 183 |
| Hypertree (7·(T_len + 9 H)) | 70 |

On top of that come the WOTS+ chain steps: 45–510 per layer. The range is therefore **570–3,825 calls**.

Measured with a counting backend over 60 RustCrypto signatures (min / avg / max):

| Metric | Min | Avg | Max |
|---|---|---|---|
| `sol_sha256` calls | 1,905 | 2,127 | 2,325 |
| SHA-256 compressions | 3,880 | 4,321 | 4,718 |
| Estimated syscall CU | 271k | 302k | 330k |

The compressions are 2 per F/H, since there is no midstate. The CU estimate uses `85 + Σ max(10, len/2)` per call. That is an estimate of the syscall cost only; BPF instructions come on top, and stream 5 measures the real figure.

The syscall path always hashes the full input, `PK.seed ‖ 0^48 ‖ ADRSc ‖ M`, and the ACVP suite also runs through `SolanaSha256` (the host fallback of `hashv`).

## Tests (`cargo test`, host)

| Suite | What it checks | Result |
|---|---|---|
| NIST ACVP (`tests/acvp.rs`) | ACVP-Server @ `c719d09b`, filtered to SHA2-128s (see `tests/vectors/README.md`): sigVer external/pure 14 and internal 14; sigGen external/pure 14 and internal 14 (must verify) | **56/56 pass** with both backends. The 38 pre-hash cases are skipped. |
| Differential (`tests/differential.rs`) | RustCrypto `slh-dsa` 0.1.0 as the oracle. 12 keys × 5 messages, giving **60 signatures** (hedged and deterministic, 0–300 B messages, empty and non-empty contexts), plus 6 internal-interface signatures. Mutations: bit flips in R, SIG_FORS, SIG_HT, the last byte, the message and PK.seed/PK.root; a changed ctx; the internal-versus-pure mix-up; ±1 length. | All valid signatures are accepted. **1,020 mutations** are rejected, in agreement with the oracle. |
| Malformed (`tests/malformed.rs`) | 2,000 random (pk, msg, ctx, sig) inputs × 3 APIs, 1,500 heavy mutations, lengths 0–16,384, ctx of 256 B and 1 MiB, all-0x00/0xff patterns | no panics, all `false` |
| Unit | `gen_len2`, `to_int`/`to_byte`, `base_2b`, ADRSc layout | pass |

`cargo clippy --all-targets [--features solana-syscall] -- -D warnings` is clean, and so is `cargo fmt --check`. The `target_os = "solana"` code path was type-checked with a cfg override. The crate was not built with `cargo build-sbf` here; that is left to stream 5.

## How to run

```sh
cd solana/crates/slhdsa-verify
cargo test --features solana-syscall -- --nocapture   # prints ACVP counts and hash statistics
cargo clippy --all-targets --features solana-syscall -- -D warnings
```

Use it from the program with `slhdsa-verify = { path = "../../crates/slhdsa-verify" }`. On SBF it selects the syscall automatically.

## Notes for integration

- Toolchain: rustc 1.85 works; no update was needed. `rust-version = 1.79`.
- The crate's `Cargo.lock` pins `solana-hash 4.2.0`, because 4.3+ needs rustc 1.89. It also pins `signature 2.3.0-pre.4`, a dev-only dependency that RustCrypto `slh-dsa` 0.1.0 needs.
- In the program's workspace, that workspace's lock decides these versions.
- Stack use is not measured on SBF yet. The largest local buffer is 560 B (WOTS+ `tmp`), so frames should stay well below SBF's 4 KB limit even after inlining; watch for `Stack offset` warnings from `cargo build-sbf`.
