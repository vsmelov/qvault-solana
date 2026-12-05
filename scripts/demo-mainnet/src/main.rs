//! qvault mainnet demo (docs/RUNBOOK-mainnet.md, docs/DEMO-mainnet.md).
//!
//! ```text
//! demo_mainnet check  --program-id <ID> --expected-hash <HEX> [--rpc URL]
//! demo_mainnet run    --program-id <ID> --expected-hash <HEX> --payer <keypair.json>
//!                     --vault-key <slhdsa-key.json> [--recipient PUBKEY (default: payer)]
//!                     [--rpc URL] [--cu-price MICROLAMPORTS] [--out DIR]
//! demo_mainnet withdraw-all --program-id <ID> --expected-hash <HEX> --payer <keypair.json>
//!                     --vault-key <slhdsa-key.json> [--recipient PUBKEY (default: payer)]
//!                     [--rpc URL] [--cu-price MICROLAMPORTS] [--out DIR]
//! demo_mainnet verify-files --dir DIR
//! ```
//!
//! `run` FIRST checks that the deployed program is the verified build
//! (`gate.rs`) and sends nothing otherwise. Then:
//!  1. `init_vault` for the vault key (skipped if the vault exists);
//!  2. deposit 0.01 SOL into the `authority` PDA (skipped if it already holds it);
//!  3. sign an Execute (System transfer of 0.001 SOL authority → recipient,
//!     by default the payer) with SLH-DSA (FIPS 205, Algorithm 22), upload it
//!     with `open_buffer` + `write_buffer` × 9, and `execute` it;
//!  4. negative case "replay": the identical `execute` again → must fail;
//!  5. negative case "flipped bit": a signature for the next nonce with one bit
//!     flipped → must fail;
//!  6. `close_buffer` (rent back).
//!
//! `withdraw-all` passes the same gate, then signs one Execute that moves the
//! authority PDA's whole balance to the recipient (default: the payer, which
//! needs the program fix of 2026-12-05), and closes the buffer.
//!
//! Negative cases are sent with `skip_preflight` so they land on-chain as
//! failed transactions. Secret keys are never printed. Every transaction is
//! logged to `<out>/demo-log.md` with its CU and result.

mod gate;
mod pq;
mod qvault;

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use solana_commitment_config::CommitmentConfig;
use solana_instruction::Instruction;
use solana_keypair::{read_keypair_file, Keypair};
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_rpc_client_api::config::{RpcSendTransactionConfig, RpcTransactionConfig};
use solana_signature::Signature;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_status_client_types::{option_serializer::OptionSerializer, UiTransactionEncoding};

use crate::pq::{hex, VaultKey};
use crate::qvault::*;

const DEFAULT_RPC: &str = "https://api.mainnet-beta.solana.com";
const DEPOSIT_LAMPORTS: u64 = 10_000_000; // 0.01 SOL
const WITHDRAW_LAMPORTS: u64 = 1_000_000; // 0.001 SOL
/// Bit flipped for the negative case: byte 4,000 lies in the hypertree part of
/// the signature (after R (16 B) and the FORS signature (2,912 B)).
const FLIP_BYTE: usize = 4_000;

fn main() {
    if let Err(e) = real_main() {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

fn parse_args() -> (String, HashMap<String, String>) {
    let mut it = std::env::args().skip(1);
    let cmd = it.next().unwrap_or_default();
    let mut opts = HashMap::new();
    while let Some(k) = it.next() {
        if let Some(name) = k.strip_prefix("--") {
            opts.insert(name.to_string(), it.next().unwrap_or_default());
        }
    }
    (cmd, opts)
}

fn opt<'a>(o: &'a HashMap<String, String>, k: &str) -> Result<&'a str, String> {
    o.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
}

fn real_main() -> Result<(), String> {
    let (cmd, o) = parse_args();
    match cmd.as_str() {
        "check" => {
            let rpc = rpc(&o);
            let program: Pubkey = opt(&o, "program-id")?.parse().map_err(|_| "bad --program-id")?;
            let chain = gate::require_verified(&rpc, &program, opt(&o, "expected-hash")?)?;
            println!("programdata           : {}", chain.programdata);
            println!("upgrade authority     : {:?}", chain.upgrade_authority);
            println!("GATE OK: verified build is deployed");
            Ok(())
        }
        "run" => run(&o),
        "withdraw-all" => withdraw_all(&o),
        "verify-files" => verify_files(opt(&o, "dir")?),
        _ => Err("usage: demo_mainnet check|run|withdraw-all|verify-files … (see the source header)".into()),
    }
}

fn rpc(o: &HashMap<String, String>) -> RpcClient {
    let url = o.get("rpc").map(String::as_str).unwrap_or(DEFAULT_RPC);
    RpcClient::new_with_timeout_and_commitment(url.to_string(), Duration::from_secs(60), CommitmentConfig::confirmed())
}

/// One logged transaction.
struct Entry {
    step: String,
    sig: Signature,
    cu: Option<u64>,
    result: String,
}

struct Demo {
    rpc: RpcClient,
    payer: Keypair,
    program: Pubkey,
    cu_price: u64,
    log: Vec<Entry>,
    out: String,
    run_id: u64,
}

impl Demo {
    /// Signs and sends; waits for confirmation. If the blockhash expires
    /// before the transaction is seen, it is re-signed with a fresh blockhash
    /// (the old one can then never land, so nothing executes twice).
    fn send(&mut self, step: &str, cu_limit_units: u32, ixs: &[Instruction], expect_ok: bool) -> Result<bool, String> {
        let mut all = vec![cu_limit(cu_limit_units), cu_price(self.cu_price)];
        all.extend_from_slice(ixs);
        for attempt in 1..=6 {
            let bh = self.rpc.get_latest_blockhash().map_err(|e| format!("blockhash: {e}"))?;
            let tx = Transaction::new(&[&self.payer], Message::new(&all, Some(&self.payer.pubkey())), bh);
            let cfg = RpcSendTransactionConfig { skip_preflight: !expect_ok, max_retries: Some(5), ..Default::default() };
            let sig = match self.rpc.send_transaction_with_config(&tx, cfg) {
                Ok(s) => s,
                Err(e) => {
                    if expect_ok {
                        // Preflight failure is final, an RPC hiccup is not.
                        let msg = e.to_string();
                        if msg.contains("custom program error") || msg.contains("InstructionError") {
                            return Err(format!("{step}: preflight failed: {msg}"));
                        }
                    }
                    eprintln!("  {step}: send attempt {attempt} failed ({e}); retrying");
                    std::thread::sleep(Duration::from_secs(2 * attempt));
                    continue;
                }
            };
            let start = Instant::now();
            loop {
                std::thread::sleep(Duration::from_millis(1500));
                if let Ok(st) = self.rpc.get_signature_statuses(&[sig]) {
                    if let Some(Some(s)) = st.value.first() {
                        if s.satisfies_commitment(CommitmentConfig::confirmed()) {
                            let ok = s.err.is_none();
                            let result = match &s.err {
                                None => "success".to_string(),
                                Some(e) => format!("failed: {e:?}"),
                            };
                            let cu = self.fetch_cu(&sig);
                            println!("  {step}: {result} | CU {} | {sig}", cu.map(|c| c.to_string()).unwrap_or("?".into()));
                            self.log.push(Entry { step: step.to_string(), sig, cu, result });
                            self.write_log()?;
                            return Ok(ok);
                        }
                    }
                }
                if start.elapsed() > Duration::from_secs(20)
                    && !self.rpc.is_blockhash_valid(&bh, CommitmentConfig::processed()).unwrap_or(true)
                {
                    eprintln!("  {step}: not landed before blockhash expiry; re-sending");
                    break;
                }
                if start.elapsed() > Duration::from_secs(180) {
                    return Err(format!("{step}: no confirmation for {sig} after 180 s; check it manually"));
                }
            }
        }
        Err(format!("{step}: gave up after 6 attempts"))
    }

    fn fetch_cu(&self, sig: &Signature) -> Option<u64> {
        let cfg = RpcTransactionConfig {
            encoding: Some(UiTransactionEncoding::Json),
            commitment: Some(CommitmentConfig::confirmed()),
            max_supported_transaction_version: Some(0),
            min_context_slot: None,
        };
        for _ in 0..10 {
            if let Ok(tx) = self.rpc.get_transaction_with_config(sig, cfg) {
                if let Some(meta) = tx.transaction.meta {
                    if let OptionSerializer::Some(cu) = meta.compute_units_consumed {
                        return Some(cu);
                    }
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        None
    }

    fn write_log(&self) -> Result<(), String> {
        let mut md = String::from("| # | step | signature | CU | result |\n|---|---|---|---|---|\n");
        for (i, e) in self.log.iter().enumerate() {
            md += &format!(
                "| {} | {} | [`{}`](https://solscan.io/tx/{}) | {} | {} |\n",
                i + 1,
                e.step,
                e.sig,
                e.sig,
                e.cu.map(|c| c.to_string()).unwrap_or("?".into()),
                e.result
            );
        }
        // One log per run, so a resumed run does not overwrite the earlier steps.
        std::fs::write(format!("{}/demo-log-{}.md", self.out, self.run_id), md).map_err(|e| e.to_string())
    }

    /// Opens the payer's buffer if needed and uploads `sig` (8 transactions).
    fn upload(&mut self, state: &Pubkey, sig: &[u8], label: &str) -> Result<Pubkey, String> {
        let writer = self.payer.pubkey();
        let buffer = buffer_pda(&self.program, state, &writer);
        if self.rpc.get_account(&buffer).is_err() {
            let ix = ix_open_buffer(&self.program, state, &writer);
            self.send("open_buffer", 30_000, &[ix], true)?;
        }
        let n = sig.len().div_ceil(WRITE_CHUNK);
        for (i, chunk) in sig.chunks(WRITE_CHUNK).enumerate() {
            let ix = ix_write_buffer(&self.program, &writer, &buffer, (i * WRITE_CHUNK) as u16, chunk);
            self.send(&format!("write_buffer {}/{n} ({label})", i + 1), 20_000, &[ix], true)?;
        }
        Ok(buffer)
    }
}

fn run(o: &HashMap<String, String>) -> Result<(), String> {
    let rpc = rpc(o);
    let program: Pubkey = opt(o, "program-id")?.parse().map_err(|_| "bad --program-id")?;

    // ---- the gate: nothing is sent unless this passes ----
    println!("== gate: is the deployed program the verified build?");
    gate::require_verified(&rpc, &program, opt(o, "expected-hash")?)?;
    println!("GATE OK\n");

    let payer = read_keypair_file(opt(o, "payer")?).map_err(|e| format!("payer keypair: {e}"))?;
    let key = VaultKey::load(opt(o, "vault-key")?)?;
    let out = o.get("out").cloned().unwrap_or("demo-out".into());
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let cu_price: u64 = o.get("cu-price").map(|s| s.parse().unwrap_or(10_000)).unwrap_or(10_000);

    let state = state_pda(&program, &key.pk);
    let authority = authority_pda(&program, &state);
    let balance0 = rpc.get_balance(&payer.pubkey()).map_err(|e| e.to_string())?;
    println!("payer      : {} ({:.6} SOL)", payer.pubkey(), balance0 as f64 / 1e9);
    println!("vault pk   : 0x{}", hex(&key.pk));
    println!("state      : {state}");
    println!("authority  : {authority}");
    let run_id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut d = Demo { rpc, payer, program, cu_price, log: Vec::new(), out: out.clone(), run_id };

    // 1. init_vault
    if d.rpc.get_account(&state).is_err() {
        let ix = ix_init_vault(&program, &d.payer.pubkey(), &key.pk);
        d.send("init_vault", 50_000, &[ix], true)?;
    }
    // 2. deposit
    let auth_balance = d.rpc.get_balance(&authority).unwrap_or(0);
    if auth_balance < DEPOSIT_LAMPORTS {
        let ix = system_transfer(&d.payer.pubkey(), &authority, DEPOSIT_LAMPORTS - auth_balance);
        d.send("deposit 0.01 SOL -> authority PDA", 10_000, &[ix], true)?;
    }

    // 3. signed execute: transfer 0.001 SOL authority -> payer
    let vault = parse_vault(&d.rpc.get_account(&state).map_err(|e| e.to_string())?.data).ok_or("bad vault state")?;
    if vault.pk != key.pk || vault.algorithm != ALG_SLH_DSA_SHA2_128S {
        return Err("vault state does not hold this key".into());
    }
    let deadline = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 3_600;
    // The recipient may be the fee payer since the 2026-12-05 program fix
    // (outer flags must only *cover* the signed ones). With the older binary
    // a payer recipient fails with AccountFlagsMismatch (0x177c).
    let recipient = recipient_or_payer(o, &d.payer.pubkey())?;
    println!("recipient  : {recipient}");
    let ixs = vec![CpiInstruction::from_ix(&system_transfer(&authority, &recipient, WITHDRAW_LAMPORTS))];
    let digest = execute_digest(&program, &state, vault.nonce, deadline, &ixs);
    let sig = key.sign(&digest);
    if !pq::verify(&key.pk, &digest, &sig) {
        return Err("RustCrypto does not verify our own signature; aborting".into());
    }
    write_artifacts(&out, &key.pk, &digest, &sig, vault.nonce, deadline, &program, &state)?;
    println!("digest     : 0x{} (nonce {}, deadline {deadline})", hex(&digest), vault.nonce);

    let buffer = d.upload(&state, &sig, "valid sig")?;
    let exec = ix_execute(&program, &state, &buffer, deadline, &ixs);
    let ok = d.send("execute: 0.001 SOL authority -> recipient", 800_000, &[exec.clone()], true)?;
    if !ok {
        return Err("execute failed".into());
    }

    // 4. replay: identical execute, must fail (nonce moved on)
    let replay_ok = d.send("NEGATIVE replay of the used signature", 800_000, &[exec], false)?;

    // 5. flipped bit: signature for the next nonce with one bit flipped, must fail
    let digest2 = execute_digest(&program, &state, vault.nonce + 1, deadline, &ixs);
    let mut bad = key.sign(&digest2);
    bad[FLIP_BYTE] ^= 0x01;
    let buffer = d.upload(&state, &bad, "flipped bit")?;
    let exec2 = ix_execute(&program, &state, &buffer, deadline, &ixs);
    let flip_ok = d.send("NEGATIVE one flipped signature bit", 800_000, &[exec2], false)?;

    // 6. close the buffer
    let close = ix_close_buffer(&program, &d.payer.pubkey(), &buffer);
    d.send("close_buffer (rent back)", 30_000, &[close], true)?;

    let balance1 = d.rpc.get_balance(&d.payer.pubkey()).map_err(|e| e.to_string())?;
    let nonce = parse_vault(&d.rpc.get_account(&state).map_err(|e| e.to_string())?.data).map(|v| v.nonce);
    println!("\nfinal nonce: {nonce:?}; authority balance {} lamports", d.rpc.get_balance(&authority).unwrap_or(0));
    println!("payer: {:.6} SOL -> {:.6} SOL (spent {:.6})", balance0 as f64 / 1e9, balance1 as f64 / 1e9, (balance0 as f64 - balance1 as f64) / 1e9);
    println!("log: {out}/demo-log-{run_id}.md");
    if replay_ok || flip_ok {
        return Err("a NEGATIVE case succeeded on-chain: investigate before anything else".into());
    }
    println!("DEMO OK: valid execute succeeded, replay and flipped bit failed on-chain");
    Ok(())
}

/// `--recipient`, or the payer when it is not given.
fn recipient_or_payer(o: &HashMap<String, String>, payer: &Pubkey) -> Result<Pubkey, String> {
    match o.get("recipient") {
        Some(r) => r.parse().map_err(|_| "bad --recipient".to_string()),
        None => Ok(*payer),
    }
}

/// Returns the demo funds: one signed Execute that moves the authority PDA's
/// whole balance to the recipient (default: the payer). The authority is a
/// zero-data System account, so draining it to 0 lamports is allowed.
fn withdraw_all(o: &HashMap<String, String>) -> Result<(), String> {
    let rpc = rpc(o);
    let program: Pubkey = opt(o, "program-id")?.parse().map_err(|_| "bad --program-id")?;
    println!("== gate: is the deployed program the verified build?");
    gate::require_verified(&rpc, &program, opt(o, "expected-hash")?)?;
    println!("GATE OK\n");

    let payer = read_keypair_file(opt(o, "payer")?).map_err(|e| format!("payer keypair: {e}"))?;
    let key = VaultKey::load(opt(o, "vault-key")?)?;
    let out = o.get("out").cloned().unwrap_or("demo-out/withdraw-all".into());
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let cu_price: u64 = o.get("cu-price").map(|s| s.parse().unwrap_or(10_000)).unwrap_or(10_000);
    let recipient = recipient_or_payer(o, &payer.pubkey())?;

    let state = state_pda(&program, &key.pk);
    let authority = authority_pda(&program, &state);
    let vault = parse_vault(&rpc.get_account(&state).map_err(|e| format!("vault state: {e}"))?.data).ok_or("bad vault state")?;
    if vault.pk != key.pk || vault.algorithm != ALG_SLH_DSA_SHA2_128S {
        return Err("vault state does not hold this key".into());
    }
    let amount = rpc.get_balance(&authority).map_err(|e| e.to_string())?;
    let payer_before = rpc.get_balance(&payer.pubkey()).map_err(|e| e.to_string())?;
    println!("state      : {state}");
    println!("authority  : {authority} ({:.9} SOL)", amount as f64 / 1e9);
    println!("recipient  : {recipient}{}", if recipient == payer.pubkey() { " (= payer)" } else { "" });
    if amount == 0 {
        println!("nothing to withdraw");
        return Ok(());
    }
    let run_id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut d = Demo { rpc, payer, program, cu_price, log: Vec::new(), out: out.clone(), run_id };

    let deadline = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 3_600;
    let ixs = vec![CpiInstruction::from_ix(&system_transfer(&authority, &recipient, amount))];
    let digest = execute_digest(&program, &state, vault.nonce, deadline, &ixs);
    let sig = key.sign(&digest);
    if !pq::verify(&key.pk, &digest, &sig) {
        return Err("RustCrypto does not verify our own signature; aborting".into());
    }
    write_artifacts(&out, &key.pk, &digest, &sig, vault.nonce, deadline, &program, &state)?;
    println!("digest     : 0x{} (nonce {}, deadline {deadline})", hex(&digest), vault.nonce);

    let buffer = d.upload(&state, &sig, "withdraw-all")?;
    let exec = ix_execute(&program, &state, &buffer, deadline, &ixs);
    let ok = d.send(&format!("execute: withdraw all {:.9} SOL authority -> recipient", amount as f64 / 1e9), 800_000, &[exec], true)?;
    let close = ix_close_buffer(&program, &d.payer.pubkey(), &buffer);
    d.send("close_buffer (rent back)", 30_000, &[close], true)?;
    if !ok {
        return Err("withdraw-all execute failed".into());
    }
    let left = d.rpc.get_balance(&authority).unwrap_or(0);
    let payer_after = d.rpc.get_balance(&d.payer.pubkey()).map_err(|e| e.to_string())?;
    println!("\nauthority now {left} lamports; payer {:.9} -> {:.9} SOL", payer_before as f64 / 1e9, payer_after as f64 / 1e9);
    println!("log: {out}/demo-log-{run_id}.md");
    println!("WITHDRAW-ALL OK");
    Ok(())
}

/// Writes the raw values for an independent check (docs/DEMO-mainnet.md §4).
#[allow(clippy::too_many_arguments)]
fn write_artifacts(
    out: &str,
    pk: &[u8; 32],
    digest: &[u8; 32],
    sig: &[u8],
    nonce: u64,
    deadline: i64,
    program: &Pubkey,
    state: &Pubkey,
) -> Result<(), String> {
    let w = |name: &str, data: &[u8]| std::fs::write(format!("{out}/{name}"), data).map_err(|e| e.to_string());
    w("vault_pk.bin", pk)?;
    w("vault_pk.pem", pq::spki_pem(pk).as_bytes())?;
    w("digest.bin", digest)?;
    w("sig.bin", sig)?;
    let info = format!(
        "program_id={program}\nstate={state}\nnonce={nonce}\ndeadline={deadline}\npk=0x{}\ndigest=0x{}\nsig_sha256={}\n",
        hex(pk),
        hex(digest),
        hex(&sha256(&[sig]))
    );
    w("values.txt", info.as_bytes())
}

/// Re-verifies `<dir>/sig.bin` over `<dir>/digest.bin` with `<dir>/vault_pk.bin`.
fn verify_files(dir: &str) -> Result<(), String> {
    let r = |n: &str| std::fs::read(format!("{dir}/{n}")).map_err(|e| format!("{n}: {e}"));
    let (pk, digest, sig) = (r("vault_pk.bin")?, r("digest.bin")?, r("sig.bin")?);
    let ok = pq::verify(&pk, &digest, &sig);
    println!("RustCrypto slh-dsa, pure SLH-DSA-SHA2-128s, empty context: {}", if ok { "VALID" } else { "INVALID" });
    let mut flipped = sig.clone();
    flipped[FLIP_BYTE] ^= 1;
    println!("same signature with byte {FLIP_BYTE} bit 0 flipped: {}", if pq::verify(&pk, &digest, &flipped) { "VALID (!)" } else { "INVALID" });
    if ok {
        Ok(())
    } else {
        Err("signature does not verify".into())
    }
}
