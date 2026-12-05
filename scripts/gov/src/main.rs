//! qvault governance client (docs/SPEC-qvault-solana-v1.md §6, scripts/gov/RUNBOOK-governance.md).
//!
//! ```text
//! qvault_gov pubkey          --gov-key KEY.json
//! qvault_gov status          [--rpc URL] [--program-id ID]
//! qvault_gov init            --payer UPGRADE_AUTHORITY.json --gov-key KEY.json
//! qvault_gov propose-upgrade --payer FEE_PAYER.json --gov-key KEY.json --buffer ADDR [--spill ADDR]
//! qvault_gov execute-upgrade --payer FEE_PAYER.json
//! qvault_gov cancel          --payer FEE_PAYER.json --gov-key KEY.json
//! qvault_gov propose-rotate  --payer FEE_PAYER.json --gov-key KEY.json --new-pk 0x<32 bytes>
//! qvault_gov execute-rotate  --payer FEE_PAYER.json
//! qvault_gov propose-close   --payer FEE_PAYER.json --gov-key KEY.json --recipient ADDR   (IRREVERSIBLE, empty every vault first)
//! qvault_gov execute-close   --payer FEE_PAYER.json
//! qvault_gov propose-verify  --payer FEE_PAYER.json --gov-key KEY.json --pda-tx <base58 from `solana-verify export-pda-tx --uploader <gov authority PDA>`>
//! qvault_gov execute-verify  --payer FEE_PAYER.json --pda-tx <the same base58>
//! common options: [--rpc URL (default https://api.devnet.solana.com)] [--program-id ID] [--cu-price MICROLAMPORTS]
//! ```
//!
//! Every signed action reads the nonce and cluster id from the on-chain
//! governance state, signs the digest with SLH-DSA (FIPS 205, Algorithm 22),
//! re-verifies the signature off-chain with the RustCrypto implementation,
//! uploads it in 9 `write_buffer` transactions, sends the action, and closes the
//! signature buffer. Executes need only a fee payer: they are permissionless.
//! Secret keys are never printed; only public keys are.

mod gov;
mod pq;

use std::collections::HashMap;
use std::time::Duration;

use solana_commitment_config::CommitmentConfig;
use solana_instruction::Instruction;
use solana_keypair::{read_keypair_file, Keypair};
use solana_message::Message;
use solana_pubkey::Pubkey;
use solana_rpc_client::rpc_client::RpcClient;
use solana_signer::Signer;
use solana_transaction::Transaction;

use crate::gov::*;
use crate::pq::{decode_hex, hex, VaultKey};

const DEFAULT_RPC: &str = "https://api.devnet.solana.com";
const MAINNET_PROGRAM: &str = "7cU6G8HMSj5RitJ3tR8E4QkusZAZc36eARReQbg21huL";
/// Signature bytes per `write_buffer` transaction (fits with the ComputeBudget instructions).
const WRITE_CHUNK: usize = 950;
const DEADLINE_SECS: i64 = 3_600;

fn main() {
    if let Err(e) = real_main() {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

type Opts = HashMap<String, String>;

fn parse_args() -> (String, Opts) {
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

fn opt<'a>(o: &'a Opts, k: &str) -> Result<&'a str, String> {
    o.get(k).map(String::as_str).ok_or(format!("missing --{k}"))
}

fn pubkey_opt(o: &Opts, k: &str) -> Result<Pubkey, String> {
    opt(o, k)?.parse().map_err(|_| format!("bad --{k}"))
}

fn real_main() -> Result<(), String> {
    let (cmd, o) = parse_args();
    let program: Pubkey = o.get("program-id").map(String::as_str).unwrap_or(MAINNET_PROGRAM).parse().map_err(|_| "bad --program-id")?;
    match cmd.as_str() {
        "pubkey" => {
            let key = VaultKey::load(opt(&o, "gov-key")?)?;
            println!("gov pk (32 B)        : 0x{}", hex(&key.pk));
            println!("gov state PDA        : {}", gov_pda(&program));
            println!("gov authority PDA    : {}  (the program's upgrade authority after step 3)", gov_authority_pda(&program));
            println!("OtterSec verify PDA  : {}  (written by gov_execute_verify)", otter_build_params_pda(&program));
            Ok(())
        }
        "status" => status(&rpc(&o), &program),
        "init" | "propose-upgrade" | "execute-upgrade" | "cancel" | "propose-rotate" | "execute-rotate" | "propose-close" | "execute-close" | "propose-verify" | "execute-verify" => {
            let mut c = Ctx {
                rpc: rpc(&o),
                payer: read_keypair_file(opt(&o, "payer")?).map_err(|e| format!("read --payer: {e}"))?,
                program,
                cu_price: o.get("cu-price").map(|s| s.parse().map_err(|_| "bad --cu-price")).transpose()?.unwrap_or(10_000),
            };
            let key = || VaultKey::load(opt(&o, "gov-key")?);
            match cmd.as_str() {
                "init" => init(&mut c, &key()?),
                "propose-upgrade" => propose_upgrade(&mut c, &key()?, &pubkey_opt(&o, "buffer")?, o.get("spill").map(|_| pubkey_opt(&o, "spill")).transpose()?),
                "execute-upgrade" => execute_upgrade(&mut c),
                "cancel" => cancel(&mut c, &key()?),
                "propose-rotate" => {
                    let pk: [u8; 32] = decode_hex(opt(&o, "new-pk")?)?.try_into().map_err(|_| "--new-pk must be 32 bytes")?;
                    propose_rotate(&mut c, &key()?, &pk)
                }
                "execute-rotate" => execute_simple(&mut c, "execute-rotate", GovKind::Rotate),
                "propose-close" => propose_close(&mut c, &key()?, &pubkey_opt(&o, "recipient")?),
                "execute-close" => execute_close(&mut c),
                "propose-verify" => propose_verify(&mut c, &key()?, opt(&o, "pda-tx")?),
                "execute-verify" => execute_verify(&mut c, opt(&o, "pda-tx")?),
                _ => unreachable!(),
            }
        }
        _ => Err("usage: qvault_gov pubkey|status|init|propose-upgrade|execute-upgrade|cancel|propose-rotate|execute-rotate|propose-close|execute-close|propose-verify|execute-verify … (see the source header)".into()),
    }
}

fn rpc(o: &Opts) -> RpcClient {
    let url = o.get("rpc").map(String::as_str).unwrap_or(DEFAULT_RPC);
    RpcClient::new_with_timeout_and_commitment(url.to_string(), Duration::from_secs(60), CommitmentConfig::confirmed())
}

struct Ctx {
    rpc: RpcClient,
    payer: Keypair,
    program: Pubkey,
    cu_price: u64,
}

impl Ctx {
    /// Signs with the payer, sends, waits for confirmation. Preflight is on: a
    /// failing action is reported with its program logs and sends nothing.
    fn send(&self, step: &str, cu_units: u32, ixs: &[Instruction]) -> Result<(), String> {
        let mut all = vec![cu_limit(cu_units), cu_price(self.cu_price)];
        all.extend_from_slice(ixs);
        let bh = self.rpc.get_latest_blockhash().map_err(|e| format!("blockhash: {e}"))?;
        let tx = Transaction::new(&[&self.payer], Message::new(&all, Some(&self.payer.pubkey())), bh);
        let sig = self.rpc.send_and_confirm_transaction(&tx).map_err(|e| format!("{step}: {e}"))?;
        println!("  {step}: {sig}");
        Ok(())
    }

    fn gov_state(&self) -> Result<GovView, String> {
        let acc = self.rpc.get_account(&gov_pda(&self.program)).map_err(|_| "governance is not initialised (run `init`)".to_string())?;
        GovView::parse(&acc.data)
    }

    fn now(&self) -> Result<i64, String> {
        let slot = self.rpc.get_slot().map_err(|e| e.to_string())?;
        self.rpc.get_block_time(slot).map_err(|e| format!("block time: {e}"))
    }

    /// Signs `digest`, checks the signature off-chain, uploads it, and returns the buffer address.
    fn sign_and_upload(&self, key: &VaultKey, digest: &[u8; 32]) -> Result<Pubkey, String> {
        let sig = key.sign(digest);
        if !pq::verify(&key.pk, digest, &sig) {
            return Err("internal: the fresh signature does not verify".into());
        }
        let writer = self.payer.pubkey();
        let buffer = gov_buffer_pda(&self.program, &writer);
        if self.rpc.get_account(&buffer).is_err() {
            self.send("gov_open_buffer", 30_000, &[ix_gov_open_buffer(&self.program, &writer)])?;
        }
        let n = sig.len().div_ceil(WRITE_CHUNK);
        for (i, chunk) in sig.chunks(WRITE_CHUNK).enumerate() {
            let ix = ix_write_buffer(&self.program, &writer, &buffer, (i * WRITE_CHUNK) as u16, chunk);
            self.send(&format!("write_buffer {}/{n}", i + 1), 20_000, &[ix])?;
        }
        Ok(buffer)
    }

    fn close_sig_buffer(&self, buffer: &Pubkey) -> Result<(), String> {
        self.send("close_buffer (rent back)", 30_000, &[ix_close_buffer(&self.program, &self.payer.pubkey(), buffer)])
    }

    /// Reads the state, refuses a key that is not the governance key, and signs one action.
    fn signed_action(&self, key: &VaultKey, kind: GovKind, action_hash: &dyn Fn(&GovView) -> Result<[u8; 32], String>) -> Result<(GovView, i64, Pubkey), String> {
        let st = self.gov_state()?;
        if st.pk != key.pk {
            return Err(format!("--gov-key (pk 0x{}) is not the on-chain governance key (0x{})", hex(&key.pk), hex(&st.pk)));
        }
        let deadline = self.now()? + DEADLINE_SECS;
        let digest = gov_digest(&self.program, &st.cluster_id, kind as u8, st.nonce, deadline, &action_hash(&st)?);
        let buffer = self.sign_and_upload(key, &digest)?;
        Ok((st, deadline, buffer))
    }
}

fn status(rpc: &RpcClient, program: &Pubkey) -> Result<(), String> {
    println!("program              : {program}");
    println!("gov authority PDA    : {}", gov_authority_pda(program));
    let pd = rpc.get_account(&programdata_pda(program)).map_err(|e| format!("programdata: {e}"))?;
    match programdata_authority(&pd.data) {
        Some(a) => println!("upgrade authority    : {a}{}", if a == gov_authority_pda(program) { "   (governance PDA)" } else { "   (NOT the governance PDA)" }),
        None => println!("upgrade authority    : none (immutable)"),
    }
    match rpc.get_account(&gov_pda(program)) {
        Err(_) => println!("governance           : not initialised"),
        Ok(acc) => {
            let g = GovView::parse(&acc.data)?;
            println!("governance pk        : 0x{}", hex(&g.pk));
            println!("nonce                : {}", g.nonce);
            println!("cluster id           : 0x{}", hex(&g.cluster_id));
            match g.pending_kind {
                0 => println!("pending action       : none"),
                k => {
                    let slot = rpc.get_slot().map_err(|e| e.to_string())?;
                    let now = rpc.get_block_time(slot).map_err(|e| e.to_string())?;
                    let name = match k { 1 => "UPGRADE", 2 => "ROTATE KEY", 3 => "CLOSE PROGRAM", 6 => "OTTERSEC VERIFY-PDA WRITE", _ => "?" };
                    println!("pending action       : {name}");
                    println!("  eta (unix)         : {}  ({} s from now)", g.eta, g.eta - now);
                    println!("  proposal digest    : 0x{}", hex(&g.proposal_digest));
                    match k {
                        1 => {
                            println!("  buffer             : {}", Pubkey::new_from_array(g.buffer));
                            println!("  buffer sha256      : {}", hex(&g.buffer_sha256));
                            println!("  rent refund to     : {}", Pubkey::new_from_array(g.spill));
                        }
                        2 => println!("  new key            : 0x{}", hex(&g.new_pk)),
                        6 => {
                            println!("  verify program code: {}  (sha256 of `solana program dump`)", hex(&g.buffer_sha256));
                            println!("  ix data sha256     : {}", hex(&g.new_pk));
                        }
                        _ => println!("  recipient          : {}", Pubkey::new_from_array(g.spill)),
                    }
                }
            }
        }
    }
    Ok(())
}

fn init(c: &mut Ctx, key: &VaultKey) -> Result<(), String> {
    if c.rpc.get_account(&gov_pda(&c.program)).is_ok() {
        return Err("governance is already initialised".into());
    }
    let pd = c.rpc.get_account(&programdata_pda(&c.program)).map_err(|e| format!("programdata: {e}"))?;
    let me = c.payer.pubkey();
    if programdata_authority(&pd.data) != Some(me) {
        return Err(format!("--payer {me} is not the program's current upgrade authority ({:?})", programdata_authority(&pd.data)));
    }
    let deadline = c.now()? + DEADLINE_SECS;
    // Proof of possession: nonce 0, no cluster id (SPEC §6.6).
    let digest = gov_digest(&c.program, &[0u8; 32], GovKind::Init as u8, 0, deadline, &init_action_hash(&key.pk, &me));
    let buffer = c.sign_and_upload(key, &digest)?;
    c.send("gov_init", 1_400_000, &[ix_gov_init(&c.program, &me, &buffer, deadline, &key.pk)])?;
    c.close_sig_buffer(&buffer)?;
    println!("governance initialised. Next: move the upgrade authority to {}", gov_authority_pda(&c.program));
    Ok(())
}

fn propose_upgrade(c: &mut Ctx, key: &VaultKey, buffer: &Pubkey, spill: Option<Pubkey>) -> Result<(), String> {
    let acc = c.rpc.get_account(buffer).map_err(|e| format!("upgrade buffer: {e}"))?;
    let authority = gov_authority_pda(&c.program);
    if buffer_authority(&acc.data) != Some(authority) {
        return Err(format!("the buffer's authority is {:?}, it must be {authority}:\n  solana program set-buffer-authority {buffer} --new-buffer-authority {authority}", buffer_authority(&acc.data)));
    }
    let sha = crate::gov::sha256(&[&acc.data[37..]]);
    let spill = spill.unwrap_or(c.payer.pubkey());
    println!("buffer sha256 (program bytes): {}", hex(&sha));
    let (_, deadline, sb) = c.signed_action(key, GovKind::Upgrade, &|_| Ok(upgrade_action_hash(buffer, &sha, &spill)))?;
    c.send("gov_propose_upgrade", 1_400_000, &[ix_gov_propose_upgrade(&c.program, &sb, buffer, deadline, &sha, &spill)])?;
    c.close_sig_buffer(&sb)?;
    status(&c.rpc, &c.program)
}

fn cancel(c: &mut Ctx, key: &VaultKey) -> Result<(), String> {
    let (_, deadline, sb) = c.signed_action(key, GovKind::Cancel, &|st| {
        if st.pending_kind == 0 { Err("nothing is pending".into()) } else { Ok(sha256(&[&st.proposal_digest])) }
    })?;
    let st = c.gov_state()?;
    let upgrade = (st.pending_kind == GovKind::Upgrade as u8).then(|| (Pubkey::new_from_array(st.buffer), Pubkey::new_from_array(st.spill)));
    c.send("gov_cancel", 1_400_000, &[ix_gov_cancel(&c.program, &sb, deadline, upgrade)])?;
    c.close_sig_buffer(&sb)?;
    status(&c.rpc, &c.program)
}

fn propose_rotate(c: &mut Ctx, key: &VaultKey, new_pk: &[u8; 32]) -> Result<(), String> {
    let (_, deadline, sb) = c.signed_action(key, GovKind::Rotate, &|_| Ok(rotate_action_hash(new_pk)))?;
    c.send("gov_propose_rotate", 1_400_000, &[ix_gov_propose_rotate(&c.program, &sb, deadline, new_pk)])?;
    c.close_sig_buffer(&sb)?;
    status(&c.rpc, &c.program)
}

fn propose_close(c: &mut Ctx, key: &VaultKey, recipient: &Pubkey) -> Result<(), String> {
    eprintln!("WARNING: closing the program makes EVERY vault's funds unreachable forever. Empty all vaults first.");
    let (_, deadline, sb) = c.signed_action(key, GovKind::Close, &|_| Ok(sha256(&[recipient.as_ref()])))?;
    c.send("gov_propose_close", 1_400_000, &[ix_gov_propose_close(&c.program, &sb, deadline, recipient)])?;
    c.close_sig_buffer(&sb)?;
    status(&c.rpc, &c.program)
}

/// Waits (prints) if `eta` is in the future, then returns the state.
fn pending_of(c: &Ctx, kind: GovKind) -> Result<GovView, String> {
    let st = c.gov_state()?;
    if st.pending_kind != kind as u8 {
        return Err(format!("pending action is kind {}, expected {}", st.pending_kind, kind as u8));
    }
    let now = c.now()?;
    if now < st.eta {
        return Err(format!("timelock: eta is {} s away (eta {}, chain time {now}); retry later", st.eta - now, st.eta));
    }
    Ok(st)
}

fn execute_upgrade(c: &mut Ctx) -> Result<(), String> {
    let st = pending_of(c, GovKind::Upgrade)?;
    let (buffer, spill) = (Pubkey::new_from_array(st.buffer), Pubkey::new_from_array(st.spill));
    c.send("gov_execute_upgrade", 400_000, &[ix_gov_execute_upgrade(&c.program, &buffer, &spill)])?;
    status(&c.rpc, &c.program)
}

fn execute_close(c: &mut Ctx) -> Result<(), String> {
    let st = pending_of(c, GovKind::Close)?;
    let recipient = Pubkey::new_from_array(st.spill);
    eprintln!("closing the program; vault funds become unreachable forever");
    c.send("gov_execute_close", 200_000, &[ix_gov_execute_close(&c.program, &recipient)])?;
    Ok(())
}

fn execute_simple(c: &mut Ctx, name: &str, kind: GovKind) -> Result<(), String> {
    pending_of(c, kind)?;
    c.send(name, 100_000, &[ix_gov_execute_rotate(&c.program)])?;
    status(&c.rpc, &c.program)
}

/// SPEC §6.13. `pda_tx` is the base58 transaction `solana-verify export-pda-tx
/// --uploader <gov authority PDA>` printed; only its verify instruction's data
/// is used. Pins the verify program's current code hash.
fn propose_verify(c: &mut Ctx, key: &VaultKey, pda_tx: &str) -> Result<(), String> {
    let data = otter_ix_from_pda_tx(pda_tx, &c.program)?;
    let pd = c.rpc.get_account(&verify_program_data_pda()).map_err(|e| format!("verify ProgramData: {e}"))?;
    if pd.data.len() <= 45 {
        return Err("verify ProgramData too short".into());
    }
    let code = sha256(&[&pd.data[45..]]);
    let data_sha = sha256(&[&data]);
    let auth = gov_authority_pda(&c.program);
    let bal = c.rpc.get_balance(&auth).unwrap_or(0);
    println!("verify program code sha256 : {}  (= sha256 of `solana program dump {OTTER_VERIFY_ID}`)", hex(&code));
    println!("verify ix data sha256      : {}  ({} bytes)", hex(&data_sha), data.len());
    println!("verify PDA                 : {}", otter_build_params_pda(&c.program));
    println!("gov authority balance      : {bal} lamports (pays the PDA rent at execute; fund it with ~0.01 SOL)");
    let (_, deadline, sb) = c.signed_action(key, GovKind::Verify, &|_| Ok(verify_action_hash(&code, &data_sha)))?;
    c.send("gov_propose_verify", 1_400_000, &[ix_gov_propose_verify(&c.program, &sb, deadline, &code, &data_sha)])?;
    c.close_sig_buffer(&sb)?;
    status(&c.rpc, &c.program)
}

fn execute_verify(c: &mut Ctx, pda_tx: &str) -> Result<(), String> {
    let st = pending_of(c, GovKind::Verify)?;
    let data = otter_ix_from_pda_tx(pda_tx, &c.program)?;
    if sha256(&[&data]) != st.new_pk {
        return Err("--pda-tx data is not the proposed one (sha256 differs from the pending record)".into());
    }
    c.send("gov_execute_verify", 400_000, &[ix_gov_execute_verify(&c.program, &data)])?;
    status(&c.rpc, &c.program)
}
