//! A real Jupiter v6 route, captured read-only from mainnet, executed by a
//! vault through `execute_from_buffer` on LiteSVM (docs/EXEC-FROM-BUFFER.md §9).
//!
//! `scripts/capture-jupiter-route.py` asks the Jupiter API for a route built
//! for this test vault's authority PDA, then snapshots every account and
//! program the route touches (plus Jupiter's lookup tables) into
//! `tests/fixtures/mainnet/jupiter-route*.txt`. Those files are large (program
//! ELFs) and git-ignored; the test runs every one it finds and prints SKIPPED
//! when there is none. The `.manifest` next to each lists the accounts with
//! their SHA-256, so a run can be matched to its snapshot.
//!
//! The route's own instructions (ATA creation, SOL wrap, the Jupiter swap,
//! the wSOL close) become the signed CPIs. The final transaction is a v0
//! transaction that uses Jupiter's own lookup tables.

use std::str::FromStr;

use qvault_tests::*;
use solana_account::Account;
use solana_address::Address;
use solana_clock::Clock;
use solana_instruction::{AccountMeta, Instruction};
use solana_message::AddressLookupTableAccount;
use solana_signer::Signer;

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const JUPITER: &str = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";

struct Fixture {
    slot: u64,
    time: i64,
    user: Address,
    quote_in: u64,
    quote_out: u64,
    threshold: u64,
    out_mint: Address,
    route: String,
    alts: Vec<Address>,
    ixs: Vec<(String, Instruction)>,
    accounts: Vec<(Address, Account)>,
    programs: Vec<(Address, Address, Vec<u8>)>,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn addr(s: &str) -> Address {
    Address::from_str(s).unwrap_or_else(|_| panic!("bad address {s}"))
}

fn fixture_dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/mainnet")
}

/// Every `jupiter-route*.txt` in the fixture directory, sorted.
fn fixtures() -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(fixture_dir())
        .map(|d| d.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    v.retain(|p: &std::path::PathBuf| {
        let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        n.starts_with("jupiter-route") && n.ends_with(".txt")
    });
    v.sort();
    v
}

fn load(path: &std::path::Path) -> Option<Fixture> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut f = Fixture {
        slot: 0,
        time: 0,
        user: Address::default(),
        quote_in: 0,
        quote_out: 0,
        threshold: 0,
        out_mint: Address::default(),
        route: String::new(),
        alts: vec![],
        ixs: vec![],
        accounts: vec![],
        programs: vec![],
    };
    for line in text.lines() {
        let mut w = line.split(' ');
        match w.next() {
            Some("slot") => f.slot = w.next()?.parse().ok()?,
            Some("time") => f.time = w.next()?.parse().ok()?,
            Some("user") => f.user = addr(w.next()?),
            Some("quote") => {
                f.quote_in = w.next()?.parse().ok()?;
                f.quote_out = w.next()?.parse().ok()?;
                f.threshold = w.next()?.parse().ok()?;
                let _in_mint = w.next()?;
                f.out_mint = addr(w.next()?);
            }
            Some("route") => f.route = line[6..].to_string(),
            Some("alt") => f.alts.push(addr(w.next()?)),
            Some("ix") => {
                let role = w.next()?.to_string();
                let program_id = addr(w.next()?);
                let data = hex(w.next().unwrap_or(""));
                f.ixs.push((role, Instruction { program_id, accounts: vec![], data }));
            }
            Some("meta") => {
                let key = addr(w.next()?);
                let s = w.next()? == "1";
                let wr = w.next()? == "1";
                f.ixs.last_mut()?.1.accounts.push(AccountMeta { pubkey: key, is_signer: s, is_writable: wr });
            }
            Some("account") => {
                let key = addr(w.next()?);
                let owner = addr(w.next()?);
                let lamports = w.next()?.parse().ok()?;
                let data = hex(w.next().unwrap_or(""));
                f.accounts.push((key, Account { lamports, data, owner, executable: false, rent_epoch: u64::MAX }));
            }
            Some("program") => {
                let key = addr(w.next()?);
                let loader = addr(w.next()?);
                f.programs.push((key, loader, hex(w.next()?)));
            }
            _ => {}
        }
    }
    Some(f)
}

/// Lookup table contents from its account data (56-byte meta, then addresses).
fn table_of(key: Address, acc: &Account) -> AddressLookupTableAccount {
    let addresses = acc.data[56..].chunks_exact(32).map(|c| Address::from(<[u8; 32]>::try_from(c).unwrap())).collect();
    AddressLookupTableAccount { key, addresses }
}

/// "Program <id> consumed N of M compute units" for the outermost invocation of `program`.
fn consumed_by(logs: &[String], program: &str) -> Vec<u64> {
    let prefix = format!("Program {program} consumed ");
    logs.iter()
        .filter_map(|l| l.strip_prefix(&prefix))
        .filter_map(|rest| rest.split(' ').next()?.parse().ok())
        .collect()
}

#[test]
fn jupiter_routes_from_mainnet_snapshots() {
    let key = PqKey::from_label("jupiter-route");
    let authority = authority_pda(&state_pda(&key.pk).0).0;
    let files = fixtures();
    if files.is_empty() {
        println!(
            "SKIPPED: no fixture in {}. Capture one (read-only) with: python3 scripts/capture-jupiter-route.py --user {authority}",
            fixture_dir().display()
        );
        return;
    }
    for path in files {
        let fx = load(&path).unwrap_or_else(|| panic!("unreadable fixture {}", path.display()));
        println!("[jup] {}", path.file_name().unwrap().to_string_lossy());
        run_route(&key, fx);
    }
}

fn run_route(key: &PqKey, fx: Fixture) {
    let state = state_pda(&key.pk).0;
    let authority = authority_pda(&state).0;
    assert_eq!(fx.user, authority, "the fixture was captured for another vault");
    println!("[jup] route: {} (slot {})", fx.route, fx.slot);

    let mut env = Env::new();
    for (id, loader, elf) in &fx.programs {
        env.svm
            .add_program_with_loader(*id, elf, *loader)
            .unwrap_or_else(|e| panic!("load program {id}: {e:?}"));
    }
    for (k, acc) in &fx.accounts {
        env.svm.set_account(*k, acc.clone()).unwrap();
    }
    // Lookup tables need the clock past their last extension; AMMs read the clock.
    env.svm.warp_to_slot(fx.slot + 1);
    let mut clock: Clock = env.svm.get_sysvar();
    clock.unix_timestamp = fx.time;
    env.svm.set_sysvar(&clock);
    let deadline = fx.time + 600;

    // The vault, funded with the swap input plus rent for the route's ATAs.
    assert_eq!(env.init_vault(&key.pk), state);
    ok(env.send(&[system_transfer(&env.payer.pubkey(), &authority, fx.quote_in + LAMPORTS_PER_SOL / 10)], &[]));
    let out_program = fx.accounts.iter().find(|(k, _)| *k == fx.out_mint).map(|(_, a)| a.owner).expect("output mint in fixture");
    let out_ata = ata_address(&authority, &fx.out_mint, &out_program);

    // The route's instructions as signed CPIs. The authority is their only signer.
    let mut ixs = Vec::new();
    for (role, ix) in &fx.ixs {
        for m in &ix.accounts {
            assert!(!m.is_signer || m.pubkey == authority, "{role}: unexpected signer {}", m.pubkey);
        }
        ixs.push(CpiInstruction::from_ix(ix));
    }
    let metas: usize = ixs.iter().map(|ix| ix.accounts.len()).sum();
    let swap_metas = fx.ixs.iter().find(|(r, _)| r == "swap").map(|(_, ix)| ix.accounts.len()).unwrap_or(0);
    let roles: Vec<&str> = fx.ixs.iter().map(|(r, _)| r.as_str()).collect();

    // Sign (tag 3, executor = the wallet's fee payer) and upload both buffers.
    let writer = env.funded_keypair(LAMPORTS_PER_SOL);
    let w = writer.pubkey();
    let payload = payload_bytes(&ixs);
    let sig = key.sign(&execute_from_buffer_digest(&state, 0, deadline, &w, &payload));
    let (sig_buffer, sig_txs) = env.upload_sig(&state, &writer, &sig);
    let up = env.upload_action(&state, &writer, &payload);
    println!(
        "[jup] {} CPIs {roles:?}, {metas} signed metas (swap: {swap_metas}), payload {} B: {} signature txs + {} action txs",
        ixs.len(),
        payload.len(),
        sig_txs + 1,
        up.txs
    );

    // Inline would need the payload in the transaction.
    let inline = Env::ix_execute(&state, &sig_buffer, deadline, &ixs);
    println!("[jup] inline execute would be {} bytes (legacy)", env.legacy_size_of(&writer, &[cu_limit(1_400_000), inline]));

    // Final v0 transaction with Jupiter's own lookup tables.
    let tables: Vec<AddressLookupTableAccount> = fx
        .alts
        .iter()
        .map(|k| table_of(*k, &fx.accounts.iter().find(|(a, _)| a == k).expect("ALT in fixture").1))
        .collect();
    let final_ixs = vec![
        cu_limit(1_400_000),
        cu_price(1),
        Env::ix_execute_from_buffer(&state, &sig_buffer, &up.buffer, &w, deadline, &ixs),
        Env::ix_close_action_buffer(&w, &up.buffer),
    ];
    let tx = env.build_v0(&writer, &final_ixs, &[&writer], &tables);
    let msg = tx.message.clone();
    let static_keys = msg.static_account_keys().len();
    let loaded: usize = msg.address_table_lookups().map(|l| l.iter().map(|t| t.writable_indexes.len() + t.readonly_indexes.len()).sum()).unwrap_or(0);
    let (res, size) = env.send_v0(&writer, &final_ixs, &[&writer], &tables);
    println!(
        "[jup] final tx: v0, {size} bytes, {} lookup tables, {static_keys} static + {loaded} looked-up accounts = {} (limit 64)",
        tables.len(),
        static_keys + loaded
    );
    let meta = match res {
        Ok(m) => m,
        Err(f) => panic!("route failed: {:?}\n{}", f.err, f.meta.logs.join("\n")),
    };
    let jup_cu = consumed_by(&meta.logs, JUPITER);
    println!(
        "[cu] jupiter route via execute_from_buffer: total {} CU, verify {:?} CU, Jupiter CPI {:?} CU",
        meta.compute_units_consumed,
        verify_cu_from_logs(&meta.logs),
        jup_cu
    );

    let out = token_amount(&env.svm.get_account(&out_ata).expect("output ATA").data);
    println!("[jup] out {out} (quote {}, min {})", fx.quote_out, fx.threshold);
    assert!(out >= fx.threshold, "received {out} < min out {}", fx.threshold);
    assert_eq!(env.vault(&state).nonce, 1);
    assert_eq!(env.lamports(&up.buffer), 0, "action buffer closed in the final transaction");
}
