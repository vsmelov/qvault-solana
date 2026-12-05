#!/usr/bin/env python3
"""Capture a real Jupiter v6 route and every mainnet account it touches, for
the LiteSVM test `tests/tests/jupiter_route.rs` (docs/EXEC-FROM-BUFFER.md §9).

READ-ONLY. It sends no transaction and holds no key. It
  1. asks the Jupiter quote API for a route (restricted to open AMMs) and for
     the route's instructions, built for `--user` (the test vault's authority PDA);
  2. reads every account those instructions reference, the programs (ELF from
     ProgramData), and the route's address lookup tables, in one consistent
     `getMultipleAccounts` snapshot where possible;
  3. writes a plain-text fixture (hex data; no extra Rust dependencies needed).

The fixture is large (program ELFs) and is NOT committed: it lives in
tests/fixtures/mainnet/ (git-ignored). The test prints SKIPPED without it.

  python3 scripts/capture-jupiter-route.py --user <authority PDA printed by the test> \
      [--in So111...112] [--out <mint>] [--amount 100000000] [--max-accounts 40]

Stdlib only. Network: the Jupiter lite API and a public mainnet RPC.
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.parse
import urllib.request

JUP = "https://lite-api.jup.ag/swap/v1"
UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111"
LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
LOADER_V4 = "LoaderV411111111111111111111111111111111111"
NATIVE = "NativeLoader1111111111111111111111111111111"
SYSVAR_OWNER = "Sysvar1111111111111111111111111111111111111"
# Open, permissionless AMMs whose programs are self-contained; proprietary
# market makers (quotes signed off-chain, oracle feeds pushed by the operator)
# are excluded so the snapshot behaves on LiteSVM as it did on mainnet.
DEFAULT_DEXES = "Whirlpool,Raydium CLMM,Raydium,Meteora DLMM,Raydium CP,Meteora DAMM v2"

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + raw


def b58encode(b):
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + out


def http(url, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "User-Agent": "qvault-fixture/1"})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read())
        except Exception as e:  # rate limits on the public RPC: back off
            if attempt == 5:
                raise
            print(f"  retry {attempt + 1}: {e}", file=sys.stderr)
            time.sleep(2 + 3 * attempt)


def rpc(url, method, params):
    r = http(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in r:
        raise RuntimeError(f"{method}: {r['error']}")
    return r["result"]


def get_accounts(url, keys):
    """getMultipleAccounts in batches of 100 (base64). Returns ({key: account|None}, context slot)."""
    out, slot = {}, 0
    for i in range(0, len(keys), 100):
        batch = keys[i : i + 100]
        res = rpc(url, "getMultipleAccounts", [batch, {"encoding": "base64", "commitment": "confirmed"}])
        slot = max(slot, res["context"]["slot"])
        for k, a in zip(batch, res["value"]):
            out[k] = a
    return out, slot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", required=True, help="the vault authority PDA the route is built for")
    ap.add_argument("--in", dest="inp", default="So11111111111111111111111111111111111111112")
    ap.add_argument("--out", default="JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN")
    ap.add_argument("--amount", default="100000000", help="input amount(s) in base units, comma-separated; tried in order")
    ap.add_argument("--min-hops", type=int, default=1, help="retry the amounts (up to 5 rounds) until the route has at least this many legs")
    ap.add_argument("--slippage-bps", default="300")
    ap.add_argument("--max-accounts", default="40")
    ap.add_argument("--dexes", default=DEFAULT_DEXES)
    ap.add_argument("--rpc", default="https://api.mainnet-beta.solana.com")
    ap.add_argument("--fixture", default=os.path.join(os.path.dirname(__file__), "..", "tests", "fixtures", "mainnet", "jupiter-route.txt"), help="output file; the test runs every tests/fixtures/mainnet/jupiter-route*.txt")
    a = ap.parse_args()

    quote = None
    for _round in range(5):
        for amount in a.amount.split(","):
            q = {
                "inputMint": a.inp, "outputMint": a.out, "amount": amount, "slippageBps": a.slippage_bps,
                "maxAccounts": a.max_accounts, "dexes": a.dexes, "restrictIntermediateTokens": "true",
            }
            cand = http(f"{JUP}/quote?{urllib.parse.urlencode(q)}")
            if "routePlan" in cand and len(cand["routePlan"]) >= a.min_hops:
                quote = cand
                break
            print(f"  amount {amount}: {len(cand.get('routePlan', []))} leg(s), retrying", file=sys.stderr)
        if quote:
            break
        time.sleep(3)
    if not quote:
        sys.exit("no route with enough legs")
    hops = [f"{s['swapInfo']['label']} {s['swapInfo']['inputMint'][:4]}->{s['swapInfo']['outputMint'][:4]} ({s['percent']}%)" for s in quote["routePlan"]]
    print("route:", " | ".join(hops))
    print("in", quote["inAmount"], "out", quote["outAmount"], "min out", quote["otherAmountThreshold"])

    sw = http(f"{JUP}/swap-instructions", {
        "quoteResponse": quote, "userPublicKey": a.user, "wrapAndUnwrapSol": True,
        "dynamicComputeUnitLimit": False, "prioritizationFeeLamports": 0,
    })
    if "swapInstruction" not in sw:
        sys.exit(f"swap-instructions failed: {sw}")
    ixs = []
    for role, lst in [("setup", sw.get("setupInstructions") or []), ("swap", [sw["swapInstruction"]]),
                      ("cleanup", [sw["cleanupInstruction"]] if sw.get("cleanupInstruction") else []),
                      ("other", sw.get("otherInstructions") or [])]:
        for ix in lst:
            ixs.append((role, ix))
    alts = sw.get("addressLookupTableAddresses") or []

    keys = []
    for _, ix in ixs:
        for k in [ix["programId"]] + [m["pubkey"] for m in ix["accounts"]]:
            if k not in keys:
                keys.append(k)
    for k in alts:
        if k not in keys:
            keys.append(k)
    accounts, slot = get_accounts(a.rpc, keys)

    # Programs: ELF bytes from ProgramData (loader v3), the account itself (v2), or after the v4 header.
    programs = {}
    pd_keys = {}
    for k, acc in accounts.items():
        if acc and acc["executable"]:
            owner = acc["owner"]
            data = base64.b64decode(acc["data"][0])
            if owner == UPGRADEABLE:
                pd_keys[k] = b58encode(data[4:36])
            elif owner == LOADER_V2:
                programs[k] = (owner, data)
            elif owner == LOADER_V4:
                programs[k] = (owner, data[48:])
    for prog, pd in pd_keys.items():
        res = rpc(a.rpc, "getAccountInfo", [pd, {"encoding": "base64", "commitment": "confirmed"}])
        data = base64.b64decode(res["value"]["data"][0])
        # Keep the zero padding: an ELF may legitimately end in zero bytes.
        programs[prog] = (UPGRADEABLE, data[45:])

    block_time = None
    try:
        block_time = rpc(a.rpc, "getBlockTime", [slot])
    except Exception:
        pass
    if block_time is None:
        block_time = int(time.time())

    os.makedirs(os.path.dirname(os.path.abspath(a.fixture)), exist_ok=True)
    manifest = []
    with open(a.fixture, "w") as f:
        f.write("# qvault jupiter-route fixture v1 (scripts/capture-jupiter-route.py); mainnet snapshot, read-only\n")
        f.write(f"slot {slot}\ntime {block_time}\nuser {a.user}\n")
        f.write(f"quote {quote['inAmount']} {quote['outAmount']} {quote['otherAmountThreshold']} {a.inp} {a.out}\n")
        f.write("route " + " | ".join(hops) + "\n")
        for k in alts:
            f.write(f"alt {k}\n")
        for role, ix in ixs:
            f.write(f"ix {role} {ix['programId']} {base64.b64decode(ix['data']).hex()}\n")
            for m in ix["accounts"]:
                f.write(f"meta {m['pubkey']} {int(m['isSigner'])} {int(m['isWritable'])}\n")
        for k in keys:
            acc = accounts.get(k)
            if not acc or acc["owner"] in (SYSVAR_OWNER, NATIVE) or acc["executable"]:
                continue
            data = base64.b64decode(acc["data"][0])
            f.write(f"account {k} {acc['owner']} {acc['lamports']} {data.hex()}\n")
            manifest.append((k, acc["owner"], len(data), hashlib.sha256(data).hexdigest()))
        for k, (loader, elf) in programs.items():
            f.write(f"program {k} {loader} {elf.hex()}\n")
            manifest.append((k, loader, len(elf), hashlib.sha256(elf).hexdigest()))
    print(f"slot {slot}, block time {block_time}: {len(ixs)} instructions, {len(keys)} keys, {len(alts)} lookup tables, {len(programs)} programs")
    print(f"fixture: {os.path.abspath(a.fixture)} ({os.path.getsize(a.fixture)} bytes)")
    with open(a.fixture + ".manifest", "w") as f:
        f.write(f"# slot {slot}; route {' | '.join(hops)}\n")
        for k, owner, n, h in manifest:
            f.write(f"{k} {owner} {n} {h}\n")


if __name__ == "__main__":
    main()
