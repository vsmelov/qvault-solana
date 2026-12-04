#!/usr/bin/env python3
"""Filter NIST ACVP SLH-DSA JSON vectors down to SLH-DSA-SHA2-128s (stdlib only).

Usage:
    python -I convert_acvp.py <sigVer internalProjection.json> <sigGen internalProjection.json> <out_dir>

Source: https://github.com/usnistgov/ACVP-Server/tree/<commit>/gen-val/json-files/
        SLH-DSA-sigVer-FIPS205/internalProjection.json and SLH-DSA-sigGen-FIPS205/internalProjection.json

Writes one line per test case to <out_dir>/acvp_sha2_128s.txt:

    kind tcId tgId interface preHash expected pk ctx msg sig

  kind      : "sigVer" or "sigGen" (sigGen cases are expected to verify)
  interface : "external" (FIPS 205 Alg 24, slh_verify with context) or "internal" (Alg 20)
  preHash   : "pure", "none" (internal) or "preHash" (HashSLH-DSA, Alg 25; skipped by the Rust test)
  expected  : 1 if the signature must verify, 0 otherwise
  ctx       : hex context; "-" if the interface has no context (internal), "=" for an empty context
Other empty hex strings are written as "-". Signing keys (sk) are not written.
"""
import hashlib
import json
import sys

PARAM = "SLH-DSA-SHA2-128s"


def hx(s: str) -> str:
    return s.lower() if s else "-"


def main() -> None:
    ver_path, gen_path, out_dir = sys.argv[1], sys.argv[2], sys.argv[3]
    lines = []
    counts = {}
    for kind, path in (("sigVer", ver_path), ("sigGen", gen_path)):
        raw = open(path, "rb").read()
        print(f"{kind}: {path} sha256={hashlib.sha256(raw).hexdigest()}")
        data = json.loads(raw)
        for g in data["testGroups"]:
            if g["parameterSet"] != PARAM:
                continue
            iface = g["signatureInterface"]
            pre = g["preHash"]
            for t in g["tests"]:
                expected = (1 if t["testPassed"] else 0) if kind == "sigVer" else 1
                ctx = hx(t["context"]) if iface == "external" else "-"
                if iface == "external" and t["context"] == "":
                    ctx = "="  # explicit empty context
                lines.append(" ".join([
                    kind, str(t["tcId"]), str(g["tgId"]), iface, pre, str(expected),
                    hx(t["pk"]), ctx, hx(t["message"]), hx(t["signature"]),
                ]))
                key = (kind, iface, pre)
                counts[key] = counts.get(key, 0) + 1
    with open(f"{out_dir}/acvp_sha2_128s.txt", "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    for k in sorted(counts):
        print(k, counts[k])
    print("total", len(lines))


if __name__ == "__main__":
    main()
