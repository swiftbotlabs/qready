#!/usr/bin/env python3
"""Scan the top-N programs of a usage sample and publish a readiness table.

Usage: python3 tools/readiness_table.py readiness/<date>/sample.json --top 50
Writes next to the sample: reports/<id>.json + .md, results.json, README.md (table + method), index.html.
"""
import argparse
import collections
import html
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from qready.chain import Rpc, ChainError, DEFAULT_RPC  # noqa: E402
from qready.elf import ElfError  # noqa: E402
from qready.report import write  # noqa: E402
from qready.scan import scan_program  # noqa: E402

# Labels used only when the program embeds no security.txt name; each is a widely published program id.
WELL_KNOWN = {
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "SPL Token",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "SPL Associated Token Account",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr": "SPL Memo",
    "6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P": "Pump.fun bonding curve",
    "pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA": "PumpSwap AMM",
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter Aggregator v6",
    "LBUZKhRxPF3XUpBCjp4YzTKgLccjZhTSDM9YuVaPwxo": "Meteora DLMM",
    "cpamdpZCGKUy5JxQXB4dcpGPiikHawvSWAd6mEn1sGG": "Meteora DAMM v2",
    "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc": "Orca Whirlpools",
    "CAMMCzo5YL8w4VFF8KVHrK22GGUsp5VTaW7grrKgrWqK": "Raydium CLMM",
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8": "Raydium AMM v4",
    "CPMMoo8L3F4NbTegBCKVNunggL7H1ZpdTHKxQB5qKP1C": "Raydium CPMM",
    "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s": "Metaplex Token Metadata",
    "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth": "Wormhole Core Bridge",
    "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ": "Pyth Solana Receiver",
}
REPO = "https://github.com/swiftbotlabs/qready/blob/main"
NOTE_MD = ("> Usage ranking is the sampled window named above; bytecode and reachability are re-fetched and "
           "re-scanned on the table date, so a program upgraded since then shows its current code.")
RUNTIME_NOTE = ("> Runtime usage is \"not observed\" for every row in this table. This is a static read of the "
                "deployed bytecode, which cannot show whether or when a dependency actually runs; only a "
                "live-traffic census or transaction replay could. Static reachability (the \"Reaches flagged "
                "call?\" column) is a call-graph fact, not runtime usage.")
VERDICTS = ["TREAT AS INSECURE (BN254)", "QUANTUM-EXPOSED", "NEEDS A PLAN", "LOW EXPOSURE"]


def _reach_summary(reach):
    """One word for a program's flagged curve/secp256k1 call sites: direct > indirect > not reached, else '-'."""
    vals = set(reach.values())
    if not vals:
        return "-"
    for s in ("direct", "indirect", "not reached", "unknown"):
        if s in vals:
            return s
    return "-"


def fid(row, x):
    n = row.get("call_sites", {}).get(x)
    return x.replace("QR-", "") + (" (%d call site%s)" % (n, "" if n == 1 else "s") if n else "")


def label(rep):
    st = rep["meta"].get("security_txt") or {}
    if st.get("name"):
        return st["name"], "security.txt"
    if rep["target"] in WELL_KNOWN:
        return WELL_KNOWN[rep["target"]], "well-known id"
    return "", "none"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sample")
    ap.add_argument("--top", type=int, default=50)
    ap.add_argument("--rpc", default=DEFAULT_RPC)
    ap.add_argument("--delay", type=float, default=1.2)
    a = ap.parse_args()
    base = os.path.dirname(os.path.abspath(a.sample))
    sample = json.load(open(a.sample))
    os.makedirs(os.path.join(base, "reports"), exist_ok=True)
    rpc = Rpc(a.rpc, cache_dir=os.environ.get("QREADY_CACHE"), timeout=120)
    rows, skipped = [], []
    for p in sample["programs"]:
        if len(rows) >= a.top:
            break
        pid = p["program"]
        try:
            rep = scan_program(pid, rpc)
        except (ChainError, ElfError, ValueError) as e:
            skipped.append({"program": pid, "rank": p["rank"], "reason": str(e)[:160]})
            print("skip %s: %s" % (pid, e), file=sys.stderr)
            continue
        write(rep, os.path.join(base, "reports", pid + ".json"))
        write(rep, os.path.join(base, "reports", pid + ".md"))
        name, src = label(rep)
        st = rep["meta"].get("security_txt") or {}
        rows.append({"rank": len(rows) + 1, "usage_rank": p["rank"], "program": pid, "name": name, "name_source": src,
                     "tx_share": p["tx_share"], "verdict": rep["verdict"]["label"],
                     "findings": [f["id"] for f in rep["findings"] if f["severity"] not in ("ok",)],
                     "call_sites": {f["id"]: sum(" call at file offset" in e for e in f["dependency"]["evidence"])
                                    for f in rep["findings"]
                                    if any(" call at file offset" in e for e in f["dependency"]["evidence"])},
                     "reach": _reach_summary(rep["meta"].get("reachability") or {}),
                     "authority_kind": rep["meta"]["authority_kind"], "sbpf": rep["meta"]["sbpf_version"],
                     "security_contact": bool(st.get("contacts")), "scanned_at": rep["scanned_at"]})
        print("[%d] %s %s %s" % (len(rows), pid, name or "-", rep["verdict"]["label"]), file=sys.stderr)
        time.sleep(a.delay)
    n = len(rows)
    by_v = collections.Counter(r["verdict"] for r in rows)
    by_f = collections.Counter(f for r in rows for f in set(r["findings"]))
    by_auth = collections.Counter(r["authority_kind"] for r in rows)
    by_sbpf = collections.Counter(r["sbpf"] for r in rows)
    sec = sum(r["security_contact"] for r in rows)
    by_reach = collections.Counter(r["reach"] for r in rows if r["reach"] != "-")
    summary = {"sample": {k: sample[k] for k in ("method", "sampled_at", "latest_finalized_slot", "transactions")},
               "blocks": len(sample["slots"]), "programs_scanned": n, "skipped": skipped,
               "verdicts": dict(by_v), "findings": dict(by_f), "authority": dict(by_auth), "sbpf": dict(by_sbpf),
               "with_security_contact": sec, "reachability": dict(by_reach), "rows": rows}
    json.dump(summary, open(os.path.join(base, "results.json"), "w"), indent=1)

    date = os.path.basename(base)
    pct = lambda k: "%d of %d" % (k, n)
    md = ["# Solana program readiness table, %s" % date, "",
          "The %d most-used programs in a sample of %d finalized mainnet blocks (%s transactions, sampled %s), "
          "scanned by qready %s from their deployed bytecode." % (n, len(sample["slots"]), f"{sample['transactions']:,}",
                                                               sample["sampled_at"], "0.1"), "",
          NOTE_MD, "",
          RUNTIME_NOTE, "",
          "**Summary**", "",
          "- Treat as insecure (BN254): %s" % pct(by_v.get("TREAT AS INSECURE (BN254)", 0)),
          "- Quantum-exposed code (signature checks, curve maths, secp256k1): %s" % pct(by_v.get("QUANTUM-EXPOSED", 0)),
          "- Only the upgrade key is quantum-breakable: %s" % pct(by_v.get("NEEDS A PLAN", 0)),
          "- Low exposure: %s" % pct(by_v.get("LOW EXPOSURE", 0)),
          "- Upgrade authority: %s single Ed25519 key, %s program-derived address, %s immutable" % (
              by_auth.get("ed25519 key", 0), by_auth.get("program-derived address", 0), by_auth.get("none", 0)),
          "- Code findings (programs): " + ", ".join("%s %d" % (k.replace("QR-", ""), v) for k, v in sorted(by_f.items())
                                                    if not k.startswith(("QR-UPGRADE", "QR-IMMUTABLE"))),
          "- Flagged curve/secp256k1 call sites reachable from the entrypoint: %d of %d such programs direct, "
          "%d not reached" % (by_reach.get("direct", 0), sum(by_reach.values()), by_reach.get("not reached", 0)),
          "- Embedded security.txt with a contact: %s" % pct(sec),
          "- SBPF versions: " + ", ".join("%s %d" % (k, v) for k, v in sorted(by_sbpf.items())), "",
          "| # | Program | Name | Share of sampled tx | Verdict | Findings | Reaches flagged call? | Upgrade authority |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append("| %d | [`%s…`](reports/%s.md) | %s | %.1f%% | %s | %s | %s | %s |" % (
            r["rank"], r["program"][:8], r["program"], (r["name"] or "unlabelled").replace("|", "/"),
            100 * r["tx_share"], r["verdict"], ", ".join(fid(r, x) for x in r["findings"]) or "none",
            r["reach"], r["authority_kind"]))
    md += ["", "## Method and limits", "",
           "- Usage = share of sampled transactions that invoke the program at the top level or through CPI. The slot "
           "list is in `sample.json`; `tools/top_programs.py` reproduces it. Builtin programs (System, Vote, "
           "Compute Budget, Stake, loaders, precompiles) have no deployed bytecode and are left out.",
           "- Names come from the program's own embedded security.txt, else from a short list of widely published "
           "ids (`tools/readiness_table.py`), else 'unlabelled'.",
           "- Each verdict comes from bytecode only. A call site shows the dependency is linked in; the call-site count is "
           "shown next to each code finding. The 'Reaches flagged call?' column is a static call-graph check (qready.reach) "
           "from the program's entrypoint: 'direct' = a path of direct calls reaches the curve/secp256k1 call, 'indirect' "
           "= only through a function pointer, 'not reached' = linked in but no path leads to it. It proves a path exists "
           "in the code, not that live transactions take it. Read the per-program report before quoting a finding.",
           "- 'Quantum-exposed' describes a dependency on elliptic-curve or RSA maths that a large quantum computer "
           "running Shor's algorithm would break. No such computer exists today; see [THREAT_MODEL.md](../../docs/THREAT_MODEL.md) for timelines.",
           "- Skipped (no scannable bytecode): %d programs, listed in results.json." % len(skipped)]
    open(os.path.join(base, "README.md"), "w").write("\n".join(md) + "\n")

    # static page
    esc = html.escape
    trs = []
    for r in rows:
        cls = r["verdict"].replace(" ", "-")
        trs.append("<tr data-v=\"%s\" data-auth=\"%s\" data-sec=\"%d\"><td>%d</td><td><a href=\"%s/readiness/%s/reports/%s.md\"><code>%s…</code></a><div class=n>%s</div></td>"
                   "<td class=num>%.1f%%</td><td><span class=\"v %s\">%s</span></td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                       esc(r["verdict"]), esc(r["authority_kind"]), int(r["security_contact"]), r["rank"], REPO, esc(date), esc(r["program"]), esc(r["program"][:10]), esc(r["name"] or "unlabelled"),
                       100 * r["tx_share"], cls, esc(r["verdict"]),
                       " ".join("<span class=f>%s</span>" % esc(fid(r, x)) for x in r["findings"]) or "none",
                       esc(r["reach"]), esc(r["authority_kind"])))
    stat = lambda k, t, f: "<button class=s data-f=\"%s\"><b>%d</b><span>%s</span></button>" % (f, k, t)
    page = PAGE.format(repo=REPO, date=esc(date), n=n, blocks=len(sample["slots"]), tx=f"{sample['transactions']:,}",
                       stats="".join([stat(by_v.get("TREAT AS INSECURE (BN254)", 0), "treat as insecure (BN254)", "v:TREAT AS INSECURE (BN254)"),
                                      stat(by_v.get("QUANTUM-EXPOSED", 0), "quantum-exposed code", "v:QUANTUM-EXPOSED"),
                                      stat(by_auth.get("ed25519 key", 0), "single-key upgrade authority", "auth:ed25519 key"),
                                      stat(sec, "embed a security contact", "sec:1")]),
                       rows="\n".join(trs), sampled=esc(sample["sampled_at"]))
    open(os.path.join(base, "index.html"), "w").write(page)
    print("rows %d, skipped %d -> %s" % (n, len(skipped), base), file=sys.stderr)


PAGE = """<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Solana program readiness table {date} · qready</title><style>
:root{{--bg:#0d1117;--p:#151b23;--l:#2a3340;--t:#e8edf3;--m:#93a1b2;--a:#7ee0c3}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--t);font:15px/1.5 system-ui,sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:28px 16px 60px}}.k{{font:600 13px ui-monospace,monospace;color:var(--a);letter-spacing:.08em;text-transform:uppercase}}
h1{{font-size:clamp(24px,4.5vw,36px);margin:6px 0 8px;line-height:1.15}}p{{color:var(--m);max-width:760px}}
.st{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:20px 0}}
.s{{background:var(--p);border:1px solid var(--l);border-radius:12px;padding:14px;color:var(--t);font:inherit;text-align:left;cursor:pointer}}.s.on{{border-color:var(--a);box-shadow:0 0 0 2px #7ee0c355}}
#fl{{color:var(--m);font-size:13.5px;margin:0 0 10px;min-height:20px}}#fl a{{cursor:pointer}}.empty td{{color:var(--m);padding:22px 10px}}.s b{{display:block;font-size:30px}}.s span{{color:var(--m);font-size:13px}}
.w{{overflow-x:auto;border:1px solid var(--l);border-radius:12px}}table{{border-collapse:collapse;width:100%;min-width:760px}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--l);vertical-align:top}}th{{color:var(--m);font-weight:600;font-size:13px;position:sticky;top:0;background:var(--p)}}
td.num{{font-variant-numeric:tabular-nums}}a{{color:var(--a)}}code{{font-size:13px}}.n{{color:var(--m);font-size:12.5px}}
.v{{font:700 11px ui-monospace,monospace;padding:3px 6px;border-radius:5px;white-space:nowrap}}
.EXPOSED-NOW{{background:#ff5d6c;color:#fff}}.QUANTUM-EXPOSED{{background:#ff8a5c;color:#2b0f00}}.NEEDS-A-PLAN{{background:#ffcc4d;color:#2b2100}}.LOW-EXPOSURE{{background:#5fd38d;color:#03210f}}
.f{{display:inline-block;font:11.5px ui-monospace,monospace;background:#ffffff12;border-radius:4px;padding:1px 5px;margin:1px}}
</style></head><body><main><div class=k>qready · readiness table · {date}</div>
<h1>How ready are Solana's most-used programs for quantum computers and the BN254 break?</h1>
<p>The {n} most-used programs in a sample of {blocks} finalized mainnet blocks ({tx} transactions, sampled {sampled}), scanned from their deployed bytecode. A finding shows a dependency in the bytecode, not that every path reaches it: open the report before quoting it. Method and limits: <a href=\"{repo}/readiness/{date}/README.md\">README.md</a>. Threat model: <a href=\"{repo}/docs/THREAT_MODEL.md\">THREAT_MODEL.md</a>.</p>
<div class=st>{stats}</div>
<div id=fl>Tap a number to filter the table.</div><div class=w><table><thead><tr><th>#</th><th>Program</th><th>Share of tx</th><th>Verdict</th><th>Findings</th><th>Reaches call?</th><th>Upgrade authority</th></tr></thead><tbody>
{rows}
<tr class=empty hidden><td colspan=7>No program in this table matches.</td></tr>
</tbody></table></div></main><script>
const bs=[...document.querySelectorAll(".s")],rs=[...document.querySelectorAll("tr[data-v]")],em=document.querySelector(".empty"),fl=document.getElementById("fl");
function f(b){{const on=b&&!b.classList.contains("on");bs.forEach(x=>x.classList.remove("on"));let n=0;
 if(on){{b.classList.add("on");const[k,v]=b.dataset.f.split(/:(.*)/);rs.forEach(r=>{{const m=r.dataset[k]===v;r.hidden=!m;n+=m}});
  fl.innerHTML="Showing "+n+": "+b.querySelector("span").textContent+". <a onclick='f()'>Show all</a>";}}
 else{{rs.forEach(r=>r.hidden=false);n=rs.length;fl.textContent="Tap a number to filter the table.";}}em.hidden=n>0;}}
bs.forEach(b=>b.onclick=()=>f(b));</script></body></html>
"""

if __name__ == "__main__":
    main()
