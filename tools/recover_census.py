"""How often does a flagged syscall actually run on live traffic? (read-only, no replay needed)

Solana records, in every confirmed transaction's logs, the compute units each program invocation
consumed ("Program <id> consumed N of M compute units"). sol_secp256k1_recover costs 25,000 CU each,
a large and distinctive share. So for a program whose bytecode qready flags for secp256k1_recover, we
can read recent real transactions and classify each invocation by its CU: a high invocation ran the
recover, a cheap one did not. This measures the real-traffic question Update #4 asks, straight from the
chain, without replaying anything.

This is only meaningful when the syscall dominates an invocation's cost (e.g. a Pyth price update,
~28,800 CU, almost all of it one recover). Where the other work varies by far more than one 25,000-CU
recover -- 12 Jupiter swaps sampled on 24 Dec 2026 ran 23,783-359,751 CU -- the CU of the invocation
cannot isolate it, and a per-transaction replay (qready.replay) is the right tool instead.

Usage: python3 tools/recover_census.py <PROGRAM_ID> [--limit N]
"""
import re
import sys

sys.path.insert(0, ".")
from qready.chain import Rpc

RECOVER_CU = 25_000
LINE = re.compile(r"Program (\S+) consumed (\d+) of (\d+) compute units")


def census(program_id, limit=40, rpc=None):
    rpc = rpc or Rpc()
    sigs = rpc.call("getSignaturesForAddress", [program_id, {"limit": limit}])
    invocations = []        # one per program invocation: CU consumed
    txs_seen = txs_with = 0
    for s in sigs:
        if s.get("err"):
            continue
        tx = rpc.call("getTransaction", [s["signature"],
                                         {"encoding": "json", "maxSupportedTransactionVersion": 1}])
        if not tx:
            continue
        txs_seen += 1
        hit = False
        for ln in (tx["meta"].get("logMessages") or []):
            m = LINE.match(ln.strip())
            if m and m.group(1) == program_id:
                invocations.append(int(m.group(2)))
                hit = True
        txs_with += 1 if hit else 0
    ran = [c for c in invocations if c >= RECOVER_CU]
    return {"program": program_id, "txs_sampled": txs_seen, "txs_with_invocation": txs_with,
            "invocations": len(invocations),
            "invocations_ran_recover_cost": len(ran),
            "min_cu": min(invocations) if invocations else None,
            "max_cu": max(invocations) if invocations else None,
            "example_cu": sorted(set(invocations))[:8]}


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    limit = 40
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    import json
    print(json.dumps(census(args[0], limit), indent=2))
