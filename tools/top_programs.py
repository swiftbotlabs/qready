#!/usr/bin/env python3
"""Rank the most-used Solana programs from a sample of recent mainnet blocks (read-only RPC).

Usage: python3 tools/top_programs.py --blocks 40 --span 9000 --top 50 -o readiness/<date>/sample.json

Method: pick `--blocks` slots spread evenly over the last `--span` slots, fetch each block (getBlock, full
transactions, no rewards), and count, per program id, the number of transactions that invoke it at the top level or
through an inner (CPI) instruction. Vote, compute-budget and other builtin programs are dropped because they have
no deployed bytecode to scan. Every count is reproducible from the recorded slot list.
"""
import argparse
import collections
import datetime
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from qready.chain import Rpc, ChainError, DEFAULT_RPC  # noqa: E402

BUILTINS = {
    "Vote111111111111111111111111111111111111111", "ComputeBudget111111111111111111111111111111",
    "11111111111111111111111111111111", "Stake11111111111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111", "BPFLoaderUpgradeab1e11111111111111111111111",
    "Config1111111111111111111111111111111111111", "Ed25519SigVerify111111111111111111111111111",
    "KeccakSecp256k11111111111111111111111111111", "Secp256r1SigVerify1111111111111111111111111",
    "ZkE1Gama1Proof11111111111111111111111111111", "LoaderV411111111111111111111111111111111111",
    "BPFLoader2111111111111111111111111111111111", "BPFLoader1111111111111111111111111111111111",
}


def block_counts(rpc, slot):
    blk = rpc.call("getBlock", [slot, {"encoding": "json", "transactionDetails": "full", "rewards": False,
                                       "maxSupportedTransactionVersion": 1, "commitment": "finalized"}])
    counts, ntx = collections.Counter(), 0
    for tx in blk.get("transactions", []):
        ntx += 1
        msg, meta = tx["transaction"]["message"], tx.get("meta") or {}
        keys = list(msg["accountKeys"])
        la = meta.get("loadedAddresses") or {}
        keys += la.get("writable", []) + la.get("readonly", [])
        progs = set()
        for ix in msg.get("instructions", []):
            progs.add(keys[ix["programIdIndex"]])
        for inner in meta.get("innerInstructions") or []:
            for ix in inner.get("instructions", []):
                i = ix["programIdIndex"]
                if i < len(keys):
                    progs.add(keys[i])
        counts.update(progs)
    return counts, ntx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default=DEFAULT_RPC)
    ap.add_argument("--blocks", type=int, default=40)
    ap.add_argument("--span", type=int, default=9000, help="slots back from the latest finalized slot (~1 h = 9000)")
    ap.add_argument("--top", type=int, default=50)
    ap.add_argument("--delay", type=float, default=1.5)
    ap.add_argument("-o", "--out", required=True)
    a = ap.parse_args()
    rpc = Rpc(a.rpc, timeout=120)
    tip = rpc.call("getSlot", [{"commitment": "finalized"}])
    want = [tip - a.span + i * a.span // a.blocks for i in range(a.blocks)]
    total, used, ntx_all = collections.Counter(), [], 0
    for s in want:
        # the target slot may have been skipped: take the first produced block at or after it
        got = rpc.call("getBlocks", [s, s + 20, {"commitment": "finalized"}])
        if not got:
            continue
        slot = got[0]
        try:
            c, n = block_counts(rpc, slot)
        except ChainError as e:
            print("skip slot %d: %s" % (slot, e), file=sys.stderr)
            continue
        total.update(c)
        ntx_all += n
        used.append(slot)
        print("slot %d: %d tx, %d programs" % (slot, n, len(c)), file=sys.stderr)
        time.sleep(a.delay)
    ranked = [(p, n) for p, n in total.most_common() if p not in BUILTINS]
    out = {"method": "transactions invoking each program (top level or CPI) in a sample of finalized mainnet blocks",
           "rpc": a.rpc, "sampled_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "latest_finalized_slot": tip, "slots": used, "transactions": ntx_all,
           "programs": [{"rank": i + 1, "program": p, "tx_count": n, "tx_share": round(n / max(1, ntx_all), 4)}
                        for i, (p, n) in enumerate(ranked[:a.top * 2])]}
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("blocks %d, transactions %d, distinct non-builtin programs %d -> %s" % (
        len(used), ntx_all, len(ranked), a.out), file=sys.stderr)


if __name__ == "__main__":
    main()
