"""Compute-unit census of a program's recent invocations (read-only).

Solana records, in every confirmed transaction's logs, the compute units each program invocation
consumed ("Program <id> consumed N of M compute units"). This tool reads recent real transactions for
one program and reports the distribution of per-invocation CU, plus the 8-byte instruction
discriminators the program was called with.

What this tool does NOT do: it does not decide whether `sol_secp256k1_recover` ran. An earlier version
assumed any invocation costing at least 25,000 CU (the syscall's fixed cost) had run a recover. That is
wrong: an instruction can cost that much for other reasons. Pyth's ordinary `PostUpdate` costs about
28,800 CU and runs NO recover -- the signature recovery happens in a separate program (Pyth's Wormhole
receiver, `VerifyEncodedVaaV1`) and inline only in the rare `PostUpdateAtomic`. Cost alone cannot tell
these apart. The CU distribution is a screen, not proof. The reliable test for "did this call run a
recover" is the replay harness, `qready.replay`, which patches the recover call to a no-op and measures
the compute-unit difference for a specific instruction.

Usage: python3 tools/recover_census.py <PROGRAM_ID> [--limit N]
"""
import base64
import re
import sys

sys.path.insert(0, ".")
from qready.chain import Rpc

# Fixed cost of one sol_secp256k1_recover syscall. Documented here for reference only.
# It is NOT used to classify an invocation: see module docstring. Cost does not prove a recover ran.
RECOVER_CU = 25_000

LINE = re.compile(r"Program (\S+) consumed (\d+) of (\d+) compute units")

# Base58 alphabet, for decoding instruction data when it is base58-encoded (legacy tx encoding).
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def recover_confirmed_from_cost(cu):
    """Can a secp256k1_recover be confirmed from an invocation's compute cost alone? No -- never.

    Returns None by design. Kept as an explicit, testable guard so no caller re-introduces the
    "cost >= 25,000 CU means a recover ran" inference that produced the false Update #4 result.
    Use qready.replay to confirm whether a recover ran.
    """
    return None


def _b58decode(s):
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    full = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + full


def _discriminator(data_field):
    """First 8 bytes (hex) of an instruction's data, if we can decode it; else None.

    getTransaction returns instruction `data` base58-encoded for json encoding, base64 for jsonParsed.
    We try base64 first, then base58. We only read the leading bytes (the Anchor discriminator / tag);
    we never execute anything.
    """
    if not data_field:
        return None
    raw = None
    try:
        raw = base64.b64decode(data_field, validate=True)
    except Exception:
        try:
            raw = _b58decode(data_field)
        except Exception:
            return None
    if not raw:
        return None
    return raw[:8].hex()


def census(program_id, limit=40, rpc=None):
    rpc = rpc or Rpc()
    sigs = rpc.call("getSignaturesForAddress", [program_id, {"limit": limit}])
    invocations = []        # one per program invocation: CU consumed
    discriminators = {}     # hex(8-byte tag) -> count, for this program's instructions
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
        meta = tx.get("meta") or {}
        for ln in (meta.get("logMessages") or []):
            m = LINE.match(ln.strip())
            if m and m.group(1) == program_id:
                invocations.append(int(m.group(2)))
                hit = True
        txs_with += 1 if hit else 0

        # Which instructions of THIS program were called (outer + inner), by discriminator.
        msg = (tx.get("transaction") or {}).get("message") or {}
        keys = msg.get("accountKeys") or []
        outer = msg.get("instructions") or []
        inner = []
        for ii in (meta.get("innerInstructions") or []):
            inner.extend(ii.get("instructions") or [])
        for ins in list(outer) + list(inner):
            pidx = ins.get("programIdIndex")
            pid = keys[pidx] if isinstance(pidx, int) and pidx < len(keys) else ins.get("programId")
            if pid != program_id:
                continue
            d = _discriminator(ins.get("data"))
            if d:
                discriminators[d] = discriminators.get(d, 0) + 1

    # CU histogram in coarse bands, as a screen only (NOT a recover count).
    bands = {"<5k": 0, "5k-25k": 0, "25k-50k": 0, "50k-100k": 0, ">=100k": 0}
    for c in invocations:
        if c < 5_000:
            bands["<5k"] += 1
        elif c < 25_000:
            bands["5k-25k"] += 1
        elif c < 50_000:
            bands["25k-50k"] += 1
        elif c < 100_000:
            bands["50k-100k"] += 1
        else:
            bands[">=100k"] += 1

    return {
        "program": program_id,
        "txs_sampled": txs_seen,
        "txs_with_invocation": txs_with,
        "invocations": len(invocations),
        "min_cu": min(invocations) if invocations else None,
        "max_cu": max(invocations) if invocations else None,
        "example_cu": sorted(set(invocations))[:8],
        "cu_bands": bands,
        "instruction_discriminators": discriminators,
        "note": ("CU distribution only. Cost does NOT prove sol_secp256k1_recover ran: an instruction "
                 "can cost >=25,000 CU for other reasons (Pyth PostUpdate is ~28,800 CU with no recover). "
                 "Confirm a recover with qready.replay, not with cost."),
    }


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    limit = 40
    if "--limit" in sys.argv:
        limit = int(sys.argv[sys.argv.index("--limit") + 1])
    import json
    print(json.dumps(census(args[0], limit), indent=2))
