"""Replay one real Pyth price-update instruction in LiteSVM to test whether secp256k1_recover runs.

Reconstructs a Pyth receiver inner instruction from a confirmed mainnet transaction (its data and
accounts), loads the deployed program and the accounts' current state into LiteSVM, and replays the
single instruction against (a) the real program and (b) a copy with the recover CALL patched to a
no-op. A compute-unit gap of about 25,000 per call would mean the recover ran. Read-only; nothing is sent.
Known limit: an inner PostUpdate replayed on its own stops at its write_authority signer check (a
program-signed PDA in the real call; Anchor error 3010) before the recover, so it reports delta=0, ran=False.

Usage: python3 tools/replay_pyth.py [SIGNATURE]   (default: a recent high-CU tx found automatically)
"""
import sys

sys.path.insert(0, ".")
from qready.chain import Rpc, fetch_program
from qready.elf import parse
from qready.util import b58decode
from qready import replay as R

PYTH = "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ"


def _recover_offsets(elf):
    prog = parse(elf)
    return [c.offset for c in prog.calls if c.name == "sol_secp256k1_recover"]


def pick_sig(rpc, limit=20):
    for s in rpc.call("getSignaturesForAddress", [PYTH, {"limit": limit}]):
        if not s.get("err"):
            yield s["signature"]


def inner_pyth_ix(rpc, sig):
    """Return (data_bytes, [(pubkey, is_signer, is_writable)]) for the first inner Pyth instruction."""
    tx = rpc.call("getTransaction", [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1}])
    flags = {}
    for a in tx["transaction"]["message"]["accountKeys"]:
        flags[a["pubkey"]] = (a.get("signer", False), a.get("writable", False))
    for grp in (tx["meta"].get("innerInstructions") or []):
        for ix in grp["instructions"]:
            if ix.get("programId") == PYTH:
                metas = [(pk, flags.get(pk, (False, False))[0], flags.get(pk, (False, False))[1])
                         for pk in ix["accounts"]]
                return b58decode(ix["data"]), metas, tx
    return None, None, tx


def fetch_states(rpc, pubkeys):
    out = {}
    res = rpc.call("getMultipleAccounts", [pubkeys, {"encoding": "base64"}])
    import base64
    for pk, v in zip(pubkeys, res["value"]):
        if v is None:
            continue
        out[pk] = {"lamports": v["lamports"], "data": base64.b64decode(v["data"][0]),
                   "owner": v["owner"], "executable": v["executable"]}
    return out


def main(sig=None):
    rpc = Rpc(cache_dir="/data/project/solana-quantum/cache")
    dep = fetch_program(PYTH, rpc)
    offs = _recover_offsets(dep.elf)
    print("recover call site(s):", [hex(o) for o in offs])
    sigs = [sig] if sig else list(pick_sig(rpc))
    for s in sigs:
        try:
            data, metas, tx = inner_pyth_ix(rpc, s)
        except Exception as e:                       # public RPC can rate-limit or reject a sig; try the next
            print("  (skip %s: %s)" % (s[:12], str(e)[:60]))
            continue
        if not data:
            continue
        cu = tx["meta"].get("computeUnitsConsumed")
        # We cannot sign as the real signer accounts, so give each distinct signer a fresh keypair.
        from solders.keypair import Keypair
        sub = {}
        for pk, sgn, wr in metas:
            if sgn and pk not in sub:
                sub[pk] = Keypair()
        signers = [sub[pk] for pk in sub]                       # first is the fee payer
        new_metas = [(str(sub[pk].pubkey()) if pk in sub else pk, sgn, wr) for pk, sgn, wr in metas]
        pubkeys = [pk for pk, _, _ in metas if pk not in sub]
        states = fetch_states(rpc, pubkeys)
        for i, kp in enumerate(signers):                        # fee payer funded; init targets left empty
            states[str(kp.pubkey())] = {
                "lamports": 1_000_000_000 if i == 0 else 0, "data": b"",
                "owner": "11111111111111111111111111111111", "executable": False}
        clock = tx.get("blockTime")
        print("\nsig %s  tx_CU=%s  ix_bytes=%d  accounts=%d  signers=%d" % (s[:16], cu, len(data), len(metas), len(signers)))
        out = R.recover_ran(PYTH, dep.elf, offs, states, new_metas, data, signers, clock_unix=clock)
        print("  real    CU=%s err=%s" % (out["real"]["cu"], out["real"]["err"]))
        print("  patched CU=%s err=%s" % (out["patched"]["cu"], out["patched"]["err"]))
        print("  delta=%s  ran=%s  approx_recover_calls=%s" % (out["cu_delta"], out["ran"], out["approx_calls"]))
        print("  real logs (tail):")
        for ln in out["real"]["logs"][-8:]:
            print("     ", ln[:120])
        return out


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
