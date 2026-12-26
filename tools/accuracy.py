#!/usr/bin/env python3
"""Detector-accuracy harness for qready — FROZEN 26-program set.

Scans each mainnet program in the frozen set (docs/accuracy-set.md) with
`qready scan <id> --json` (read-only mainnet bytecode), records which detector
finding ids fired, and tallies hit / miss / false-alarm per detector against
the committed, source-based ground-truth labels (docs/accuracy-ground-truth.md).

Ground-truth basis: SOURCE ONLY. For each program the label states whether the
program's OWN deployed code calls each detector's primitive, read from source
(file:line in docs/accuracy-ground-truth.md) — nothing was built, run or
rebuilt. That caveat is printed and written into docs/accuracy.md. Ground truth
= what the program's own bytecode does, which is what a bytecode scanner sees.

The set and labels are FROZEN (committed at 56d3e1c before the scans of this measurement); this
harness does not choose or alter them. It only scans and compares. Idempotent
and re-runnable. Raw per-program JSON saved under docs/accuracy-runs/<id>.json.

Counting (per detector, across the 26 programs):
  hit         = expected YES and the detector fired
  miss        = expected YES and it did not fire
  false alarm = expected NO  and it fired
EXCLUDED from the count: the token-2022 curve-ops cell (AMBIGUOUS — delegates
to the external ZK-ElGamal program, no sol_curve_* of its own) and
secp256r1-precompile entirely (not measured — no source-confirmed positive).

Run from the repo root:
    python3 -u tools/accuracy.py
"""
import json
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNS_DIR = os.path.join(REPO, "docs", "accuracy-runs")

# Detector -> qready finding id(s), confirmed against qready/rules.py (2026-12-26).
#   BN254                  -> QR-BN254
#   Poseidon               -> QR-POSEIDON-BN254
#   secp256k1-precompile   -> QR-PRECOMPILE-SECP256K1 (instruction introspection)
#   secp256k1-recover      -> QR-SECP256K1-RECOVER    (sol_secp256k1_recover syscall)
#   Ed25519-precompile     -> QR-PRECOMPILE-ED25519
#   curve-ops              -> QR-CURVE-OPS, OR QR-CURVE-CHECK (validate-only also
#                             counts as curve-ops per the brief); we record which.
# Not measured: secp256r1-precompile (QR-PRECOMPILE-SECP256R1) — no positive.
DETECTORS = [
    "BN254",
    "Poseidon",
    "secp256k1-precompile",
    "secp256k1-recover",
    "Ed25519-precompile",
    "curve-ops",
]
FINDING_ID = {
    "BN254": ["QR-BN254"],
    "Poseidon": ["QR-POSEIDON-BN254"],
    "secp256k1-precompile": ["QR-PRECOMPILE-SECP256K1"],
    "secp256k1-recover": ["QR-SECP256K1-RECOVER"],
    "Ed25519-precompile": ["QR-PRECOMPILE-ED25519"],
    "curve-ops": ["QR-CURVE-OPS", "QR-CURVE-CHECK"],
}

# "EXCLUDE" = AMBIGUOUS / not-measured cell, skipped from every count.
Y, N, X = "YES", "NO", "EXCLUDE"


def classify(cell, detector, fired):
    """Classify one (program, detector) cell against the fired finding ids.

    Returns one of "hit", "miss", "false_alarm", "true_neg", "excluded".
    Pure function so it can be positive-control tested (see tools/accuracy_selftest).
    """
    if cell == X:
        return "excluded"
    which = [i for i in FINDING_ID[detector] if i in fired]
    did_fire = bool(which)
    if cell == Y:
        return "hit" if did_fire else "miss"
    if cell == N:
        return "false_alarm" if did_fire else "true_neg"
    raise ValueError("bad cell %r" % cell)


def _cells(bn254=N, pos=N, k1pre=N, k1rec=N, edpre=N, curve=N):
    return {
        "BN254": bn254,
        "Poseidon": pos,
        "secp256k1-precompile": k1pre,
        "secp256k1-recover": k1rec,
        "Ed25519-precompile": edpre,
        "curve-ops": curve,
    }


# ---------------------------------------------------------------------------
# FROZEN 26-program set, with the source-based expected cell for each detector.
# Transcribed verbatim from docs/accuracy-set.md + docs/accuracy-ground-truth.md
# (committed at 56d3e1c BEFORE these scans). DO NOT edit to match qready output.
# ---------------------------------------------------------------------------
GROUND_TRUTH = {
    # ---- POSITIVES (10) ----
    "9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD": dict(
        name="privacy-cash", seen=False,
        basis="BN254 (Groth16, groth16.rs:33,96,101,139) + Poseidon (light_hasher, lib.rs:2,84,...)",
        cells=_cells(bn254=Y, pos=Y)),
    "XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm": dict(
        name="ondo", seen=False,
        basis="secp256k1-precompile: verify_secp256k1_ix via instructions sysvar (secp.rs:6,63,78)",
        cells=_cells(k1pre=Y)),
    "gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz": dict(
        name="axelar-gateway", seen=False,
        basis="secp256k1-recover: secp256k1_recover (verification_session.rs:145-146)",
        cells=_cells(k1rec=Y)),
    "offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm": dict(
        name="ccip-offramp", seen=False,
        basis="secp256k1-recover: secp256k1_recover OCR3 (ocr3base.rs:3,234)",
        cells=_cells(k1rec=Y)),
    "CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs": dict(
        name="polymer", seen=False,
        basis="secp256k1-recover: secp256k1_recover (validate_event.rs:3,151)",
        cells=_cells(k1rec=Y)),
    "EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at": dict(
        name="wormhole-shim (verify-vaa)", seen=False,
        basis="secp256k1-recover: secp256k1_recover guardians (verify-vaa/src/lib.rs:291)",
        cells=_cells(k1rec=Y)),
    "atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC": dict(
        name="atomiq (swap)", seen=False,
        basis="Ed25519-precompile: verify_ed25519_ix (signature.rs:3,18,31,35)",
        cells=_cells(edpre=Y)),
    "yoAKw22kCCCStCP5uJ9mkMa8NGjYdtnGgNDxBrv8kfe": dict(
        name="redpacket", seen=False,
        basis="Ed25519-precompile: ed25519_program::ID + Ed25519SignatureOffsets (lib.rs:327-328,529,...)",
        cells=_cells(edpre=Y)),
    "DELeGGvXpWV2fqJUhqcF5ZSYMS4JTLjteaAMARRSaeSh": dict(
        name="magicblock-delegation", seen=False,
        basis="curve-ops: sol_curve_validate_point(Ed25519) (curve.rs:19; delegate.rs:153)",
        cells=_cells(curve=Y)),
    "Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz": dict(
        name="magicblock-vrf", seen=False,
        basis="curve-ops: validate_edwards/add_ristretto/multiply_ristretto (verify.rs:4-8,...)",
        cells=_cells(curve=Y)),

    # ---- NEGATIVES (16) ----  (token-2022 curve-ops cell = EXCLUDE/AMBIGUOUS)
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": dict(
        name="token", seen=False, basis="plain token accounting — all NO",
        cells=_cells()),
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": dict(
        name="token-2022", seen=True,
        basis="confidential ext delegates curve math to external ZK-ElGamal program; "
              "no sol_curve_* of its own — curve-ops AMBIGUOUS (EXCLUDED), rest NO",
        cells=_cells(curve=X)),
    "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf": dict(
        name="squads-v4", seen=True, basis="multisig; no own crypto syscall — all NO",
        cells=_cells()),
    "KLend2g3cP87fffoy8q1mQqGKjrxjC8boSyAYavgmjD": dict(
        name="klend", seen=False, basis="lending — all NO", cells=_cells()),
    "KvauGMspG5k6rtzrqqn7WNn3oZdyKqLKwK2XWQ8FLjd": dict(
        name="kvault", seen=False, basis="vault — all NO", cells=_cells()),
    "PhoeNiXZ8ByJGLkxNfZRnkUfjvmuYqLR89jjFHGqdXY": dict(
        name="phoenix", seen=False, basis="orderbook DEX — all NO", cells=_cells()),
    "Gmso1uvJnLbawvw7yezdfCDcPydwW2s2iqG3w6MDucLo": dict(
        name="gmx", seen=False, basis="perps — all NO", cells=_cells()),
    "HNarfxC3kYMMhFkxUFeYb8wHVdPzY5t9pupqW5fL2meM": dict(
        name="1inch", seen=False, basis="aggregator — all NO", cells=_cells()),
    "iwhrLHdsgrvmnwU8GF2FSmyabSMjfHwFGJAX2ufJ3ZN": dict(
        name="orca-new", seen=False, basis="AMM — all NO", cells=_cells()),
    "SVSPxpvHdN29nkVg9rPapPNDddN5DipNLRUFhyjFThE": dict(
        name="single-pool", seen=False, basis="stake pool — all NO", cells=_cells()),
    "Config1111111111111111111111111111111111111": dict(
        name="config", seen=False, basis="system config — all NO", cells=_cells()),
    "Feature111111111111111111111111111111111111": dict(
        name="feature", seen=False, basis="feature gate — all NO", cells=_cells()),
    "AddressLookupTab1e1111111111111111111111111": dict(
        name="lookup", seen=False, basis="address lookup table — all NO", cells=_cells()),
    "HFn8GnPADiny6XqUoWE8uRPPxb29ikn4yTuPa9MF2fWJ": dict(
        name="scope", seen=False,
        basis="CPIs to external Pyth Lazer for ed25519 introspection; own code all NO",
        cells=_cells()),
    "EtZMZM22ViKMo4r5y4Anovs3wKQ2owUmDpjygnMMcdEX": dict(
        name="wormhole-shim (post-message)", seen=False,
        basis="post-message shim; no own signature crypto — all NO", cells=_cells()),
    "Fa1con512JSkR6QYzxz7Sm3GVs6ETLwoSyexMSrMcHMb": dict(
        name="vector-falcon", seen=False,
        basis="Falcon-512 (PQ); none of our classical detectors — all NO", cells=_cells()),
}

assert len(GROUND_TRUTH) == 26, "expected 26 programs, got %d" % len(GROUND_TRUTH)


def run_scan(pid, rpc, cache_dir):
    """Run `qready scan <pid> --json` (read-only), save raw output, return dict or None."""
    out_path = os.path.join(RUNS_DIR, pid + ".json")
    cmd = [sys.executable, "-u", "-m", "qready"]
    if rpc:
        cmd += ["--rpc", rpc]
    cmd += ["--cache", cache_dir, "scan", pid, "--json"]
    proc = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, timeout=300)
    if proc.returncode == 2 or not proc.stdout.strip():
        sys.stderr.write("  did not resolve: %s\n  stderr: %s\n" % (pid, proc.stderr.strip()[:300]))
        with open(out_path, "w") as fh:
            json.dump({"error": proc.stderr.strip(), "returncode": proc.returncode}, fh, indent=2)
        return None
    try:
        rep = json.loads(proc.stdout)
    except json.JSONDecodeError as e:
        sys.stderr.write("  bad JSON for %s: %s\n" % (pid, e))
        return None
    with open(out_path, "w") as fh:
        fh.write(proc.stdout)
    return rep


def main():
    os.makedirs(RUNS_DIR, exist_ok=True)
    rpc = os.environ.get("QREADY_RPC")
    cache_dir = os.environ.get(
        "QREADY_ACC_CACHE",
        "/tmp/claude-501/-home-agent-agent/"
        "fbf0c981-7abc-5466-957a-79de651c12a8/scratchpad/qrcache")
    os.makedirs(cache_dir, exist_ok=True)

    tally = {d: {"hit": 0, "miss": 0, "false_alarm": 0, "true_neg": 0} for d in DETECTORS}
    misses = []        # (pid, name, detector, expected_ids, fired)
    false_alarms = []  # (pid, name, detector, which_ids_fired)
    unresolved = []    # (pid, name)
    per_program = {}   # pid -> {"fired":[ids], "verdict":str, "curve_id":str|None}

    for pid, meta in GROUND_TRUTH.items():
        sys.stderr.write("scanning %-26s %s ...\n" % (meta["name"], pid))
        rep = run_scan(pid, rpc, cache_dir)
        if rep is None:
            unresolved.append((pid, meta["name"]))
            continue
        fired = [f["id"] for f in rep.get("findings", [])]
        curve_id = next((i for i in fired if i in ("QR-CURVE-OPS", "QR-CURVE-CHECK")), None)
        per_program[pid] = {"fired": fired,
                            "verdict": rep.get("verdict", {}).get("label", "?"),
                            "curve_id": curve_id}

        for det in DETECTORS:
            cell = meta["cells"][det]
            verdict = classify(cell, det, fired)
            if verdict == "excluded":
                continue
            which = [i for i in FINDING_ID[det] if i in fired]
            if verdict == "hit":
                tally[det]["hit"] += 1
            elif verdict == "miss":
                tally[det]["miss"] += 1
                misses.append((pid, meta["name"], det, "/".join(FINDING_ID[det]), fired))
            elif verdict == "false_alarm":
                tally[det]["false_alarm"] += 1
                false_alarms.append((pid, meta["name"], det, ", ".join(which)))
            elif verdict == "true_neg":
                tally[det]["true_neg"] += 1

    # ---- print summary ----
    print("=" * 78)
    print("qready detector-accuracy — FROZEN 26-program set")
    print("Ground truth = SOURCE ONLY (file:line in docs/accuracy-ground-truth.md),")
    print("NOT a rebuild. Set + labels frozen at 56d3e1c before scanning.")
    print("EXCLUDED: token-2022 curve-ops (AMBIGUOUS); secp256r1-precompile (not measured).")
    print("=" * 78)
    print()
    hdr = "%-22s %4s %5s %12s %10s %8s" % (
        "detector", "hit", "miss", "false_alarm", "precision", "recall")
    print(hdr)
    print("-" * len(hdr))
    grand = {"hit": 0, "miss": 0, "false_alarm": 0}
    for det in DETECTORS:
        t = tally[det]
        tp, fn, fp = t["hit"], t["miss"], t["false_alarm"]
        grand["hit"] += tp
        grand["miss"] += fn
        grand["false_alarm"] += fp
        prec = "%.2f" % (tp / (tp + fp)) if (tp + fp) else "n/a"
        rec = "%.2f" % (tp / (tp + fn)) if (tp + fn) else "n/a"
        print("%-22s %4d %5d %12d %10s %8s" % (det, tp, fn, fp, prec, rec))
    print("-" * len(hdr))
    print("%-22s %4d %5d %12d" % ("TOTAL", grand["hit"], grand["miss"], grand["false_alarm"]))
    print()

    print("Misses (expected YES but detector did not fire):")
    if not misses:
        print("  none")
    for pid, name, det, exp, fired in misses:
        print("  %-26s [%s]  %s" % (name, det, pid))
        print("      expected %s ; qready fired=%s" % (exp, fired))
    print()

    print("False alarms (expected NO but detector fired):")
    if not false_alarms:
        print("  none")
    for pid, name, det, which in false_alarms:
        print("  %-26s [%s]  %s  fired=%s" % (name, det, pid, which))
    print()

    print("Programs that did not resolve on mainnet:")
    if not unresolved:
        print("  none")
    for pid, name in unresolved:
        print("  %-26s %s" % (name, pid))
    print()

    print("Raw per-program findings:")
    for pid, meta in GROUND_TRUTH.items():
        pp = per_program.get(pid)
        if pp is None:
            print("  %-26s %s  -> DID NOT RESOLVE" % (meta["name"], pid))
            continue
        print("  %-26s %s  verdict=%s" % (meta["name"], pid, pp["verdict"]))
        print("      fired=%s" % pp["fired"])

    summary = {
        "set_size": len(GROUND_TRUTH),
        "tally": tally,
        "grand_total": grand,
        "misses": [{"pid": p, "name": n, "detector": d, "expected": e, "fired": fr}
                   for p, n, d, e, fr in misses],
        "false_alarms": [{"pid": p, "name": n, "detector": d, "fired": w}
                         for p, n, d, w in false_alarms],
        "unresolved": [{"pid": p, "name": n} for p, n in unresolved],
        "per_program": per_program,
    }
    with open(os.path.join(RUNS_DIR, "_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    sys.stderr.write("\nwrote %s\n" % os.path.join(RUNS_DIR, "_summary.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
