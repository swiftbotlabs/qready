"""Build the summary page of a 'where to change it' run: one row per breakable-crypto finding.

    python3 tools/where_table.py readiness/2026-12-29-where/reports > readiness/2026-12-29-where/TABLE.md

Reads the JSON reports only (no network). Names come from tools/names.json when present, else the security.txt
name, else "unlabelled".
"""
import glob
import json
import os
import sys

NAMES = {
    "gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz": "Axelar gateway",
    "offqSMQWgQud6WJz694LRzkeN5kMYpCHTpXQr3Rkcjm": "Chainlink CCIP offramp",
    "CdvSq48QUukYuMczgZAVNZrwcHNshBdtqrjW26sQiGPs": "Polymer prover",
    "EFaNWErqAtVWufdNb7yofSHHfWFos843DFpu4JBw24at": "Wormhole verify-VAA shim",
    "4Zmi8rE6TYbS2fVb5TS9yLFoAvHGwySRYPssvV9sNJqb": "LayerZero (id set at build time)",
    "EaDQN4gpKBApyfd4UPkjeuahenFzBtZbmwVeipbEf79o": "LayerZero (id set at build time)",
    "XzTT4XB8m7sLD2xi6snefSasaswsKCxx5Tifjondogm": "Ondo Global Markets",
    "atq2FYuvww5EF6qeB28gj9tkao6Ld9mEGUzF4M93cCC": "Atomiq swap",
    "yoAKw22kCCCStCP5uJ9mkMa8NGjYdtnGgNDxBrv8kfe": "Redpacket",
    "9fhQBbumKEFuXtMBDw8AaQyAjCorLGJQiS3skWZdQyQD": "Privacy Cash",
    "Vrf1RNUjXmQGjmQrQLvJHs9SNkvDJEsRVFPkfSQUwGz": "MagicBlock VRF",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "SPL Token-2022",
    "ed25519X8gRBz9c7nyELiDri7uNGYUdAVjQTAC1VijG": "Vector Ed25519",
    "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ": "Pyth Solana receiver",
    "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth": "Wormhole core bridge",
    "SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7": "Light system program",
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4": "Jupiter Aggregator v6",
}
CODE = ("QR-SECP256K1-RECOVER", "QR-BN254", "QR-POSEIDON-BN254", "QR-PRECOMPILE-ED25519", "QR-PRECOMPILE-SECP256K1",
        "QR-PRECOMPILE-SECP256R1", "QR-CURVE-OPS", "QR-MODEXP")


def rows(folder):
    for p in sorted(glob.glob(os.path.join(folder, "*.json"))):
        if p.endswith("index.json"):
            continue
        rep = json.load(open(p))
        pid = rep["target"]
        st = rep["meta"].get("source_tree") or {}
        name = NAMES.get(pid) or (rep["meta"].get("security_txt") or {}).get("name") or "unlabelled"
        for f in rep["findings"]:
            if f["id"] not in CODE:
                continue
            w = f.get("where_to_change") or {}
            src = w.get("source")
            if src and src.get("sites"):
                s = src["sites"][0]
                inside = s.get("function") or s.get("item")
                where = "`%s:%d`%s" % (s["file"], s["line"], " in `%s`" % inside if inside else "")
                if src.get("more_sites") or len(src["sites"]) > 1:
                    where += " (+%d)" % (len(src["sites"]) - 1 + src.get("more_sites", 0))
            elif src and src.get("dependencies"):
                where = "no own line; from crate `%s`" % src["dependencies"][0]["crate"]
            elif w.get("bytecode"):
                b = w["bytecode"][0]
                if b.get("precompile_id"):
                    where = "bytecode only: precompile id found as %s" % b["found"]
                    yield pid, name, f["id"].replace("QR-", ""), "no", where, "-"
                    continue
                where = "bytecode only: `%s` at %s%s" % (b["syscall"], b["offset"],
                                                         " in fn at %s" % b["function"] if b.get("function") else "")
            else:
                where = "bytecode only"
            crate = ", ".join(sorted({"%s %s" % (d["crate"], "/".join(d["versions"])) if d.get("versions")
                                      else d["crate"] for d in (src or {}).get("dependencies", [])})) or "-"
            matched = "yes" if st.get("matches_deployed") else "no"
            if matched == "yes" and not st.get("program_crate"):
                matched = "yes (crate not found)"
            yield pid, name, f["id"].replace("QR-", ""), matched, where, crate


def main(folder):
    out = ["| Program | Name | Finding | Source = deployed | Where to change it | Crates declared for it (Cargo.lock) |",
           "|---|---|---|---|---|---|"]
    for pid, name, fid, matched, where, crate in rows(folder):
        out.append("| [`%s…`](reports/%s.md) | %s | %s | %s | %s | %s |" % (pid[:8], pid, name, fid, matched,
                                                                              where.replace("|", "\\|"), crate))
    print("\n".join(out))


if __name__ == "__main__":
    main(sys.argv[1])
