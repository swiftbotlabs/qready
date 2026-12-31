"""qready command line."""
import argparse
import json
import os
import sys
import time

from . import __version__
from .chain import Rpc, ChainError, DEFAULT_RPC
from .elf import ElfError
from .report import brief, text, write
from .rules import SEVERITY_ORDER
from .scan import scan_target


def _fail_level(rep, level):
    if not level:
        return 0
    lim = SEVERITY_ORDER[level]
    return 3 if any(SEVERITY_ORDER[f["severity"]] <= lim for f in rep["findings"]) else 0


def cmd_scan(a):
    rpc = Rpc(a.rpc, cache_dir=a.cache)
    code = 0
    for t in a.targets:
        try:
            rep = scan_target(t, rpc, source=a.source, source_cache=a.source_cache)
        except (ChainError, ElfError, ValueError) as e:
            print("qready: %s: %s" % (t, e), file=sys.stderr)
            code = 2
            continue
        if a.json_stdout:
            print(json.dumps(rep, indent=2))
        else:
            print(brief(rep) if a.brief else text(rep))
        for out in a.out or []:
            if len(a.targets) > 1:
                base, ext = os.path.splitext(out)
                out = "%s-%s%s" % (base, rep["target"].rstrip("/").split("/")[-1][:12], ext)
            write(rep, out)
            print("wrote %s" % out, file=sys.stderr)
        code = max(code, _fail_level(rep, a.fail_on))
    return code


def cmd_batch(a):
    rpc = Rpc(a.rpc, cache_dir=a.cache)
    os.makedirs(a.outdir, exist_ok=True)
    ids = [l.split("#")[0].strip() for l in open(a.listfile) if l.split("#")[0].strip()]
    index = []
    for i, pid in enumerate(ids, 1):
        try:
            rep = scan_target(pid, rpc, source=a.source, source_cache=a.source_cache)
            write(rep, os.path.join(a.outdir, pid + ".json"))
            write(rep, os.path.join(a.outdir, pid + ".md"))
            index.append({"program": pid, "verdict": rep["verdict"]["label"],
                          "findings": [f["id"] for f in rep["findings"] if f["severity"] != "ok"]})
            print("[%d/%d] %s %s" % (i, len(ids), pid, rep["verdict"]["label"]), file=sys.stderr)
        except (ChainError, ElfError, ValueError) as e:
            index.append({"program": pid, "error": str(e)})
            print("[%d/%d] %s ERROR %s" % (i, len(ids), pid, e), file=sys.stderr)
        time.sleep(a.delay)
    with open(os.path.join(a.outdir, "index.json"), "w") as fh:
        json.dump(index, fh, indent=2)
    return 0


def cmd_serve(a):
    from .web import serve
    serve(a.host, a.port, Rpc(a.rpc, cache_dir=a.cache))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="qready", description="Quantum and BN254 readiness scanner for Solana programs.")
    p.add_argument("--version", action="version", version="qready " + __version__)
    p.add_argument("--rpc", default=DEFAULT_RPC, help="Solana RPC URL (read-only; default %(default)s or $QREADY_RPC)")
    p.add_argument("--cache", default=None, help="cache RPC answers in this folder")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan program ids, .so files, source folders or GitHub URLs")
    s.add_argument("targets", nargs="+")
    s.add_argument("-o", "--out", action="append", help="also write a report (.json, .md, .sarif or .txt); repeatable")
    s.add_argument("--json", dest="json_stdout", action="store_true", help="print JSON instead of text")
    s.add_argument("--brief", action="store_true",
                   help="a few lines per finding: what is exposed, where to change it, the first step")
    s.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="exit 3 if any finding is at or above this severity (for CI)")
    s.add_argument("--source", default=None,
                   help="tie each finding to source lines: 'auto' (the commit the verified-build registry matched to "
                        "the deployed bytes), a folder, or https://github.com/<owner>/<repo>@<commit>")
    s.add_argument("--source-cache", default=None,
                   help="folder of checkouts named <owner>__<repo>@<commit10>, used before fetching")
    s.set_defaults(fn=cmd_scan)
    b = sub.add_parser("batch", help="scan a list of program ids into a folder of reports")
    b.add_argument("listfile")
    b.add_argument("outdir")
    b.add_argument("--delay", type=float, default=1.0, help="seconds between programs (public RPC limits)")
    b.add_argument("--source", default=None, choices=["auto"], help="'auto': source lines for verified builds")
    b.add_argument("--source-cache", default=None)
    b.set_defaults(fn=cmd_batch)
    w = sub.add_parser("serve", help="local web page: paste a program id, get the report")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8765)
    w.set_defaults(fn=cmd_serve)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
