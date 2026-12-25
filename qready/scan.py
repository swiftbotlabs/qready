"""Glue: program id / .so file / source folder -> report dict."""
import datetime
import hashlib
import os
import shutil

from . import __version__
from .chain import Rpc, fetch_program
from .elf import parse, security_txt
from .rules import analyse_bytecode, analyse_authority, verdict, not_confirmed, SEVERITY_ORDER
from . import reach as _reach
from .util import parse_pubkey
from .source import scan_source, clone_github


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sort(findings):
    return sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.id))


def _report(target, kind, findings, meta, dep=None, source=""):
    findings = _sort(findings)
    for f in findings:                       # provenance: stamp where each finding's evidence came from
        if source and not f.source:
            f.source = source
    return {"tool": "qready", "version": __version__, "scanned_at": _now(), "target": target, "kind": kind,
            "meta": meta, "verdict": verdict(findings), "not_confirmed": not_confirmed(findings, kind, meta, dep),
            "findings": [x.to_dict() for x in findings]}


def _reachability(elf, prog):
    """{file offset: reach.Site} for the curve/signature call sites, or {} if it cannot be computed."""
    interesting = ("sol_secp256k1_recover", "sol_curve_group_op", "sol_curve_multiscalar_mul",
                   "sol_curve_validate_point", "sol_curve_pairing_map", "sol_curve_decompress",
                   "sol_alt_bn128_group_op", "sol_alt_bn128_compression", "sol_poseidon")
    offs = [c.offset for c in prog.calls if c.name in interesting]
    if not offs:
        return {}
    try:
        _, sites = _reach.analyse(elf, offs)
    except _reach.ReachError:
        return {}
    except Exception:
        return {}
    return {s.offset: s for s in sites}


def scan_elf_bytes(elf, target, kind="file", meta=None, dep=None):
    prog = parse(elf)
    reach_map = _reachability(elf, prog)
    if kind == "program":
        try:
            pid = parse_pubkey(target)
        except ValueError:
            pid = None
        if pid:
            for s in reach_map.values():
                _reach.split_id_check(s, pid)
    sha = hashlib.sha256(elf).hexdigest()
    fetched_at = _now()
    m = dict(meta or {})
    m.update({"elf_bytes": prog.size, "elf_sha256": sha,
              "sbpf_version": prog.sbpf_version, "syscalls_imported": sorted(prog.imports),
              "syscall_call_sites": len(prog.calls), "security_txt": security_txt(elf),
              "reachability": {hex(o): s.status for o, s in reach_map.items()}})
    if kind == "program":
        read_slot = dep.read_slot if dep else None
        m["provenance"] = {"input": "deployed bytecode", "rpc_method": "getAccountInfo",
                           "rpc_url": m.get("cluster_rpc"), "read_slot": read_slot,
                           "last_deploy_slot": m.get("last_deploy_slot"),
                           "fetched_at": fetched_at, "elf_sha256": sha}
        source = "deployed bytecode of %s, read at slot %s via getAccountInfo (%s)" % (
            target, read_slot if read_slot is not None else "unknown", fetched_at)
    else:
        m["provenance"] = {"input": "local file", "path": target, "fetched_at": fetched_at, "elf_sha256": sha}
        source = "local .so file %s, sha256 %s… (read %s)" % (target, sha[:12], fetched_at)
    return _report(target, kind, analyse_bytecode(prog, reach_map) + analyse_authority(dep), m,
                   dep=dep, source=source)


def scan_program(program_id, rpc=None):
    rpc = rpc or Rpc()
    dep = fetch_program(program_id, rpc)
    meta = {"cluster_rpc": rpc.url, "loader": dep.loader, "upgrade_authority": dep.authority,
            "authority_kind": dep.authority_kind, "programdata": dep.programdata,
            "last_deploy_slot": dep.last_deploy_slot}
    return scan_elf_bytes(dep.elf, program_id, "program", meta, dep)


def scan_file(path):
    with open(path, "rb") as fh:
        data = fh.read()
    return scan_elf_bytes(data, os.path.basename(path), "file")


def scan_dir(path, label=None):
    findings, stats = scan_source(path)
    lbl = label or os.path.abspath(path)
    fetched_at = _now()
    stats = dict(stats)
    stats["provenance"] = {"input": "source tree", "path": lbl, "fetched_at": fetched_at}
    return _report(lbl, "source", findings, stats, source="source tree %s (read %s)" % (lbl, fetched_at))


def scan_target(target, rpc=None):
    """Auto-detect: GitHub URL, local folder, local .so file, else a program id."""
    if target.startswith("https://github.com/"):
        d = clone_github(target)
        try:
            return scan_dir(d, label=target)
        finally:
            shutil.rmtree(d, ignore_errors=True)
    if os.path.isdir(target):
        return scan_dir(target)
    if os.path.isfile(target):
        return scan_file(target)
    return scan_program(target, rpc)
