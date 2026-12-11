"""Glue: program id / .so file / source folder -> report dict."""
import datetime
import hashlib
import os
import shutil

from . import __version__
from .chain import Rpc, fetch_program
from .elf import parse, security_txt
from .rules import analyse_bytecode, analyse_authority, verdict, SEVERITY_ORDER
from .source import scan_source, clone_github


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sort(findings):
    return sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.id))


def _report(target, kind, findings, meta):
    findings = _sort(findings)
    return {"tool": "qready", "version": __version__, "scanned_at": _now(), "target": target, "kind": kind,
            "meta": meta, "verdict": verdict(findings), "findings": [x.to_dict() for x in findings]}


def scan_elf_bytes(elf, target, kind="file", meta=None, dep=None):
    prog = parse(elf)
    m = dict(meta or {})
    m.update({"elf_bytes": prog.size, "elf_sha256": hashlib.sha256(elf).hexdigest(),
              "sbpf_version": prog.sbpf_version, "syscalls_imported": sorted(prog.imports),
              "syscall_call_sites": len(prog.calls), "security_txt": security_txt(elf)})
    return _report(target, kind, analyse_bytecode(prog) + analyse_authority(dep), m)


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
    return _report(label or os.path.abspath(path), "source", findings, stats)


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
