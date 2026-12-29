"""Glue: program id / .so file / source folder -> report dict."""
import datetime
import hashlib
import os
import re
import shutil
import subprocess

from . import __version__
from .chain import Rpc, fetch_program
from .elf import parse, security_txt
from .rules import analyse_bytecode, analyse_authority, verdict, not_confirmed, consider, SEVERITY_ORDER
from . import locate as _locate
from . import reach as _reach
from .util import parse_pubkey
from .source import scan_source, clone_github


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sort(findings):
    return sorted(findings, key=lambda x: (SEVERITY_ORDER[x.severity], x.id))


def _report(target, kind, findings, meta, dep=None, source=""):
    findings = _sort(consider(findings, dep))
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


# finding id -> the syscalls whose call sites are its bytecode location
SYSCALLS_OF = {
    "QR-SECP256K1-RECOVER": ("sol_secp256k1_recover",),
    "QR-BN254": ("sol_alt_bn128_group_op", "sol_alt_bn128_compression"),
    "QR-POSEIDON-BN254": ("sol_poseidon",),
    "QR-CURVE-OPS": ("sol_curve_group_op", "sol_curve_multiscalar_mul", "sol_curve_validate_point",
                     "sol_curve_pairing_map", "sol_curve_decompress"),
    "QR-CURVE-CHECK": ("sol_curve_validate_point",),
    "QR-MODEXP": ("sol_big_mod_exp",),
}


def _bytecode_where(findings, prog, reach_map):
    """Fill where['bytecode']: each call site, the function that holds it and the call path from the entrypoint."""
    from .rules import PRECOMPILES
    from .util import parse_pubkey as _pk
    by_scheme = {scheme.upper(): pid for pid, (scheme, _) in PRECOMPILES.items()}
    for f in findings:
        if f.id.startswith("QR-PRECOMPILE-") and f.id[len("QR-PRECOMPILE-"):] in by_scheme:
            pid = by_scheme[f.id[len("QR-PRECOMPILE-"):]]
            f.where["bytecode"] = [{"precompile_id": pid, "found": prog.contains_key(_pk(pid))}]
            continue
        names = SYSCALLS_OF.get(f.id)
        if not names:
            continue
        rows = []
        for c in [c for c in prog.calls if c.name in names][:8]:
            st = reach_map.get(c.offset)
            row = {"syscall": c.name, "offset": "0x%x" % c.offset}
            if st is not None:
                row["reach"] = st.status
                if st.path:
                    row["function"] = "0x%x" % st.path[-1]
                    row["call_depth"] = len(st.path) - 1
            rows.append(row)
        if rows:
            f.where["bytecode"] = rows


def attach_source(findings, root, program_id, match, label=None):
    """Fill where['source'] for bytecode findings from a source checkout. `match` says whether that source is
    proven to be the deployed code (locate.build_match), and is copied onto every location."""
    wanted = [f.id for f in findings if f.category == "bytecode" and f.id in _locate.RULES]
    base = {"matches_deployed": bool(match.get("matched")), "why": match.get("why"),
            "repo": match.get("repo"), "commit": match.get("commit"), "verified_at": match.get("verified_at"),
            "label": label}
    if not wanted:
        return base
    found, meta = _locate.locate(root, program_id, wanted, label=label)
    for f in findings:
        if f.id in found:
            loc = dict(found[f.id])
            loc["matches_deployed"] = bool(match.get("matched"))
            f.where["source"] = loc
    meta.update(base)
    meta["label"] = label or meta.get("label")
    return meta


def scan_elf_bytes(elf, target, kind="file", meta=None, dep=None, source_root=None, source_match=None,
                   source_label=None):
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
    findings = analyse_bytecode(prog, reach_map) + analyse_authority(dep)
    _bytecode_where(findings, prog, reach_map)
    if source_root:
        m["source_tree"] = attach_source(findings, source_root, target if kind == "program" else None,
                                         source_match or {"matched": False,
                                                          "why": "source given by hand; not checked against the "
                                                                 "deployed bytecode"},
                                         label=source_label)
    return _report(target, kind, findings, m, dep=dep, source=source)


def deployed_hash(elf):
    """sha256 of the program bytes with trailing zeros removed (how verified-build registries hash a program)."""
    return hashlib.sha256(elf.rstrip(b"\0")).hexdigest()


def resolve_source(program_id, elf, source, cache_dir=None):
    """(root, match, label, temp) for --source: 'auto' asks the verified-build registry and fetches the matched
    commit; a folder or https://github.com/o/r@commit is used as given and checked against the registry."""
    try:
        match = _locate.build_match(program_id, deployed_hash(elf), status=_locate.registry_status(program_id))
    except Exception as e:
        match = {"matched": False, "why": "the verified-build registry could not be read (%s)" % type(e).__name__}
    if source == "auto":
        if not match.get("matched"):
            return None, match, None, False
        repo, commit = match["repo"], match["commit"]
    elif os.path.isdir(source):
        why = "a local folder given by hand: qready does not check which commit it holds"
        if match.get("matched"):
            why += "; the registry's verified build of this program is %s at %s" % (match["repo"], match["commit"])
        return source, dict(match, matched=False, why=why), os.path.abspath(source), False
    else:
        repo, _, commit = source.partition("@")
        if not commit:
            raise ValueError("--source takes auto, a folder, or https://github.com/<owner>/<repo>@<commit>")
        if match.get("matched") and not (match.get("repo") == repo and (match.get("commit") or "").startswith(commit)):
            match = dict(match, matched=False, why="the commit given is not the one the registry built and matched")
    label = "%s@%s" % (repo, (commit or "")[:12])
    if cache_dir:
        m = re.match(r"https://github\.com/([\w.-]+)/([\w.-]+)", repo or "")
        d = os.path.join(cache_dir, "%s__%s@%s" % (m.group(1), m.group(2), commit[:10])) if m and commit else None
        if d and os.path.isdir(d):
            return d, match, label, False
    return _locate.fetch_commit(repo, commit), match, label, True


def scan_program(program_id, rpc=None, source=None, source_cache=None):
    rpc = rpc or Rpc()
    dep = fetch_program(program_id, rpc)
    if source:
        try:
            root, match, label, temp = resolve_source(program_id, dep.elf, source, source_cache)
        except (ValueError, OSError, subprocess.SubprocessError) as e:
            if source != "auto":
                raise
            # the registry names a build we cannot fetch (not on GitHub, no commit): scan without source lines
            root, label, temp = None, None, False
            match = {"matched": False, "why": "the verified build's source could not be fetched (%s)" % e}
        try:
            meta = {"cluster_rpc": rpc.url, "loader": dep.loader, "upgrade_authority": dep.authority,
                    "authority_kind": dep.authority_kind, "programdata": dep.programdata,
                    "last_deploy_slot": dep.last_deploy_slot}
            rep = scan_elf_bytes(dep.elf, program_id, "program", meta, dep, source_root=root, source_match=match,
                                 source_label=label)
            if not root:
                rep["meta"]["source_tree"] = {"matches_deployed": False, "why": match.get("why")}
            return rep
        finally:
            if root and temp:
                shutil.rmtree(root, ignore_errors=True)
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


def scan_target(target, rpc=None, source=None, source_cache=None):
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
    return scan_program(target, rpc, source=source, source_cache=source_cache)
