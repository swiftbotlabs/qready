"""Where to change it: tie each bytecode finding to the source lines and the dependency that produce it.

A bytecode scan can say "sol_secp256k1_recover is called at file offset 0x164a8". A developer needs "the call is in
src/state/verification_session.rs line 145, inside fn verify_signature, and comes from the crate
solana-secp256k1-recover 2.2.1". This module reads a source checkout (text only, nothing is built or run) and finds:

  - the program's own crate (the one that declares the program id) and the first-party crates it links by path;
  - per finding, the lines in those crates that make the call, the Rust function around each line, and the functions
    that call that one (matched by name in the source, so a hint, not a compiled call graph);
  - the Cargo.toml line that pulls in the crate behind the call, and its version from Cargo.lock.

Whether the source is the code that is deployed is a separate question. `build_match` answers it from the public
verified-build registry (verify.osec.io), comparing its hash with the sha256 of the bytes read from the chain. Only an
equal hash makes the source lines authoritative; otherwise every location is labelled as not proven to match.
"""
import json
import os
import re
import subprocess
import tempfile
import tomllib
import urllib.request

SKIP_DIRS = {".git", "target", "node_modules", ".anchor", "dist", "build", "vendor", "test-ledger"}
TEST_DIRS = {"tests", "test", "examples", "benches", "fuzz", "cli", "client", "sdk", "scripts"}

# finding id -> (code patterns, crates that provide the primitive)
RULES = {
    "QR-SECP256K1-RECOVER": ([r"\b(sol_)?secp256k1_recover\s*\(", r"\bsecp256k1_recover::secp256k1_recover\b"],
                             ["solana-secp256k1-recover", "libsecp256k1", "k256", "secp256k1"]),
    "QR-BN254": ([r"\balt_bn128_(pairing|multiplication|addition|group_op|compression|g1_\w+|g2_\w+)\s*\(",
                  r"\bsol_alt_bn128_\w+\s*\(", r"\bGroth16Verifier(::<[^>]*>)?::new\b", r"\bgroth16_verify\w*\s*\("],
                 ["groth16-solana", "solana-bn254", "ark-bn254", "light-verifier"]),
    "QR-POSEIDON-BN254": ([r"\bsol_poseidon\b", r"\bposeidon::hashv?\s*\(", r"\bPoseidon::(new_circom|hash|hashv)\s*\(",
                           r"::<\s*Poseidon\s*>"],
                          ["light-poseidon", "solana-poseidon", "light-hasher"]),
    "QR-PRECOMPILE-ED25519": ([r"\bed25519_program::(ID|id\s*\(\s*\))", r"\bED25519_(PROGRAM_)?ID\b"],
                              ["solana-ed25519-program"]),
    "QR-PRECOMPILE-SECP256K1": ([r"\bsecp256k1_program::(ID|id\s*\(\s*\))", r"\bSECP256K1_PROGRAM_ID\b"],
                                ["solana-secp256k1-program"]),
    "QR-PRECOMPILE-SECP256R1": ([r"\bsecp256r1_program::(ID|id\s*\(\s*\))", r"\bSECP256R1_PROGRAM_ID\b"],
                                ["solana-secp256r1-program"]),
    "QR-CURVE-OPS": ([r"\bsol_curve_(group_op|multiscalar_mul|decompress|pairing_map)\b",
                      r"\b(add|subtract|multiply)_(ristretto|edwards)\s*\(", r"\bmultiscalar_multiply_(ristretto|edwards)\s*\("],
                     ["solana-curve25519", "solana-zk-sdk", "solana-zk-token-sdk", "curve25519-dalek",
                      "brine-ed25519"]),
    "QR-CURVE-CHECK": ([r"\bsol_curve_validate_point\s*\(", r"\bvalidate_(ristretto|edwards)\s*\("],
                       ["solana-curve25519"]),
    "QR-MODEXP": ([r"\b(sol_)?big_mod_exp\s*\("], ["solana-big-mod-exp"]),
    # reading other instructions (building an AccountMeta for the sysvar is client code, not a read)
    "QR-INTROSPECTION": ([r"\bload_instruction_at_checked\s*\(", r"\bget_instruction_relative\s*\(",
                          r"\bload_current_index_checked\s*\("], []),
}
# A curve-ops finding usually also does point checks; show those lines too, after the arithmetic.
EXTRA = {"QR-CURVE-OPS": ["QR-CURVE-CHECK"], "QR-PRECOMPILE-ED25519": ["QR-INTROSPECTION"],
         "QR-PRECOMPILE-SECP256K1": ["QR-INTROSPECTION"], "QR-PRECOMPILE-SECP256R1": ["QR-INTROSPECTION"]}
ITEM_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+|async\s+|unsafe\s+|extern\s+\"[^\"]*\"\s+)*"
                     r"(fn|struct|enum|impl|mod|trait)\b\s*(?:<[^>]*>\s*)?([\w:]+)?")

FN_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\"[^\"]*\"\s+)?fn\s+(\w+)")
COMMENT_RE = re.compile(r"^\s*(//|\*|/\*)")
# Lines that name a primitive without using it: imports and type declarations.
DECL_RE = re.compile(r"^\s*(pub(\([^)]*\))?\s+)?(use|struct|enum|type|trait|impl\b|impl<|mod)\b"
                     r"|^\s*[\w:{}, ]+\s+as\s+\w+\s*[,;]?\s*}?;?\s*$")


# ---------------------------------------------------------------- crates

def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def _toml(path):
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except Exception:
        return None


def _walk(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
        for fn in sorted(fns):
            yield os.path.join(dp, fn)


def _crate_dirs(root):
    return [os.path.dirname(p) for p in _walk(root) if os.path.basename(p) == "Cargo.toml"
            and (_toml(p) or {}).get("package")]


def program_crate(root, program_id):
    """The crate that is built into `program_id`: it declares the id itself (declare_id!("...")), or binds a constant
    that holds the id as its ID (`CONST as ID`, declare_id!(CONST)). Interface, client, SDK and test crates that also
    declare the id lose to the real program crate. None if no crate binds the id."""
    texts = {}
    for d in _crate_dirs(root):
        src = os.path.join(d, "src")
        if os.path.isdir(src):
            texts[d] = "\n".join(_read(p) for p in _walk(src) if p.endswith(".rs"))
    q = re.escape(program_id)
    consts = set()
    for t in texts.values():
        consts |= set(re.findall(r"const\s+(\w+)\s*:\s*(?:\w+::)*Pubkey\s*=\s*(?:\w+::)*pubkey!\s*\(\s*\"%s\"" % q, t))
    cands = []
    for d, t in texts.items():
        literal = re.search(r"declare_id!\s*\(\s*\"%s\"" % q, t)
        bound = any(re.search(r"\b%s\s+as\s+ID\b|declare_id!\s*\(\s*(?:\w+::)*%s\s*\)" % (c, c), t) for c in consts)
        if literal or bound:
            cands.append((_is_aux(os.path.relpath(d, root)), not literal, len(d), d))
    if not cands:
        return None
    best = min(cands)[3]
    if min(cands)[0] or not _is_program(best, texts[best]):
        best = _program_over(root, best, texts) or best
    return best


def _is_program(d, text):
    t = _toml(os.path.join(d, "Cargo.toml")) or {}
    return "cdylib" in ((t.get("lib") or {}).get("crate-type") or []) or "entrypoint!" in text or "#[program]" in text


def _program_over(root, iface, texts):
    """When only an interface crate declares the id, the deployed program is the program crate that links that
    interface by path and re-exports its id (pub use <interface>::{id, ...}). Returns it if exactly one fits."""
    name = ((_toml(os.path.join(iface, "Cargo.toml")) or {}).get("package") or {}).get("name", "").replace("-", "_")
    if not name:
        return None
    rx = re.compile(r"\b%s::(\{[^}]*\b(id|ID)\b[^}]*\}|id\b|ID\b)" % re.escape(name))
    fits = [d for d, t in texts.items() if d != iface and not _is_aux(os.path.relpath(d, root))
            and _is_program(d, t) and rx.search(t) and os.path.abspath(iface) in linked_crates(root, d)]
    return fits[0] if len(fits) == 1 else None


def _is_aux(rel):
    parts = rel.replace(os.sep, "/").lower().split("/")
    return any(p in TEST_DIRS or "interface" in p or p.endswith("-sdk") or p.endswith("_sdk") for p in parts)


def _workspace_root(crate, root):
    d = crate
    while True:
        t = _toml(os.path.join(d, "Cargo.toml"))
        if t and "workspace" in t:
            return d
        if os.path.abspath(d) == os.path.abspath(root) or os.path.dirname(d) == d:
            return None
        d = os.path.dirname(d)


def _deps(manifest):
    t = _toml(manifest) or {}
    secs = [t.get("dependencies", {})]
    for tbl in (t.get("target") or {}).values():
        secs.append(tbl.get("dependencies", {}))
    out = {}
    for s in secs:
        for k, v in s.items():
            out[k] = v
    return out


def linked_crates(root, crate):
    """The program crate plus every first-party crate it reaches through `path =` dependencies (not dev-deps)."""
    ws = _workspace_root(crate, root)
    wsdeps = ((_toml(os.path.join(ws, "Cargo.toml")) or {}).get("workspace", {}).get("dependencies", {})) if ws else {}
    seen, todo = [], [os.path.abspath(crate)]
    while todo:
        c = todo.pop(0)
        if c in seen or not os.path.isfile(os.path.join(c, "Cargo.toml")):
            continue
        seen.append(c)
        for name, spec in _deps(os.path.join(c, "Cargo.toml")).items():
            base, path = c, None
            if isinstance(spec, dict) and spec.get("path"):
                path = spec["path"]
            elif isinstance(spec, dict) and spec.get("workspace") and isinstance(wsdeps.get(name), dict) \
                    and wsdeps[name].get("path"):
                base, path = ws, wsdeps[name]["path"]
            if path:
                p = os.path.abspath(os.path.join(base, path))
                if p.startswith(os.path.abspath(root)):
                    todo.append(p)
    return seen


def lock_versions(root, crate):
    """{package name: [versions]} from the Cargo.lock that builds this crate."""
    d = crate
    while True:
        p = os.path.join(d, "Cargo.lock")
        if os.path.isfile(p):
            data = _toml(p) or {}
            out = {}
            for pkg in data.get("package", []):
                out.setdefault(pkg.get("name"), []).append(str(pkg.get("version")))
            return os.path.relpath(p, root), out
        if os.path.abspath(d) == os.path.abspath(root) or os.path.dirname(d) == d:
            return None, {}
        d = os.path.dirname(d)


# ---------------------------------------------------------------- code lines

def _rs_files(crates):
    for c in crates:
        src = os.path.join(c, "src")
        for p in (_walk(src) if os.path.isdir(src) else []):
            rel_in_crate = os.path.relpath(p, c).replace(os.sep, "/").split("/")[:-1]
            if p.endswith(".rs") and not any(x in TEST_DIRS for x in rel_in_crate):
                yield p


OFF_CHAIN_CFG = re.compile(r"^\s*#\[cfg\((test|not\(\s*target_os\s*=\s*\"solana\"\s*\)|"
                          r"not\(\s*any\(\s*target_os\s*=\s*\"solana\"[^)]*\)\s*\))\)\]")


def _code_lines(path):
    """(line number, text) of code that is compiled into an on-chain program: comments are skipped, and so is the
    item that follows #[cfg(test)] or #[cfg(not(target_os = "solana"))] (a block, a module, a function or a
    statement), tracked by brace depth."""
    depth, pending, skip_to = 0, False, None
    for i, line in enumerate(_read(path).split("\n"), 1):
        code = re.sub(r"//.*$", "", line)
        code = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])'", "\"\"", code)
        opens, closes = code.count("{"), code.count("}")
        if skip_to is not None:
            depth += opens - closes
            if depth <= skip_to:
                skip_to = None
            continue
        if OFF_CHAIN_CFG.match(line):
            pending = True
            continue
        if pending and code.strip() and not code.lstrip().startswith("#["):
            pending = False
            if opens > closes:
                skip_to = depth
                depth += opens - closes
            continue                            # the skipped item's first line (or a one-line item)
        depth += opens - closes
        if COMMENT_RE.match(line):
            continue
        yield i, line


def _enclosing(path, lineno):
    """(kind, name) of the innermost fn, struct, enum, impl or mod whose braces contain `lineno`, or (None, None)."""
    lines = _read(path).split("\n")
    for i in range(lineno - 1, -1, -1):
        m = ITEM_RE.match(lines[i])
        if not m:
            continue
        depth, opened = 0, False
        for j in range(i, len(lines)):
            code = re.sub(r"//.*$", "", lines[j])
            code = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])'", "\"\"", code)
            depth += code.count("{") - code.count("}")
            opened = opened or "{" in code
            if j + 1 >= lineno:
                if opened and (depth > 0 or j + 1 == lineno):
                    return m.group(1), (m.group(2) or "").split("::")[-1] or None
                break
            if opened and depth <= 0:
                break                           # that item closed before our line
            if not opened and code.rstrip().endswith(";"):
                break                           # a declaration without a body
    return None, None


def _enclosing_fn(path, lineno):
    kind, name = _enclosing(path, lineno)
    return name if kind == "fn" else None


GENERIC = {"add", "sub", "subtract", "multiply", "mul", "new", "verify", "hash", "check", "process", "handler", "run",
           "get", "set", "from", "into", "default", "validate", "init", "initialize", "execute", "call", "update"}


def _callers(files, name, skip_line):
    """(file, line, enclosing fn) of code that calls `name(` — matched by name, not resolved."""
    if name in GENERIC or len(name) <= 3:
        # a common name: only a call written with its module path counts (ciphertext_arithmetic::add(...))
        rx = re.compile(r"\b\w+::%s\s*(::<[^>]*>)?\s*\(" % re.escape(name))
    else:
        rx = re.compile(r"(?<![\w])(?:\w+::|\.)?%s\s*(::<[^>]*>)?\s*\(" % re.escape(name))
    out = []
    for p in files:
        for i, line in _code_lines(p):
            m = rx.search(line)
            if (p, i) == skip_line or not m or (FN_RE.match(line) and ("{" not in line or m.start() < line.index("{"))):
                continue
            out.append((p, i, _enclosing_fn(p, i)))
    return out


def _chain(files, path, lineno, fn, depth=3):
    """Callers upward from fn, first match per level: a hint of which instruction reaches the line."""
    chain, seen = [], {fn}
    cur = (path, lineno, fn)
    for _ in range(depth):
        if not cur[2]:
            break
        def_line = _def_line(cur[0], cur[2])
        cs = [c for c in _callers(files, cur[2], (cur[0], def_line)) if c[2] and c[2] not in seen]
        if not cs:
            break
        cs.sort(key=lambda c: (_is_aux(c[0]), c[0], c[1]))
        nxt = cs[0]
        chain.append((nxt, len(cs)))
        seen.add(nxt[2])
        cur = nxt
    return chain


def _def_line(path, fn):
    try:
        for i, line in enumerate(_read(path).split("\n"), 1):
            m = FN_RE.match(line)
            if m and m.group(1) == fn:
                return i
    except OSError:
        pass
    return None


def _full_path(line, hit):
    """The matched name with the module path written in front of it at the call (a::b::name)."""
    start = hit.start()
    while True:
        m = re.search(r"(\w+)::$", line[:start])
        if not m:
            break
        start = m.start()
    return line[start:hit.end()].rstrip("( ")


USE_RE = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+[^;]+;", re.M | re.S)


def _use_paths(use):
    """Every full path a use statement imports: use a::{b::{c, d as e}, f}; -> a::b::c, a::b::d, a::f."""
    body = re.sub(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+", "", use).rstrip(";").strip()
    out, stack, cur = [], [""], ""
    for tok in re.findall(r"[\w:]+(?:\s+as\s+\w+)?|[{},]", body):
        if tok == "{":
            stack.append(stack[-1] + cur)
            cur = ""
        elif tok == ",":
            if cur:
                out.append(stack[-1] + cur)
            cur = ""
        elif tok == "}":
            if cur:
                out.append(stack[-1] + cur)
            cur = ""
            stack.pop()
        else:
            cur = tok
    if cur:
        out.append(stack[-1] + cur)
    return [re.sub(r"\s+as\s+", " as ", p) for p in out]


def _import_of(path, matched):
    """Where the called name comes from: the `use` statement in this file that brings in the first segment of the
    call's path (or another of its names), whitespace collapsed; else the path as written at the call."""
    words = [w for w in re.findall(r"[A-Za-z_]\w*", matched) if w not in ("crate", "self", "super")]
    try:
        t = _read(path)
    except OSError:
        t = ""
    uses = [re.sub(r"\s+", " ", u.group(0).strip()) for u in USE_RE.finditer(t)]
    if "::" in matched and words:
        # a written path: only a use that imports its first segment as an item explains it (use a::b; -> b::f())
        item = re.compile(r"(::|\{|,)\s*%s\s*(,|\}|;|\bas\b)" % re.escape(words[0]))
        hit = next((u for u in uses if item.search(u)), None)
        return _pick(hit, words[0]) if hit else matched[:160]
    for w in words:
        for u in uses:
            if re.search(r"\b%s\b" % re.escape(w), u):
                return _pick(u, w)
    stem = words[-1].split("_")[0] if words else ""
    for u in uses:
        if u.endswith("::*;") and stem and stem in u:
            return _pick(u, words[-1])
    return matched if "::" in matched else None


def _pick(use, word):
    """The one imported path that ends in `word` (or aliases it), else the whole statement shortened."""
    for p in _use_paths(use):
        last = p.split(" as ")[-1].split("::")[-1]
        if last == word:
            return "use %s;" % p
    for p in _use_paths(use):
        if p.endswith("::*") and word.split("_")[0] in p:
            return "use %s;" % p
    return use[:160]


def _dep_lines(root, crates, wanted):
    """Cargo.toml lines in the linked crates that name one of the `wanted` crates (directly or as package =)."""
    out = []
    for c in crates:
        man = os.path.join(c, "Cargo.toml")
        try:
            with open(man, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().split("\n")
        except OSError:
            continue
        header = ""
        for i, line in enumerate(lines, 1):
            t = line.strip()
            if t.startswith("[") and t.endswith("]"):
                header = t.strip("[]")
                hm = re.match(r"(?:target\.[^.]+\.)?dependencies\.([\w-]+)$", header)
                if hm and hm.group(1) in wanted:
                    out.append((os.path.relpath(man, root), i, hm.group(1)))
                continue
            if not header.endswith("dependencies") or "dev-dependencies" in header:
                continue
            m = re.match(r"^([\w-]+)(?:\.workspace)?\s*=", t)
            if not m:
                continue
            name = m.group(1)
            pk = re.search(r"package\s*=\s*\"([\w-]+)\"", t)
            real = pk.group(1) if pk else name
            if real in wanted:
                out.append((os.path.relpath(man, root), i, real))
    return out


def locate(root, program_id, finding_ids, label=None, max_sites=4):
    """{finding id: location dict} for the given findings, read from the source checkout at `root`."""
    root = os.path.abspath(root)
    crate = program_crate(root, program_id) if program_id else None
    crates = linked_crates(root, crate) if crate else [d for d in _crate_dirs(root) if not _is_aux(os.path.relpath(d, root))]
    files = list(_rs_files(crates))
    lock_rel, versions = lock_versions(root, crate) if crate else (None, {})
    result = {}
    for fid in finding_ids:
        keys = [fid] + EXTRA.get(fid, [])
        if fid not in RULES:
            continue
        sites = []
        for k in keys:
            pats = [re.compile(p) for p in RULES[k][0]]
            for p in files:
                for i, line in _code_lines(p):
                    hit = None if DECL_RE.match(line) else next(
                        (m for m in (rx.search(line) for rx in pats) if m), None)
                    if hit and FN_RE.match(line) and ("{" not in line or hit.start() < line.index("{")):
                        hit = None                     # the name is in a signature, not a call in the body
                    if hit:
                        kind_, name_ = _enclosing(p, i)
                        sites.append({"file": os.path.relpath(p, root), "line": i, "code": line.strip()[:140],
                                      "function": name_ if kind_ == "fn" else None,
                                      "item": "%s %s" % (kind_, name_) if kind_ and kind_ != "fn" and name_ else None,
                                      "kind": "check" if k != fid else "call",
                                      "import": _import_of(p, _full_path(line, hit))})
        # one entry per (file, function): the first line in it
        uniq, seen = [], set()
        for s in sites:
            key = (s["file"], s["function"] or s["item"] or s["line"])
            if key not in seen:
                seen.add(key)
                uniq.append(s)
        for s in uniq[:max_sites]:
            ch = _chain(files, os.path.join(root, s["file"]), s["line"], s["function"])
            s["called_from"] = [{"file": os.path.relpath(c[0], root), "line": c[1], "function": c[2],
                                 "candidates": n} for c, n in ch]
        crates_wanted = set(RULES[fid][1])
        deps = [{"file": f, "line": l, "crate": c, "versions": versions.get(c, [])}
                for f, l, c in _dep_lines(root, crates, crates_wanted)]
        result[fid] = {"sites": uniq[:max_sites], "more_sites": max(0, len(uniq) - max_sites),
                       "dependencies": deps, "lockfile": lock_rel}
    meta = {"label": label or root, "program_crate": os.path.relpath(crate, root) if crate else None,
            "linked_crates": [os.path.relpath(c, root) for c in crates][:20], "files_read": len(files)}
    return result, meta


# ---------------------------------------------------------------- does the source match the deployed bytes?

OSEC = "https://verify.osec.io/status/"


def registry_status(program_id, timeout=20):
    req = urllib.request.Request(OSEC + program_id, headers={"User-Agent": "qready"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def build_match(program_id, deployed_sha256_stripped, status=None):
    """Compare the registry's build hash with the hash of the deployed bytes (trailing zeros removed)."""
    try:
        st = status if status is not None else registry_status(program_id)
    except Exception as e:
        return {"matched": False, "why": "the verified-build registry could not be read (%s)" % type(e).__name__}
    if not st or not st.get("executable_hash"):
        return {"matched": False, "why": "no verified build is published for this program"}
    repo, commit = _repo_commit(st.get("repo_url") or "", st.get("commit"))
    ok = st.get("executable_hash") == deployed_sha256_stripped
    return {"matched": ok, "repo": repo, "commit": commit, "registry_hash": st.get("executable_hash"),
            "deployed_hash": deployed_sha256_stripped, "verified_at": (st.get("last_verified_at") or "")[:10],
            "why": ("the registry's build of %s at %s has the same sha256 as the bytes read from the chain"
                    % (repo, (commit or "")[:12])) if ok else
                   ("the registry's build hash differs from the deployed bytes: the program was redeployed after "
                    "its last verified build, so these source lines may not be the code that runs")}


def _repo_commit(url, commit):
    m = re.match(r"(https://github\.com/[\w.-]+/[\w.-]+?)(?:\.git)?(?:/tree/([0-9a-f]{7,40}))?(?:/.*)?$", url)
    if not m:
        return url or None, commit
    return m.group(1), commit or m.group(2)


def fetch_commit(repo, commit):
    """Fetch exactly one commit of a public GitHub repo into a temp dir (no hooks, no submodules, nothing run)."""
    if not re.match(r"^https://github\.com/[\w.-]+/[\w.-]+$", repo or "") or not re.match(r"^[0-9a-f]{7,40}$", commit or ""):
        raise ValueError("need a https://github.com/<owner>/<repo> URL and a commit hash")
    d = tempfile.mkdtemp(prefix="qready-src-")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    git = ["git", "-c", "core.hooksPath=/dev/null", "-C", d]
    subprocess.run(git + ["init", "-q"], check=True, env=env)
    subprocess.run(git + ["fetch", "-q", "--depth", "1", repo, commit], check=True, env=env, timeout=300)
    subprocess.run(git + ["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"], check=True, env=env)
    return d
