"""Source scan: dependencies and code patterns in a local checkout. Reads text files only; runs nothing."""
import json
import os
import re
import subprocess
import tempfile
import tomllib

from .rules import Finding, LINKS, CLASSICAL, QUANTUM, FORGERY

SKIP_DIRS = {".git", "target", "node_modules", ".anchor", "dist", "build", ".next", "vendor", "test-ledger"}

# crate -> (id, severity, threat, title, why, migration)
CRATES = {
    "groth16-solana": ("SRC-BN254", "high", CLASSICAL, "Groth16 verifier on BN254 (groth16-solana)"),
    "ark-bn254": ("SRC-BN254", "high", CLASSICAL, "BN254 arithmetic (ark-bn254)"),
    "solana-bn254": ("SRC-BN254", "high", CLASSICAL, "BN254 syscalls (solana-bn254)"),
    "light-verifier": ("SRC-BN254", "high", CLASSICAL, "Light Protocol Groth16 verifier (BN254)"),
    "light-poseidon": ("SRC-POSEIDON", "medium", CLASSICAL, "Poseidon over BN254 (light-poseidon)"),
    "solana-poseidon": ("SRC-POSEIDON", "medium", CLASSICAL, "Poseidon over BN254 (solana-poseidon)"),
    "libsecp256k1": ("SRC-SECP256K1", "medium", QUANTUM, "secp256k1 signatures (libsecp256k1)"),
    "k256": ("SRC-SECP256K1", "medium", QUANTUM, "secp256k1 signatures (k256)"),
    "secp256k1": ("SRC-SECP256K1", "medium", QUANTUM, "secp256k1 signatures (secp256k1)"),
    "solana-secp256k1-recover": ("SRC-SECP256K1", "high", QUANTUM, "secp256k1 recovery syscall"),
    "solana-secp256k1-program": ("SRC-PRECOMPILE", "high", QUANTUM, "secp256k1 signature precompile"),
    "solana-ed25519-program": ("SRC-PRECOMPILE", "high", QUANTUM, "Ed25519 signature precompile"),
    "solana-secp256r1-program": ("SRC-PRECOMPILE", "high", QUANTUM, "secp256r1 (passkey) signature precompile"),
    "p256": ("SRC-P256", "medium", QUANTUM, "P-256 / secp256r1 (p256)"),
    "solana-curve25519": ("SRC-CURVE", "medium", QUANTUM, "Curve25519 syscalls (solana-curve25519)"),
    "solana-zk-sdk": ("SRC-CURVE", "medium", QUANTUM, "ElGamal / sigma proofs on Ristretto (solana-zk-sdk)"),
    "solana-zk-token-sdk": ("SRC-CURVE", "medium", QUANTUM, "ElGamal / sigma proofs on Ristretto (zk-token-sdk)"),
    "solana-bls12-381": ("SRC-BLS", "low", QUANTUM, "BLS12-381 (classically fine, not post-quantum)"),
    "blst": ("SRC-BLS", "low", QUANTUM, "BLS12-381 (blst; classically fine, not post-quantum)"),
    "bls12_381": ("SRC-BLS", "low", QUANTUM, "BLS12-381 (classically fine, not post-quantum)"),
    "rsa": ("SRC-RSA", "low", QUANTUM, "RSA (rsa crate)"),
}
NPM = {
    "snarkjs": ("SRC-BN254", "high", CLASSICAL, "snarkjs (Groth16/PLONK, usually on BN254)"),
    "circomlibjs": ("SRC-POSEIDON", "medium", CLASSICAL, "circomlibjs (Poseidon/BabyJubJub on BN254)"),
    "@lightprotocol/stateless.js": ("SRC-BN254", "high", CLASSICAL, "Light Protocol client (BN254 proofs)"),
    "@noble/secp256k1": ("SRC-SECP256K1", "medium", QUANTUM, "secp256k1 signing (@noble/secp256k1)"),
    "secp256k1": ("SRC-SECP256K1", "medium", QUANTUM, "secp256k1 signing (secp256k1)"),
    "elliptic": ("SRC-SECP256K1", "medium", QUANTUM, "elliptic-curve signing (elliptic)"),
}
WHY = {
    "SRC-BN254": "On 2026-12-06 the Ethereum Foundation wrote that BN254 'should now be treated as insecure, "
                 "including against classical, non-quantum attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). "
                 "Our reading: if BN254 were broken, proofs this code checks or produces could be forged.",
    "SRC-POSEIDON": "Poseidon over the BN254 field only fits BN254 circuits; stored hashes must be recomputed "
                    "when proofs move to BLS12-381.",
    "SRC-SECP256K1": "ECDSA over secp256k1 is broken by Shor's algorithm on a large quantum computer.",
    "SRC-PRECOMPILE": "The program checks signatures itself through a native precompile; Anza says such "
                      "programs need their own post-quantum upgrade path.",
    "SRC-P256": "P-256 (passkeys) is broken by Shor's algorithm on a large quantum computer.",
    "SRC-CURVE": "Discrete-log cryptography on Curve25519/Ristretto is broken by Shor's algorithm; on-chain "
                 "ciphertexts can be harvested now and decrypted later.",
    "SRC-BLS": "BLS12-381 is the classical fix for BN254 but is not post-quantum.",
    "SRC-RSA": "RSA is broken by Shor's algorithm.",
}
MIGRATION = {
    "SRC-BN254": [LINKS["bn254_examples"]],
    "SRC-POSEIDON": [LINKS["bn254_examples"]],
    "SRC-SECP256K1": [LINKS["anza_pq_path"]],
    "SRC-PRECOMPILE": [LINKS["anza_pq_path"], LINKS["simd_keccak"]],
    "SRC-P256": [LINKS["anza_pq_path"]],
    "SRC-CURVE": [LINKS["anza_adversary"]],
    "SRC-BLS": [LINKS["anza_adversary"]],
    "SRC-RSA": [LINKS["anza_adversary"]],
}

CODE_PATTERNS = [
    (re.compile(r"alt_bn128_(pairing|multiplication|addition|group_op|compression)|groth16_verify|Groth16Verifier"),
     "SRC-BN254", "high", CLASSICAL, "BN254 / Groth16 call in code"),
    (re.compile(r"\bsol_poseidon\b|poseidon::hashv?\b|Poseidon::new_circom"),
     "SRC-POSEIDON", "medium", CLASSICAL, "Poseidon (BN254) call in code"),
    (re.compile(r"secp256k1_recover\b"), "SRC-SECP256K1", "high", QUANTUM, "secp256k1 recovery in code"),
    (re.compile(r"ed25519_program::(ID|id\(\))|secp256k1_program::(ID|id\(\))|secp256r1_program::(ID|id\(\))"),
     "SRC-PRECOMPILE", "high", QUANTUM, "signature precompile checked in code"),
    (re.compile(r"load_instruction_at_checked|load_current_index_checked|sysvar::instructions"),
     "SRC-INTROSPECTION", "info", QUANTUM, "instruction introspection in code"),
]


def _walk(root):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield os.path.join(dp, fn)


def _rel(root, p):
    return os.path.relpath(p, root)


def _find_line(path, needle):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if needle in line:
                    return i
    except OSError:
        pass
    return 1


def _dep_line(path, sec, dep):
    """Line of `dep` inside the TOML table `sec` (dependencies, dev-dependencies, ...)."""
    want_dev = sec.startswith("dev")
    header = ""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                t = line.strip()
                if t.startswith("[") and t.endswith("]"):
                    header = t.strip("[]").strip()
                    if header.endswith("." + dep) and ("dev-dependencies" in header) == want_dev:
                        return i
                    continue
                if header.endswith("dependencies") and ("dev-dependencies" in header) == want_dev \
                        and re.match(r"^%s\s*=" % re.escape(dep), t):
                    return i
    except OSError:
        pass
    return 1


def _in_tests(rel):
    parts = rel.replace(os.sep, "/").split("/")[:-1]
    return any(p in ("tests", "test", "examples", "benches", "fuzz") for p in parts)


def _winternitz(root, locks):
    out = []
    for lock in locks:
        try:
            with open(lock, "rb") as fh:
                data = tomllib.load(fh)
        except Exception:
            continue
        for pkg in data.get("package", []):
            if pkg.get("name") == "solana-winternitz" and str(pkg.get("version", "")).startswith("0.1."):
                line = _find_line(lock, 'name = "solana-winternitz"')
                out.append(Finding(
                    "SRC-WINTERNITZ-0.1", "critical", FORGERY,
                    "solana-winternitz %s: Winternitz signatures without a checksum (forgeable)" % pkg["version"],
                    ["%s:%d  solana-winternitz %s" % (_rel(root, lock), line, pkg["version"])],
                    "Version 0.1.x of this hash-based (post-quantum) signature crate signs without a Winternitz "
                    "checksum, so anyone who sees one signature can forge others with ordinary computers. A "
                    "post-quantum vault built on it is weaker than the Ed25519 key it replaces.",
                    [("Upgrade to solana-winternitz 0.2 or later (target-sum fix) and re-key every vault; treat "
                      "keys that signed under 0.1 as burned.", None)],
                    category="source"))
    return out


def scan_source(root):
    root = os.path.abspath(root)
    hits = {}   # (id, title) -> Finding

    def add(fid, sev, threat, title, ev, why=None, mig=None, conf="high"):
        if _in_tests(ev.split(":", 1)[0]) and sev not in ("info", "ok"):
            sev, title = "info", title + " (tests/examples only)"
        key = (fid, title, sev)
        if key not in hits:
            hits[key] = Finding(fid, sev, threat, title, [], why or WHY.get(fid, ""), mig or MIGRATION.get(fid, []),
                                confidence=conf, category="source")
        if len(hits[key].evidence) < 6:
            hits[key].evidence.append(ev)
        elif len(hits[key].evidence) == 6:
            hits[key].evidence.append("... more locations")

    locks, files = [], 0
    for p in _walk(root):
        name = os.path.basename(p)
        if name == "Cargo.lock":
            locks.append(p)
        elif name == "Cargo.toml":
            try:
                with open(p, "rb") as fh:
                    data = tomllib.load(fh)
            except Exception:
                continue
            sections = [("dependencies", data.get("dependencies", {})),
                        ("dev-dependencies", data.get("dev-dependencies", {})),
                        ("workspace.dependencies", data.get("workspace", {}).get("dependencies", {}))]
            for tname, tbl in data.get("target", {}).items():
                sections.append(("target dependencies", tbl.get("dependencies", {})))
            for sec, deps in sections:
                for dep, spec in deps.items():
                    real = spec.get("package", dep) if isinstance(spec, dict) else dep
                    if real in CRATES:
                        fid, sev, threat, title = CRATES[real]
                        if sec == "dev-dependencies":
                            sev, title = "info", title + " (dev-dependency)"
                        add(fid, sev, threat, title,
                            "%s:%d  [%s] %s" % (_rel(root, p), _dep_line(p, sec, dep), sec, dep))
        elif name == "package.json":
            try:
                with open(p, encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                continue
            for sec in ("dependencies", "devDependencies"):
                for dep in (data.get(sec) or {}):
                    if dep in NPM:
                        fid, sev, threat, title = NPM[dep]
                        add(fid, "info" if sec == "devDependencies" else sev, threat, title,
                            "%s:%d  %s %s" % (_rel(root, p), _find_line(p, '"%s"' % dep), sec, dep))
        elif name.endswith((".rs", ".ts", ".js")) and os.path.getsize(p) < 2_000_000:
            files += 1
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if line.lstrip().startswith(("//", "*", "#")):
                            continue
                        for rx, fid, sev, threat, title in CODE_PATTERNS:
                            if rx.search(line):
                                add(fid, sev, threat, title, "%s:%d  %s" % (_rel(root, p), i, line.strip()[:120]),
                                    why=WHY.get(fid, "Instruction introspection is how programs check signature "
                                                     "precompiles; review what is inspected."),
                                    mig=MIGRATION.get(fid, []),
                                    conf="medium" if fid != "SRC-INTROSPECTION" else "low")
            except OSError:
                continue
    out = _winternitz(root, locks) + list(hits.values())
    return out, {"files_scanned": files, "cargo_locks": len(locks)}


GITHUB_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$")


def clone_github(url):
    """Shallow-clone a public GitHub repo into a temp dir (no hooks, no submodules, nothing executed)."""
    if not GITHUB_URL.match(url):
        raise ValueError("only https://github.com/<owner>/<repo> URLs are supported")
    d = tempfile.mkdtemp(prefix="qready-src-")
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1", "--quiet",
                    "--no-recurse-submodules", url.rstrip("/"), d], check=True, env=env, timeout=180)
    return d
