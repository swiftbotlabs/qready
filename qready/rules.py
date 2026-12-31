"""Turn bytecode facts into findings: what breaks, why, how sure we are, and the migration path."""
from dataclasses import dataclass, field

from .util import parse_pubkey

# Threat classes
CLASSICAL = "classical (EF: treat as insecure now)"   # BN254: the Ethereum Foundation (2026-12-06) said it should now be treated as insecure, including against classical, non-quantum attackers
QUANTUM = "quantum, future"      # Shor's algorithm breaks elliptic-curve and RSA cryptography
FORGERY = "classical (EF: treat as insecure now) (forgery)"

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}

LINKS = {
    "bn254_examples": ("Solana Foundation: BN254 to BLS12-381 migration examples",
                       "https://github.com/solana-foundation/program-examples/tree/main/cryptography/bn254-to-bls12-381"),
    "anza_pq_path": ("Anza: Solana's post-quantum path (PQ Key Registry, Falcon-512, March 2027 target)",
                     "https://www.anza.xyz/blog/solanas-post-quantum-path-in-the-ai-era"),
    "anza_adversary": ("Anza: securing Solana against a powerful quantum adversary",
                       "https://www.anza.xyz/blog/securing-solana-against-a-powerful-quantum-adversary"),
    "simd_keccak": ("SIMD-0579: Keccak-p1600 syscall (cheaper hash-based signatures)",
                    "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0579-keccak-p1600-syscall.md"),
    "simd_bls": ("SIMD-0388: BLS12-381 syscalls (active on mainnet)",
                 "https://github.com/solana-foundation/solana-improvement-documents/blob/main/proposals/0388-bls12-381-syscalls.md"),
}

PRECOMPILES = {
    "Ed25519SigVerify111111111111111111111111111": ("Ed25519", "the Ed25519 signature-verify precompile"),
    "KeccakSecp256k11111111111111111111111111111": ("secp256k1", "the secp256k1 (Ethereum-style) signature precompile"),
    "Secp256r1SigVerify1111111111111111111111111": ("secp256r1", "the secp256r1 / P-256 (passkey) signature precompile"),
}

# Well-known program ids used as anchors to recognise a program-id lookup table (an allow-list) in read-only
# data. A precompile id sitting in a LARGE table of these is a data entry, not a signature check. The threshold
# is deliberately high so it catches only a clear lookup table (Polaris: 10 known neighbors per id) and never a real verifier
# that merely has a few ids nearby (atomiq: 4 known neighbors, a real Ed25519 check). Counts known ids at 32-byte-
# aligned offsets within a +/-40-slot window (not necessarily a single contiguous run).
_KNOWN_IDS = [parse_pubkey(x) for x in (
    "11111111111111111111111111111111", "ComputeBudget111111111111111111111111111111",
    "AddressLookupTab1e1111111111111111111111111", "BPFLoaderUpgradeab1e11111111111111111111111",
    "Stake11111111111111111111111111111111111111", "Vote111111111111111111111111111111111111111",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo",
    "Ed25519SigVerify111111111111111111111111111", "KeccakSecp256k11111111111111111111111111111",
    "Secp256r1SigVerify1111111111111111111111111", "Sysvar1nstructions1111111111111111111111111",
)]
_KNOWN_SET = set(bytes(k) for k in _KNOWN_IDS)
_IDTABLE_MIN = 8   # how many known ids, 32-byte-aligned near the entry, mark a lookup table

def _in_large_id_table(raw, off, self_key):
    n = 0
    for k in range(-40, 41):
        o = off + k * 32
        if k != 0 and 0 <= o <= len(raw) - 32 and raw[o:o + 32] != self_key and raw[o:o + 32] in _KNOWN_SET:
            n += 1
    return n >= _IDTABLE_MIN
INSTRUCTIONS_SYSVAR = "Sysvar1nstructions1111111111111111111111111"

CURVE_IDS = {0: "Curve25519 Edwards", 1: "Curve25519 Ristretto", 4: "BLS12-381", 0x84: "BLS12-381",
             5: "BLS12-381 G1", 0x85: "BLS12-381 G1", 6: "BLS12-381 G2", 0x86: "BLS12-381 G2",
             7: "secp256r1", 0x87: "secp256r1"}
BN128_OPS = {0: "G1 add", 1: "G1 sub", 2: "G1 mul", 3: "pairing", 4: "G2 add", 5: "G2 sub", 6: "G2 mul"}
BN128_COMPRESSION = {0: "G1 compress", 1: "G1 decompress", 2: "G2 compress", 3: "G2 decompress"}


@dataclass
class Finding:
    id: str
    severity: str
    threat: str
    title: str
    evidence: list
    why: str
    migration: list            # list of (text, url or None)
    confidence: str = "high"   # how sure the bytecode evidence is
    category: str = "bytecode"
    source: str = ""           # where this finding's evidence came from, and when it was read (provenance)
    # Runtime usage is a separate axis from the dependency: a static read cannot show whether or when the code
    # runs, so the default stays this exact sentence. The wording is neutral because a plain scan reads either
    # deployed bytecode or a source tree. Only a live-traffic census or replay could populate it; a plain scan has
    # none. NEVER infer runtime from static reachability.
    runtime: str = ("Not observed by this scan (a static read does not show whether or when the code runs).")
    # Where a developer changes it (bytecode call sites, and source lines when a source tree is given) and a short
    # list of what to weigh for the post-quantum move. Both are filled after the analysis (see consider() and
    # locate.py); empty means nothing applies.
    where: dict = field(default_factory=dict)
    consider: list = field(default_factory=list)

    def to_dict(self):
        # Serialise each finding as the three-way split, always in this order: the cryptographic dependency the
        # code contains, whether it was observed to run, and the security risk that follows.
        return {
            "id": self.id,
            "severity": self.severity,
            "threat": self.threat,
            "title": self.title,
            "confidence": self.confidence,
            "category": self.category,
            "source": self.source,
            "dependency": {"what": self.title, "evidence": self.evidence},
            "runtime_usage": self.runtime,
            "security_risk": {
                "why": self.why,
                "exploitability": "not assessed",
                "migration": [{"text": t, "url": u} for t, u in self.migration],
            },
            # after the three-way split: where a developer changes it, and what to weigh for the migration
            "where_to_change": self.where,
            "consider": self.consider,
        }


REACH_PHRASE = {
    "direct": "reached from the program's entrypoint (a path of direct calls exists)",
    "indirect": "reached only through an indirect call (function pointer); not proven either way",
    "not reached": "NOT reached from the entrypoint (the call site is linked in but no path leads to it)",
    "unknown": "reachability could not be computed for this program",
}


def _sites(calls, limit=4, reach=None):
    out = []
    for c in calls[:limit]:
        line = "%s call at file offset 0x%x (%s)" % (c.name, c.offset, c.how)
        if reach and c.offset in reach:
            st = reach[c.offset]
            line += " — %s" % REACH_PHRASE.get(st.status, st.status)
            if st.status in ("direct", "indirect") and not st.ungated and st.gates:
                line += ("; every path passes %d fixed-value comparison(s), which this scan does not identify"
                         % len(st.gates))
            if st.id_check:
                line += "; the program checks its own id on the way, which is not specific to this call"
        out.append(line)
    if len(calls) > limit:
        out.append("... %d more call sites" % (len(calls) - limit))
    return out


def analyse_bytecode(prog, reach=None):
    f = []
    calls = lambda n: prog.calls_to(n)
    imported_only = lambda n: n in prog.imports and not calls(n)

    # --- BN254 (classical: EF said treat as insecure now, 2026-12-06) ---
    bn_ops = calls("sol_alt_bn128_group_op")
    bn_comp = calls("sol_alt_bn128_compression")
    if bn_ops or bn_comp or imported_only("sol_alt_bn128_group_op") or imported_only("sol_alt_bn128_compression"):
        ops = sorted({BN128_OPS.get(c.r1_imm, "op %s" % c.r1_imm) for c in bn_ops if c.r1_imm is not None})
        comp = sorted({BN128_COMPRESSION.get(c.r1_imm, "mode %s" % c.r1_imm) for c in bn_comp if c.r1_imm is not None})
        groth = "pairing" in ops
        ev = _sites(bn_ops + bn_comp, reach=reach)
        if ops:
            ev.append("BN254 operations resolved from the call arguments: " + ", ".join(ops))
        if comp:
            ev.append("point compression modes: " + ", ".join(comp))
        f.append(Finding(
            "QR-BN254", "high", CLASSICAL,
            "Uses the BN254 (alt_bn128) curve" + (", including pairings (a Groth16-style proof verifier)" if groth else ""),
            ev,
            "BN254 is the curve behind most Groth16 zero-knowledge verifiers on Solana. On 2026-12-06 the Ethereum "
            "Foundation wrote that BN254 'should now be treated as insecure, including against classical, non-quantum "
            "attackers' (blog.ethereum.org/2026/12/06/bn254-security-warning). We found no specific attack described in "
            "the post. Our reading: if BN254 were broken, a forged proof could pass whatever this verifier protects, and "
            "BN254 is in any case broken by a quantum computer. qready reports whether the call site is reachable from "
            "the entrypoint (see the evidence).",
            [("Move the verifier and circuit to BLS12-381 (new trusted setup; proofs grow from 256 to 384 bytes). "
              "This is the near-term CLASSICAL fix the EF's warning calls for — and only that: BLS12-381 is still "
              "broken by a large quantum computer.", None),
             ("For post-quantum security no pairing curve helps: BN254 and BLS12-381 alike fall to Shor. A quantum-safe "
              "verifier needs a hash-based proof system (for example a STARK), whose security rests on the hash and not "
              "on an elliptic curve. Plan BLS12-381 now for the classical risk and the hash-based move for the quantum one.", None),
             LINKS["bn254_examples"], LINKS["anza_pq_path"], LINKS["simd_bls"]]))

    pos = calls("sol_poseidon")
    if pos or imported_only("sol_poseidon"):
        params = sorted({c.r1_imm for c in pos if c.r1_imm is not None})
        ev = _sites(pos)
        if params:
            ev.append("Poseidon parameter set(s): " + ", ".join("0 = BN254 x^5" if p == 0 else str(p) for p in params))
        f.append(Finding(
            "QR-POSEIDON-BN254", "medium", CLASSICAL,
            "Hashes with Poseidon over the BN254 field",
            ev,
            "The Poseidon hash itself is not what was broken, but Solana's sol_poseidon only supports the BN254 field. "
            "Values it produces (Merkle roots, commitments) only fit BN254 circuits, so they must be recomputed when "
            "the proofs move to BLS12-381.",
            [("If the hash feeds a ZK proof: hash inside the new BLS12-381 circuit and recompute stored roots — but "
              "BLS12-381 is only the classical fix (see the BN254 finding); a post-quantum verifier would be hash-based "
              "(for example a STARK). If it is used on-chain with no proof: switch to SHA-256 or Keccak (about 117 CU "
              "for two inputs), which are already hash-based and post-quantum.", None),
             LINKS["bn254_examples"], LINKS["anza_pq_path"]]))

    # --- programs that verify signatures themselves (quantum) ---
    has_ix_sysvar = prog.contains_key(parse_pubkey(INSTRUCTIONS_SYSVAR))
    sibling = calls("sol_get_processed_sibling_instruction")
    for pid, (scheme, label) in PRECOMPILES.items():
        key = parse_pubkey(pid)
        where = prog.contains_key(key)
        if not where:
            continue
        if where.startswith("raw bytes at file offset") and _in_large_id_table(prog.raw, int(where.rsplit("0x", 1)[1], 16), key):
            # the id is one entry of a large program-id lookup table (an allow-list), not a signature check.
            f.append(Finding(
                "QR-IDLIST-" + scheme.upper(), "info", QUANTUM,
                "The %s precompile id is present, but inside a program-id allow-list table, not as a signature check" % scheme,
                ["%s program id %s found as %s, among a run of other well-known program ids" % (scheme, pid, where)],
                "Finding a precompile's program id in a lookup table of program ids is not evidence that this program "
                "verifies a signature with it, so qready does not count it as a confirmed signature dependency. But a "
                "static read cannot rule the use out either: a program with a long allow-list could ALSO verify a "
                "signature with this precompile. Treat this as LISTED, USE NOT CONFIRMED \u2014 not as clean. Confirm in "
                "the code. (Found via the Polaris case, where three precompile ids sat in a 24-entry allow-list.)",
                [("If this program does verify %s signatures, tell us and we will correct the page." % scheme, None)],
                confidence="low"))
            continue
        ev = ["%s program id %s found as %s" % (scheme, pid, where)]
        if has_ix_sysvar:
            ev.append("Instructions sysvar id found as %s (instruction introspection)" % has_ix_sysvar)
        f.append(Finding(
            "QR-PRECOMPILE-" + scheme.upper(), "high", QUANTUM,
            "Verifies %s signatures itself through %s" % (scheme, label),
            ev,
            "This program reads the transaction's instructions to accept a signature checked by %s. Solana's own "
            "post-quantum upgrade covers wallets and validators; Anza names the exception: 'programs that check "
            "signatures themselves, such as bridges, which will need their own upgrade path'. A quantum computer that recovers the "
            "signer's private key from its public key could produce signatures this program accepts." % label,
            [("Plan a second, post-quantum signature check this program can switch to: Falcon-512 verification on "
              "Solana (Anza prototype), or a hash-based scheme (Winternitz 0.2+, cheaper with the Keccak-p1600 "
              "syscall). Keep the signer set's key rotation upgradeable.", None),
             LINKS["anza_pq_path"], LINKS["simd_keccak"]],
            confidence="high" if has_ix_sysvar else "medium"))

    if has_ix_sysvar and not any(x.id.startswith("QR-PRECOMPILE") for x in f):
        ev = ["Instructions sysvar id found as %s" % has_ix_sysvar] + _sites(sibling)
        f.append(Finding(
            "QR-INTROSPECTION", "info", QUANTUM,
            "Reads other instructions in the transaction (instruction introspection)",
            ev,
            "Introspection is how Solana programs usually check a signature-verify precompile or a native proof "
            "program in the same transaction. No precompile id was found in the bytecode, so this may be harmless "
            "(for example flash-loan or CPI guards). Review what it checks.",
            [("Review which instructions are inspected; if a signature or proof program is checked, list its scheme "
              "in your migration plan.", None)],
            confidence="low"))

    # --- other breakable curves (quantum) ---
    k1 = calls("sol_secp256k1_recover")
    if k1 or imported_only("sol_secp256k1_recover"):
        f.append(Finding(
            "QR-SECP256K1-RECOVER", "high", QUANTUM,
            "Recovers secp256k1 (Ethereum-style) signers with sol_secp256k1_recover",
            _sites(k1, reach=reach) or ["sol_secp256k1_recover is imported"],
            "ECDSA over secp256k1 is broken by Shor's algorithm. Programs use this to verify signatures from "
            "Ethereum keys, bridge guardians or oracles. The evidence line says whether this call site is reachable "
            "from the program's entrypoint.",
            [("The signer set must move to a post-quantum scheme off-chain as well; on Solana, verify Falcon-512 or a "
              "hash-based signature instead. Coordinate with the bridge or oracle that signs these messages.", None),
             LINKS["anza_pq_path"]],
            confidence="high" if k1 else "medium"))

    curve_calls = [c for n in ("sol_curve_group_op", "sol_curve_multiscalar_mul", "sol_curve_validate_point",
                               "sol_curve_pairing_map", "sol_curve_decompress") for c in calls(n)]
    curve_imported = [n for n in ("sol_curve_group_op", "sol_curve_multiscalar_mul", "sol_curve_validate_point",
                                  "sol_curve_pairing_map", "sol_curve_decompress") if imported_only(n)]
    check_only = (curve_calls and not curve_imported
                  and all(c.name == "sol_curve_validate_point" and c.r1_imm in CURVE_IDS
                          and "Curve25519" in CURVE_IDS[c.r1_imm] for c in curve_calls))
    if check_only:
        f.append(Finding(
            "QR-CURVE-CHECK", "info", "not affected",
            "Only validates Curve25519 points (no curve arithmetic)",
            _sites(curve_calls, reach=reach) + ["curves resolved from the call arguments: " +
                                   ", ".join(sorted({CURVE_IDS[c.r1_imm] for c in curve_calls}))],
            "sol_curve_validate_point only tells whether 32 bytes are a valid curve point, which programs often use "
            "to tell a wallet key from a program-derived address. No signature, secret or proof rests on this call, "
            "so a quantum computer gains nothing from it.",
            [], confidence="high"))
    elif curve_calls or curve_imported:
        named = sorted({CURVE_IDS.get(c.r1_imm, "curve id %s" % c.r1_imm) for c in curve_calls
                        if c.r1_imm is not None})
        unresolved = sum(1 for c in curve_calls if c.r1_imm is None)
        ev = _sites(curve_calls, reach=reach) + ["%s imported" % n for n in curve_imported]
        if named:
            ev.append("curves resolved from the call arguments: " + ", ".join(named))
        if unresolved:
            ev.append("%d call site(s) where the curve id could not be resolved statically" % unresolved)
        ristretto = any("Curve25519" in n for n in named)
        bls = any("BLS" in n for n in named)
        why = ("Elliptic-curve group operations rest on the discrete-log problem, which Shor's algorithm solves. "
               "Whatever these operations protect fails against a large quantum computer.")
        if ristretto:
            why += (" On Curve25519/Ristretto this is typically ElGamal encryption or Pedersen commitments with "
                    "sigma or range proofs (for example confidential balances): ciphertexts stored on-chain today "
                    "could be decrypted later ('harvest now, decrypt later'), and proofs could be forged.")
        if bls:
            why += (" BLS12-381 is the recommended classical replacement for BN254, but it is not post-quantum.")
        f.append(Finding(
            "QR-CURVE-OPS", "medium", QUANTUM,
            "Elliptic-curve arithmetic on " + (", ".join(named) if named else "a curve that could not be resolved"),
            ev, why,
            [("Solana has no post-quantum replacement for these syscalls yet. Keep long-lived secrets out of on-chain "
              "ciphertexts, keep the program upgradeable, and track the network's post-quantum roadmap.", None),
             LINKS["anza_adversary"]],
            confidence="high" if named else "medium"))

    # --- private state kept off-chain (added after the Helius "Privacy on Solana" session, 2026-12-15) ---
    # A proof verifier (BN254 pairing) or Ristretto arithmetic usually means private balances or notes: the wallet fetches
    # the encrypted state (often from an RPC provider) and decrypts it locally, so the scheme that encrypts it never
    # appears in this bytecode.
    pairing = any(c.r1_imm == 3 for c in bn_ops)
    ristretto_ops = [c for n in ("sol_curve_group_op", "sol_curve_multiscalar_mul") for c in calls(n)
                     if c.r1_imm in CURVE_IDS and "Ristretto" in CURVE_IDS[c.r1_imm]]
    if pairing or ristretto_ops:
        f.append(Finding(
            "QR-PRIVATE-STATE", "info", QUANTUM,
            "Looks like a privacy or proof system: part of its cryptography runs off-chain",
            (["BN254 pairing (a proof verifier) found"] if pairing else []) +
            (["Ristretto arithmetic (ElGamal-style encrypted amounts) found"] if ristretto_ops else []),
            "Private balances and notes are usually encrypted by the wallet and stored or served as ciphertext; the "
            "wallet fetches that state and decrypts it locally. The scheme that encrypts it, and any key exchange "
            "with an RPC provider, is not in this bytecode, so qready cannot rate it. A quantum computer that later "
            "breaks that scheme reads every stored ciphertext.",
            [("Ask the team which scheme encrypts the private state and the keys that open it, and whether a "
              "post-quantum key exchange (ML-KEM) is planned. Rate the on-chain verifier and the off-chain encryption "
              "separately.", None),
             LINKS["anza_adversary"]],
            confidence="medium"))

    me = calls("sol_big_mod_exp")
    if me or imported_only("sol_big_mod_exp"):
        f.append(Finding(
            "QR-MODEXP", "low", QUANTUM,
            "Big-integer modular exponentiation (often RSA signature checks)",
            _sites(me) or ["sol_big_mod_exp is imported"],
            "sol_big_mod_exp is mostly used to verify RSA signatures (for example JWT or DKIM checks). RSA is broken "
            "by Shor's algorithm. The bytecode cannot tell what the exponentiation is for.",
            [("If it verifies RSA: plan a post-quantum or hash-based alternative with the party that signs.", None)],
            confidence="low"))

    # --- good news ---
    hashes = sorted({c.name for c in prog.calls if c.name in ("sol_sha256", "sol_keccak256", "sol_blake3",
                                                                "sol_sha512")} |
                    {n for n in prog.imports if n in ("sol_sha256", "sol_keccak256", "sol_blake3", "sol_sha512")})
    if calls("sol_keccak_p1600"):
        f.append(Finding("QR-KECCAK-P1600", "ok", "not affected", "Uses the Keccak-p1600 permutation syscall",
                         _sites(calls("sol_keccak_p1600")),
                         "The building block for cheap hash-based (post-quantum) signatures on Solana.",
                         [LINKS["simd_keccak"]]))
    if hashes:
        f.append(Finding("QR-HASHES", "ok", "not affected", "Hash syscalls: " + ", ".join(hashes),
                         ["%s used" % h for h in hashes],
                         "Hash functions keep about half their security bits against Grover's algorithm; "
                         "256-bit hashes are not a migration item.", []))
    return f


def analyse_authority(dep):
    if dep is None:
        return []
    if dep.authority is None:
        return [Finding(
            "QR-IMMUTABLE", "info", QUANTUM, "Program is immutable (no upgrade authority)",
            ["loader: %s" % dep.loader, "upgrade authority: none"],
            "No key can replace this program, so there is no upgrade-key risk. It also means any cryptography "
            "listed above cannot be fixed in place: the fix is a new program and a migration of users and state.",
            [("If a finding above applies, plan the replacement program and the state migration now.", None)],
            category="authority")]
    if dep.authority_kind == "ed25519 key":
        return [Finding(
            "QR-UPGRADE-KEY", "medium", QUANTUM, "Upgrade authority is a single Ed25519 key",
            ["upgrade authority: %s (on the Ed25519 curve, so a normal keypair)" % dep.authority,
             "loader: %s" % dep.loader],
            "Whoever controls this one key can replace the program's code. Its public key is on-chain, so once a "
            "quantum computer can derive Ed25519 private keys, this key is the program's single point of failure.",
            [("Move the authority to a multisig, and register a post-quantum backup key for it when Solana's PQ Key "
              "Registry goes live (target 2027-03-31). Make the program immutable once no more upgrades are "
              "planned.", None),
             LINKS["anza_pq_path"]],
            category="authority")]
    if dep.authority_owner == "11111111111111111111111111111111":
        owner = " (a system-owned address, as multisig vaults usually are)"
    elif dep.authority_owner:
        owner = " (account owned by %s)" % dep.authority_owner
    else:
        owner = " (no account stored at this address: a signing-only PDA)"
    return [Finding(
        "QR-UPGRADE-PDA", "info", QUANTUM, "Upgrade authority is a program-derived address (multisig or governance)",
        ["upgrade authority: %s%s, not on the Ed25519 curve" % (dep.authority, owner)],
        "A program controls upgrades, which is better than a single key. The members who approve upgrades still "
        "sign with Ed25519 keys, so the governing program's own post-quantum plan matters.",
        [("Check the multisig or governance program's post-quantum plan (post-quantum voting, backup keys for "
          "members).", None), LINKS["anza_pq_path"]],
        category="authority")]


def not_confirmed(findings, kind, meta, dep=None):
    """What this scan did NOT verify — honest limits, tied to what the report actually found.

    Added after the STVN Birdeye live-build session (2026-12-23): a report you can check line by line
    says plainly what it cannot confirm, so a reader never mistakes a dependency for proof of live use.
    """
    out = []
    ids = {f.id for f in findings}
    crypto = [f for f in findings
              if f.category == "bytecode" and f.threat != "not affected" and f.severity != "ok"]
    reach = meta.get("reachability") or {}
    if crypto:
        out.append("Live use. A call site in the bytecode is a dependency, not proof that mainnet transactions "
                   "reach it. Whether real traffic exercises it needs transaction replay, which this scan does not do.")
    if any(st in ("direct", "indirect") for st in reach.values()):
        out.append("Reachability is a call-graph result. \"Reached from the entrypoint\" means a path exists in the "
                   "code, not that mainnet transactions take that path.")
    if "QR-UPGRADE-PDA" in ids:
        owner = (dep.authority_owner if dep else None) or "a program"
        out.append("Who controls upgrades. The upgrade authority is a program-derived address owned by %s; qready "
                   "does not identify the people or keys that approve upgrades through it." % owner)
    if any("could not be resolved" in e for f in findings for e in f.evidence):
        out.append("Unresolved ids. Some curve or operation ids could not be read statically; those call sites are "
                   "reported without the specific curve or operation.")
    if kind == "source":
        out.append("Deployed match. This is a source-tree scan; qready did not check that any program deployed "
                   "on-chain is built from this source.")
    if kind == "file":
        out.append("File provenance. A local .so file was scanned; qready did not verify it is the program "
                   "deployed on-chain.")
    if crypto or "QR-PRIVATE-STATE" in ids:
        out.append("Off-chain cryptography. Anything a program does off-chain (encryption, key exchange, the signer "
                   "set's own keys) is not in this bytecode and is not rated here.")
    return out


def verdict(findings):
    worst = min((SEVERITY_ORDER[x.severity] for x in findings), default=5)
    classical = [x for x in findings if x.threat in (CLASSICAL, FORGERY) and x.severity in ("critical", "high", "medium")]
    quantum = [x for x in findings if x.threat == QUANTUM and x.severity in ("critical", "high", "medium")]
    code_quantum = [x for x in quantum if x.category != "authority"]
    if classical:
        label = "TREAT AS INSECURE (BN254)"
        text = ("Our reading: BN254 should be treated as insecure now, before any quantum computer "
                "(Ethereum Foundation, 2026-12-06).")
    elif code_quantum:
        label = "QUANTUM-EXPOSED"
        text = ("Its code relies on elliptic-curve cryptography a quantum computer would break; "
                "it needs its own migration plan.")
    elif quantum:
        label = "NEEDS A PLAN"
        text = "No breakable cryptography found in the code, but a quantum-breakable key controls upgrades."
    else:
        label = "LOW EXPOSURE"
        if any(x.id.startswith("QR-IDLIST") for x in findings):
            text = ("No confirmed quantum-breakable cryptography in the bytecode, but a signature-precompile id is "
                    "present inside a program-id allow-list \u2014 listed, use not confirmed (see the finding below).")
        else:
            text = "No quantum-breakable cryptography found in the bytecode."
    return {"label": label, "text": text, "worst": worst,
            "counts": {s: sum(1 for x in findings if x.severity == s) for s in SEVERITY_ORDER}}


# ---------------------------------------------------------------- what to consider for the migration
# Short, developer-facing notes per finding: what changes, in what order, and what breaks if you forget it. Facts
# only; sizes are the published parameter sizes (Falcon-512: 666-byte padded signature, 897-byte public key).
_SIG_SIZE = ("Plan for size: a Falcon-512 signature is 666 bytes and its public key 897 bytes, against 65 and 64 "
             "for secp256k1 (64 and 32 for Ed25519). One signature with its key is already over the old 1,232-byte "
             "transaction limit; a version 1 transaction holds 4,096 bytes, so two fit and a larger signer set needs "
             "several transactions or a buffer account (post the signatures first, verify after). Signer-set accounts "
             "grow too.")
CONSIDER = {
    "QR-SECP256K1-RECOVER": [
        "Start with the signers, not the call: list whose secp256k1 keys this check accepts (guardians, a verifier "
        "set, oracle nodes, an Ethereum key). Those signers need post-quantum keys first; the on-chain check follows.",
        "Add a second verification path instead of editing this one in place: a post-quantum scheme (Falcon-512, as in "
        "Anza's prototype, or a hash-based signature, which the Keccak-p1600 syscall proposed in SIMD-0579 makes "
        "cheaper), chosen by a version byte in the signed message, so old and new signatures both verify during the "
        "switch.",
        _SIG_SIZE],
    "QR-PRECOMPILE": [
        "What changes is the instruction-introspection check shown below, which requires a signature-precompile "
        "instruction (%s) earlier in the transaction, and whoever produces those signatures (your backend, a relayer, "
        "an outside signer set or the user's wallet).",
        "Solana's planned upgrade covers wallets and validators; Anza names programs that check signatures "
        "themselves as needing their own path. Solana has no post-quantum signature precompile yet, so plan an "
        "in-program verifier or a future syscall, behind a version flag so both schemes verify during the switch.",
        _SIG_SIZE],
    "QR-BN254": [
        "Two moves, in this order: BLS12-381 now for the classical warning (its syscalls are live, SIMD-0388; it needs "
        "a new trusted setup, and proofs grow from 256 to 384 bytes), then a hash-based proof system (for example a "
        "STARK) for the quantum threat. BLS12-381 alone is not post-quantum.",
        "Everything tied to the old setup moves with it: the verifying key in the program, the prover in your client "
        "or SDK, and any state that earlier proofs vouched for.",
        "Keep the verifier upgradeable and choose between a window where both proof types verify and a hard cut-over "
        "slot; write the choice down before changing the code."],
    "QR-POSEIDON-BN254": [
        "Values already stored with this hash (Merkle roots, commitments, nullifiers) only fit BN254 circuits: moving "
        "the proofs means recomputing them, or starting a new tree and migrating balances into it.",
        "Off-chain code that computes the same hash (SDK, indexer, prover) has to change in the same release."],
    "QR-CURVE-OPS": [
        "First name what the curve arithmetic protects: an in-program signature or VRF proof, encrypted amounts "
        "(ElGamal), or commitments. That answer decides the fix.",
        "Encrypted data stored on-chain today under this curve can be read once the curve falls ('harvest now, "
        "decrypt later'), so keep long-lived secrets out of it. Signatures and VRF proofs need a post-quantum "
        "replacement; keep the program upgradeable until there is one.",
        "Solana has no post-quantum replacement for these curve syscalls yet; follow Anza's roadmap (link above) "
        "before building one yourself."],
    "QR-MODEXP": [
        "Confirm what the exponentiation verifies (RSA for JWT or DKIM checks is common). If it is RSA, the party that "
        "signs needs a post-quantum or hash-based scheme first; then this check changes."],
    "QR-PRIVATE-STATE": [
        "Ask (or check) which scheme encrypts the private state off-chain and how wallets get the keys; if it is an "
        "elliptic-curve key exchange (ECDH, X25519), plan ML-KEM for it. Rate it separately from the on-chain "
        "verifier."],
    "QR-UPGRADE-KEY": [
        "This one needs no code change: move the upgrade authority to a multisig (for example Squads) now, which "
        "removes the single-key risk today.",
        "When Solana's post-quantum key registry goes live (Anza's target is 2027-03-31), register backup keys for "
        "the multisig members.",
        "If no more upgrades are planned, making the program immutable removes the key, but then every code finding "
        "above can only be fixed by deploying a new program."],
    "QR-UPGRADE-PDA": [
        "Ask the team behind the multisig or governance program what its plan is for its members' Ed25519 keys; "
        "your upgrades are only as safe as theirs."],
    "QR-IDLIST": [
        "Check in the code whether a signature is ever verified with this precompile; if not, nothing changes."],
}
SOURCE_TO_RULE = {"SRC-SECP256K1": "QR-SECP256K1-RECOVER", "SRC-BN254": "QR-BN254", "SRC-POSEIDON": "QR-POSEIDON-BN254",
                  "SRC-CURVE": "QR-CURVE-OPS", "SRC-RSA": "QR-MODEXP", "SRC-PRECOMPILE": "QR-PRECOMPILE",
                  "SRC-P256": "QR-PRECOMPILE"}


def consider(findings, dep=None):
    """Fill Finding.consider for every finding that needs action."""
    immutable = any(x.id == "QR-IMMUTABLE" for x in findings)
    for x in findings:
        if x.severity == "ok" or x.threat == "not affected":
            continue
        key = SOURCE_TO_RULE.get(x.id, x.id)
        if key.startswith("QR-PRECOMPILE"):
            scheme = x.id.split("-", 2)[-1] if x.id.startswith("QR-PRECOMPILE-") else "signature"
            name = {"ED25519": "Ed25519", "SECP256K1": "secp256k1", "SECP256R1": "secp256r1"}.get(scheme, "signature")
            notes = [CONSIDER["QR-PRECOMPILE"][0] % name] + \
                CONSIDER["QR-PRECOMPILE"][1:]
        elif key.startswith("QR-IDLIST"):
            notes = list(CONSIDER["QR-IDLIST"])
        else:
            notes = list(CONSIDER.get(key, []))
        if immutable and x.category in ("bytecode", "source") and notes:
            notes.append("This program is immutable: the change ships as a new program, with users and state moved "
                         "to it.")
        x.consider = notes
    return findings
