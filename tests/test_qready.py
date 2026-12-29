import json
import os
import random
import tempfile
import unittest

from qready.chain import Deployed
from qready.elf import parse, ElfError
from qready.report import markdown, sarif, text
from qready.rules import analyse_bytecode, analyse_authority, verdict
from qready.scan import scan_elf_bytes, scan_dir
from qready.util import b58decode, b58encode, murmur3_32, is_on_curve, parse_pubkey

from tests.elfbuild import build, ins, mov_r1, lddw_key, static_call, EXIT

ED25519_PRECOMPILE = b58decode("Ed25519SigVerify111111111111111111111111111")
IX_SYSVAR = b58decode("Sysvar1nstructions1111111111111111111111111")
NOP = ins(0xB7, dst=3, imm=7)  # mov r3, 7


def ids(findings):
    return {f.id for f in findings}


class UtilTests(unittest.TestCase):
    def test_murmur_matches_simd_0178_example(self):
        # SIMD-0178: abort is encoded as "85 00 00 00 11 1a fc b6"
        self.assertEqual(murmur3_32(b"abort"), 0xB6FC1A11)

    def test_base58_roundtrip_and_validation(self):
        pid = "worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth"
        self.assertEqual(b58encode(b58decode(pid)), pid)
        self.assertEqual(len(parse_pubkey(pid)), 32)
        for bad in ["", "abc", "0OIl" * 10, "x" * 60]:
            with self.assertRaises(ValueError):
                parse_pubkey(bad)

    def test_on_curve(self):
        base_point = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
        self.assertTrue(is_on_curve(base_point))
        rnd = random.Random(7)
        hits = sum(is_on_curve(bytes(rnd.getrandbits(8) for _ in range(32))) for _ in range(400))
        self.assertTrue(140 < hits < 260, hits)  # about half of all 32-byte strings decode to a point


class ElfTests(unittest.TestCase):
    def test_rejects_non_elf(self):
        with self.assertRaises(ElfError):
            parse(b"not an elf at all" * 10)

    def test_dynamic_bn254_pairing_positive_control(self):
        text = NOP + mov_r1(3) + b"\0" * 8 + EXIT
        elf = build(text, dyn_calls=[(16, "sol_alt_bn128_group_op")])
        prog = parse(elf)
        self.assertIn("sol_alt_bn128_group_op", prog.imports)
        self.assertEqual(prog.calls[0].r1_imm, 3)
        f = analyse_bytecode(prog)
        self.assertIn("QR-BN254", ids(f))
        self.assertIn("pairing", next(x for x in f if x.id == "QR-BN254").title)
        self.assertEqual(verdict(f)["label"], "TREAT AS INSECURE (BN254)")

    def test_bn254_advice_names_the_post_quantum_route(self):
        # BLS12-381 is a pairing curve too — Shor breaks it. A quantum-readiness tool must not present it as THE cure:
        # the BN254 advice has to name the post-quantum route (a hash-based proof system / STARK) alongside the
        # classical BLS12-381 fix. (Caught in review of the STVN demo, Dec 2026.)
        text = NOP + mov_r1(3) + b"\0" * 8 + EXIT
        prog = parse(build(text, dyn_calls=[(16, "sol_alt_bn128_group_op")]))
        bn = next(x for x in analyse_bytecode(prog) if x.id == "QR-BN254")
        adv = " ".join(t for t, _ in bn.migration)
        self.assertIn("BLS12-381", adv)                       # the classical fix is still named
        self.assertIn("STARK", adv)                           # and the post-quantum route
        self.assertIn("post-quantum", adv.lower())
        self.assertIn("hash-based", adv.lower())

    def test_no_finding_offers_bls12_381_as_the_quantum_cure(self):
        # Invariant across the advice: wherever BLS12-381 is recommended (BN254, Poseidon), the same advice must also
        # name a post-quantum route, so no reader takes a pairing-curve migration as the fix for quantum risk.
        text = NOP + mov_r1(3) + b"\0" * 8 + EXIT
        PQ = ("post-quantum", "hash-based", "stark", "falcon", "keccak", "sha-256")
        for dyn in (["sol_alt_bn128_group_op"], ["sol_poseidon"]):
            prog = parse(build(text, dyn_calls=[(16, d) for d in dyn]))
            for fi in analyse_bytecode(prog):
                adv = " ".join(t for t, _ in fi.migration).lower()
                if "bls12-381" in adv:
                    self.assertTrue(any(p in adv for p in PQ),
                                    "%s recommends BLS12-381 with no post-quantum route: %r" % (fi.id, adv))

    def test_static_syscall_v3_secp256k1(self):
        elf = build(NOP + static_call("sol_secp256k1_recover") + EXIT, e_flags=3)
        prog = parse(elf)
        self.assertEqual(prog.sbpf_version, "v3")
        self.assertEqual([c.how for c in prog.calls], ["static hash"])
        f = analyse_bytecode(prog)
        self.assertIn("QR-SECP256K1-RECOVER", ids(f))
        self.assertEqual(verdict(f)["label"], "QUANTUM-EXPOSED")

    def test_precompile_ids_as_code_constants(self):
        elf = build(lddw_key(ED25519_PRECOMPILE) + EXIT, rodata=IX_SYSVAR)
        f = analyse_bytecode(parse(elf))
        self.assertIn("QR-PRECOMPILE-ED25519", ids(f))
        x = next(x for x in f if x.id == "QR-PRECOMPILE-ED25519")
        self.assertEqual(x.confidence, "high")
        self.assertTrue(any("four 64-bit constants" in e for e in x.evidence))

    def test_precompile_id_in_allow_list_is_not_a_sig_check(self):
        # The Polaris false alarm: the Ed25519 precompile id is one entry of a program-id allow-list, not a
        # signature check. qready must report it as a list entry (QR-IDLIST), not claim a sig verify.
        # a large program-id lookup table (>= 8 known ids), the Ed25519 precompile id one entry of it
        table = b"".join(parse_pubkey(x) for x in (
            "11111111111111111111111111111111", "ComputeBudget111111111111111111111111111111",
            "AddressLookupTab1e1111111111111111111111111", "BPFLoaderUpgradeab1e11111111111111111111111",
            "Ed25519SigVerify111111111111111111111111111",  # the precompile id, mid-table
            "Stake11111111111111111111111111111111111111", "Vote111111111111111111111111111111111111111",
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
            "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL", "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"))
        f = analyse_bytecode(parse(build(EXIT, rodata=table + IX_SYSVAR)))
        self.assertIn("QR-IDLIST-ED25519", ids(f))
        self.assertNotIn("QR-PRECOMPILE-ED25519", ids(f))

    def test_small_raw_list_still_fires_precompile(self):
        # a SHORT raw list (4 other known ids, below the 8 threshold) is NOT a lookup table: the real
        # precompile check must still fire. (The frozen accuracy set's atomiq is the live control.)
        table = b"".join(parse_pubkey(x) for x in (
            "11111111111111111111111111111111", "ComputeBudget111111111111111111111111111111",
            "Ed25519SigVerify111111111111111111111111111",
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"))
        f = analyse_bytecode(parse(build(EXIT, rodata=table + IX_SYSVAR)))
        self.assertIn("QR-PRECOMPILE-ED25519", ids(f))
        self.assertNotIn("QR-IDLIST-ED25519", ids(f))

    def test_introspection_without_precompile_is_info(self):
        f = analyse_bytecode(parse(build(EXIT, rodata=IX_SYSVAR)))
        self.assertEqual({x.id: x.severity for x in f}, {"QR-INTROSPECTION": "info"})

    def test_curve_id_resolution(self):
        text = mov_r1(1) + static_call("sol_curve_group_op") + mov_r1(5) + static_call("sol_curve_group_op") + EXIT
        f = analyse_bytecode(parse(build(text, e_flags=3)))
        x = next(x for x in f if x.id == "QR-CURVE-OPS")
        self.assertIn("Curve25519 Ristretto", x.title)
        self.assertIn("BLS12-381 G1", x.title)

    def test_private_state_note(self):
        # a proof verifier (BN254 pairing) or Ristretto arithmetic gets the off-chain encryption note; the verdict is unchanged
        f = analyse_bytecode(parse(build(NOP + mov_r1(3) + b"\0" * 8 + EXIT, dyn_calls=[(16, "sol_alt_bn128_group_op")])))
        self.assertIn("QR-PRIVATE-STATE", ids(f))
        self.assertEqual(next(x for x in f if x.id == "QR-PRIVATE-STATE").severity, "info")
        self.assertEqual(verdict(f)["label"], "TREAT AS INSECURE (BN254)")
        f = analyse_bytecode(parse(build(mov_r1(1) + static_call("sol_curve_group_op") + EXIT, e_flags=3)))
        self.assertIn("QR-PRIVATE-STATE", ids(f))
        self.assertEqual(verdict(f)["label"], "QUANTUM-EXPOSED")
        # negative controls: BN254 addition alone, Edwards arithmetic alone
        f = analyse_bytecode(parse(build(NOP + mov_r1(0) + b"\0" * 8 + EXIT, dyn_calls=[(16, "sol_alt_bn128_group_op")])))
        self.assertNotIn("QR-PRIVATE-STATE", ids(f))
        f = analyse_bytecode(parse(build(mov_r1(0) + static_call("sol_curve_group_op") + EXIT, e_flags=3)))
        self.assertNotIn("QR-PRIVATE-STATE", ids(f))

    def test_point_check_alone_is_not_exposure(self):
        text = mov_r1(0) + static_call("sol_curve_validate_point") + EXIT
        f = analyse_bytecode(parse(build(text, e_flags=3)))
        self.assertEqual({x.id: x.severity for x in f}, {"QR-CURVE-CHECK": "info"})
        self.assertEqual(verdict(f)["label"], "LOW EXPOSURE")
        # positive control: the same check next to curve arithmetic stays exposed
        text = mov_r1(0) + static_call("sol_curve_validate_point") + mov_r1(0) + static_call("sol_curve_group_op") + EXIT
        f = analyse_bytecode(parse(build(text, e_flags=3)))
        self.assertIn("QR-CURVE-OPS", ids(f))
        self.assertEqual(verdict(f)["label"], "QUANTUM-EXPOSED")

    def test_r1_not_guessed_when_overwritten(self):
        text = mov_r1(1) + ins(0xBF, dst=1, src=6) + static_call("sol_curve_group_op") + EXIT  # mov r1, r6
        prog = parse(build(text, e_flags=3))
        self.assertIsNone(prog.calls[0].r1_imm)

    def test_negative_control_hashes_only(self):
        elf = build(NOP + static_call("sol_sha256") + static_call("sol_log_") + EXIT, e_flags=3)
        f = analyse_bytecode(parse(elf))
        self.assertEqual(ids(f), {"QR-HASHES"})
        self.assertEqual(verdict(f)["label"], "LOW EXPOSURE")


class SecurityTxtTests(unittest.TestCase):
    def test_parse_and_absent(self):
        from qready.elf import security_txt
        blob = (b"xx=======BEGIN SECURITY.TXT V1=======\0name\0Demo Program\0contacts\0email:sec@example.com\0"
                b"=======END SECURITY.TXT V1=======\0")
        self.assertEqual(security_txt(build(EXIT, rodata=blob)),
                         {"name": "Demo Program", "contacts": "email:sec@example.com"})
        self.assertIsNone(security_txt(build(EXIT)))


class AuthorityTests(unittest.TestCase):
    def dep(self, authority, kind, owner=None):
        return Deployed("x", "upgradeable", b"", authority, kind, owner, 1, None)

    def test_single_key(self):
        f = analyse_authority(self.dep("7PeqkcCXeqgsp5Mi15gjJh8qvSLk7n3dgNuyfPhJJgqY", "ed25519 key"))
        self.assertEqual(f[0].id, "QR-UPGRADE-KEY")
        self.assertEqual(verdict(f)["label"], "NEEDS A PLAN")

    def test_pda_and_immutable(self):
        self.assertEqual(analyse_authority(self.dep("A" * 43, "program-derived address"))[0].id, "QR-UPGRADE-PDA")
        self.assertEqual(analyse_authority(self.dep(None, "none"))[0].id, "QR-IMMUTABLE")


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "programs/vault/src"))
        with open(os.path.join(self.d, "programs/vault/Cargo.toml"), "w") as f:
            f.write('[package]\nname="vault"\nversion="0.1.0"\n\n[dependencies]\ngroth16-solana = "0.0.3"\n'
                    'solana-winternitz = "0.1.1"\n\n[dev-dependencies]\nk256 = "0.13"\n')
        with open(os.path.join(self.d, "Cargo.lock"), "w") as f:
            f.write('version = 3\n\n[[package]]\nname = "solana-winternitz"\nversion = "0.1.1"\n\n'
                    '[[package]]\nname = "groth16-solana"\nversion = "0.0.3"\n')
        with open(os.path.join(self.d, "programs/vault/src/lib.rs"), "w") as f:
            f.write("use solana_program::sysvar::instructions::load_instruction_at_checked;\n"
                    "// ed25519_program::ID in a comment must not count\n"
                    "fn check(ix: &Instruction) -> bool { ix.program_id == ed25519_program::ID }\n")

    def test_source_rules(self):
        rep = scan_dir(self.d)
        got = {f["id"]: f for f in rep["findings"]}
        self.assertEqual(got["SRC-WINTERNITZ-0.1"]["severity"], "critical")
        self.assertIn("SRC-BN254", got)
        self.assertEqual(got["SRC-SECP256K1"]["severity"], "info")  # dev-dependency only
        self.assertEqual(len(got["SRC-PRECOMPILE"]["dependency"]["evidence"]), 1)  # the comment line is skipped
        self.assertTrue(got["SRC-PRECOMPILE"]["dependency"]["evidence"][0].startswith("programs/vault/src/lib.rs:3"))
        self.assertEqual(rep["verdict"]["label"], "TREAT AS INSECURE (BN254)")
        s = sarif(rep)
        locs = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in s["runs"][0]["results"]
                if "physicalLocation" in r["locations"][0]]
        self.assertIn("Cargo.lock", locs)


RUNTIME_DEFAULT = "Not observed by this scan (a static read does not show whether or when the code runs)."
EF_QUOTE = "should now be treated as insecure, including against classical, non-quantum attackers"


class ThreeWaySplitTests(unittest.TestCase):
    """The per-finding model is dependency -> runtime usage -> security risk, always in that order."""

    def finding(self):
        text_ = NOP + mov_r1(3) + b"\0" * 8 + EXIT
        rep = scan_elf_bytes(build(text_, dyn_calls=[(16, "sol_alt_bn128_group_op")]), "fixture.so")
        return rep, next(f for f in rep["findings"] if f["id"] == "QR-BN254")

    def test_split_keys_and_order(self):
        _, f = self.finding()
        # top-level keys, then the three split blocks in order
        self.assertEqual(list(f.keys()),
                         ["id", "severity", "threat", "title", "confidence", "category", "source",
                          "dependency", "runtime_usage", "security_risk", "where_to_change", "consider"])
        self.assertEqual(set(f["dependency"].keys()), {"what", "evidence"})
        self.assertEqual(f["dependency"]["what"], f["title"])
        self.assertTrue(f["dependency"]["evidence"])

    def test_runtime_default_is_exact(self):
        _, f = self.finding()
        self.assertEqual(f["runtime_usage"], RUNTIME_DEFAULT)

    def test_security_risk_shape(self):
        _, f = self.finding()
        self.assertEqual(set(f["security_risk"].keys()), {"why", "exploitability", "migration"})
        self.assertEqual(f["security_risk"]["exploitability"], "not assessed")
        self.assertTrue(all(set(m) == {"text", "url"} for m in f["security_risk"]["migration"]))

    def test_bn254_ef_quote_is_verbatim(self):
        _, f = self.finding()
        self.assertIn(EF_QUOTE, f["security_risk"]["why"])

    def test_no_exposed_now_phrase_anywhere(self):
        rep, _ = self.finding()
        blob = json.dumps(rep) + text(rep, color=False) + markdown(rep) + json.dumps(sarif(rep))
        self.assertNotIn("exposed now", blob.lower())


class ReportTests(unittest.TestCase):
    def test_renderers(self):
        text_ = NOP + mov_r1(3) + b"\0" * 8 + EXIT
        rep = scan_elf_bytes(build(text_, dyn_calls=[(16, "sol_alt_bn128_group_op")]), "fixture.so")
        txt = text(rep, color=False)
        self.assertIn("TREAT AS INSECURE (BN254)", txt)
        # the three labelled blocks and the split sentence are rendered
        self.assertIn("Dependency", txt)
        self.assertIn("Runtime usage:", txt)
        self.assertIn("Security risk:", txt)
        self.assertIn("Not observed by this scan", txt)  # exact one-line form is asserted on the JSON above
        self.assertIn("Exploitability: not assessed", txt)
        self.assertIn("split three ways", txt)
        md = markdown(rep)
        self.assertIn("## HIGH: Uses the BN254", md)
        self.assertIn("bn254-to-bls12-381", md)
        self.assertIn("**Dependency", md)
        self.assertIn("**Runtime usage.**", md)
        self.assertIn("**Security risk.**", md)
        self.assertIn("split three ways", md)
        json.dumps(sarif(rep))
        res = sarif(rep)["runs"][0]["results"][0]
        self.assertEqual(res["level"], "error")
        self.assertEqual(res["properties"]["exploitability"], "not assessed")
        self.assertEqual(res["properties"]["runtime_usage"], RUNTIME_DEFAULT)
        self.assertTrue(res["properties"]["dependency_evidence"])
        self.assertIn("security_risk", res["properties"])


class KindAwareWordingTests(unittest.TestCase):
    """A source-tree scan's rendered output must say 'source', never 'bytecode'; a program (bytecode) scan may
    say 'bytecode'. The runtime line is neutral in both kinds and no longer mentions 'bytecode'."""

    def program_rep(self):
        text_ = NOP + mov_r1(3) + b"\0" * 8 + EXIT          # a BN254 pairing: at least one crypto finding
        elf = build(text_, dyn_calls=[(16, "sol_alt_bn128_group_op")])
        return scan_elf_bytes(elf, "FixtureProgram1111111111111111111111111111", "program",
                              {"loader": "upgradeable", "upgrade_authority": None})

    def source_rep(self):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "programs/vault/src"))
        with open(os.path.join(d, "programs/vault/Cargo.toml"), "w") as f:
            f.write('[package]\nname="vault"\nversion="0.1.0"\n\n[dependencies]\ngroth16-solana = "0.0.3"\n')
        with open(os.path.join(d, "programs/vault/src/lib.rs"), "w") as f:
            f.write("use solana_program::sysvar::instructions::load_instruction_at_checked;\n"
                    "fn check(ix: &Instruction) -> bool { ix.program_id == ed25519_program::ID }\n")
        return scan_dir(d)

    def test_source_output_says_source_not_bytecode(self):
        rep = self.source_rep()
        self.assertEqual(rep["kind"], "source")
        self.assertTrue(rep["findings"])          # 0 findings would make the word checks vacuous
        for render in (markdown(rep), text(rep, color=False)):
            self.assertIn("source", render.lower())
            self.assertNotIn("bytecode", render.lower())

    def test_program_output_may_say_bytecode(self):
        rep = self.program_rep()
        self.assertEqual(rep["kind"], "program")
        self.assertTrue(rep["findings"])
        # the program (bytecode) scan's footer names bytecode; this is allowed, unlike the source scan
        self.assertIn("bytecode", markdown(rep).lower())

    def test_runtime_line_has_no_bytecode(self):
        for rep in (self.program_rep(), self.source_rep()):
            observed = [f["runtime_usage"] for f in rep["findings"] if f["severity"] != "ok"]
            self.assertTrue(observed)             # every non-ok finding carries a runtime line
            for line in observed:
                self.assertEqual(line, RUNTIME_DEFAULT)
                self.assertNotIn("bytecode", line.lower())


@unittest.skipUnless(os.environ.get("QREADY_LIVE"), "set QREADY_LIVE=1 to run against Solana mainnet")
class LiveMainnetTests(unittest.TestCase):
    """Positive and negative controls on real deployed programs (read-only getAccountInfo)."""

    @classmethod
    def setUpClass(cls):
        from qready.chain import Rpc
        from qready.scan import scan_program
        cls.scan = staticmethod(lambda pid: scan_program(pid, Rpc()))

    def fids(self, pid):
        return {f["id"] for f in self.scan(pid)["findings"]}

    def test_light_system_program_is_bn254(self):
        self.assertIn("QR-BN254", self.fids("SySTEM1eSU2p4BGQfQpimFEWWSC1XDFeun3Nqzz3rT7"))

    def test_wormhole_core_checks_secp256k1_precompile(self):
        self.assertIn("QR-PRECOMPILE-SECP256K1", self.fids("worm2ZoG2kUd4vFXhvjh93UUH596ayRfgQ2MgjNMTth"))

    def test_squads_v4_low_exposure(self):
        rep = self.scan("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf")
        self.assertEqual(rep["verdict"]["label"], "LOW EXPOSURE")


if __name__ == "__main__":
    unittest.main()
