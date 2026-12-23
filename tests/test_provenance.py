"""Provenance (each finding names its source + time) and the "Not confirmed" block.

Built after the STVN Birdeye live-build session, 2026-12-23: a report you can check line by line
stamps every finding with where its evidence came from and when it was read, and says plainly what
it did not verify. See docs/sessions/2026-12-23-birdeye.md.
"""
import json
import os
import tempfile
import unittest

from qready.chain import Deployed
from qready.elf import parse
from qready.report import markdown, sarif, text
from qready.rules import analyse_bytecode, not_confirmed
from qready.scan import scan_elf_bytes, scan_dir

from tests.elfbuild import build, ins, mov_r1, static_call, EXIT

NOP = ins(0xB7, dst=3, imm=7)
BN254 = lambda: build(NOP + mov_r1(3) + b"\0" * 8 + EXIT, dyn_calls=[(16, "sol_alt_bn128_group_op")])
HASHES_ONLY = lambda: build(NOP + static_call("sol_sha256") + static_call("sol_log_") + EXIT, e_flags=3)


def nc_text(rep):
    return " ".join(rep["not_confirmed"])


class FileProvenanceTests(unittest.TestCase):
    def test_file_scan_stamps_source_on_every_finding(self):
        rep = scan_elf_bytes(BN254(), "fixture.so", kind="file")
        self.assertEqual(rep["meta"]["provenance"]["input"], "local file")
        self.assertTrue(rep["findings"], "expected at least one finding")
        for f in rep["findings"]:
            self.assertTrue(f["source"], "finding %s has no source" % f["id"])
            self.assertIn("local .so file fixture.so", f["source"])
        # a .so is not proven to be the on-chain program, and a crypto call is not proven to run
        self.assertIn("File provenance", nc_text(rep))
        self.assertIn("Live use", nc_text(rep))

    def test_negative_control_hashes_only_has_no_live_use_caveat(self):
        # QR-HASHES is "ok", not a breakable-crypto finding, so the live-use / off-chain caveats must NOT appear.
        rep = scan_elf_bytes(HASHES_ONLY(), "clean.so", kind="file")
        self.assertEqual({f["id"] for f in rep["findings"]}, {"QR-HASHES"})
        self.assertNotIn("Live use", nc_text(rep))
        self.assertNotIn("Off-chain cryptography", nc_text(rep))
        self.assertIn("File provenance", nc_text(rep))   # provenance caveat still applies


class ProgramProvenanceTests(unittest.TestCase):
    def dep(self, read_slot):
        # PDA upgrade authority owned by a named program, deployed at slot 100, read at read_slot.
        return Deployed("JUP6id", "upgradeable (BPFLoaderUpgradeable)", b"", "A" * 43,
                        "program-derived address", "SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", 100,
                        "pd1111", read_slot=read_slot)

    def test_program_scan_records_slot_method_and_time(self):
        meta = {"cluster_rpc": "https://api.mainnet-beta.solana.com", "loader": "upgradeable",
                "upgrade_authority": "A" * 43, "authority_kind": "program-derived address",
                "last_deploy_slot": 100}
        rep = scan_elf_bytes(BN254(), "JUP6id", kind="program", meta=meta, dep=self.dep(314159))
        prov = rep["meta"]["provenance"]
        self.assertEqual(prov["rpc_method"], "getAccountInfo")
        self.assertEqual(prov["read_slot"], 314159)
        self.assertEqual(prov["last_deploy_slot"], 100)
        self.assertTrue(prov["fetched_at"].endswith("Z"))
        for f in rep["findings"]:
            self.assertIn("read at slot 314159 via getAccountInfo", f["source"])
        # PDA authority -> the "who approves upgrades" caveat names the owning program
        self.assertIn("Who controls upgrades", nc_text(rep))
        self.assertIn("SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf", nc_text(rep))

    def test_slot_unknown_is_said_not_guessed(self):
        rep = scan_elf_bytes(BN254(), "NoSlot", kind="program",
                             meta={"cluster_rpc": "x", "last_deploy_slot": None}, dep=self.dep(None))
        self.assertIsNone(rep["meta"]["provenance"]["read_slot"])
        self.assertIn("read at slot unknown", rep["findings"][0]["source"])


class SourceProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.d, "src"))
        with open(os.path.join(self.d, "Cargo.toml"), "w") as f:
            f.write('[package]\nname="z"\nversion="0.1.0"\n\n[dependencies]\ngroth16-solana = "0.0.3"\n')

    def test_source_scan_flags_deployed_match_and_stamps_source(self):
        rep = scan_dir(self.d, label="demo-repo")
        self.assertEqual(rep["meta"]["provenance"]["input"], "source tree")
        self.assertIn("Deployed match", nc_text(rep))
        for f in rep["findings"]:
            self.assertIn("source tree demo-repo", f["source"])


class RenderingTests(unittest.TestCase):
    def test_not_confirmed_and_source_render_in_every_format(self):
        rep = scan_elf_bytes(BN254(), "fixture.so", kind="file")
        t = text(rep, color=False)
        self.assertIn("Not confirmed", t)
        self.assertIn("source: local .so file fixture.so", t)
        md = markdown(rep)
        self.assertIn("## Not confirmed", md)
        self.assertIn("*Source:", md)
        s = sarif(rep)
        self.assertTrue(s["runs"][0]["properties"]["notConfirmed"])
        self.assertIn("source", s["runs"][0]["results"][0]["properties"])
        json.dumps(s)  # stays serialisable


class UnitTests(unittest.TestCase):
    def test_not_confirmed_is_empty_for_a_clean_program(self):
        # no crypto, no PDA, no unresolved ids, program kind -> nothing to disclaim
        prog = parse(HASHES_ONLY())
        findings = analyse_bytecode(prog)
        self.assertEqual(not_confirmed(findings, "program", {"reachability": {}}, dep=None), [])


if __name__ == "__main__":
    unittest.main()
