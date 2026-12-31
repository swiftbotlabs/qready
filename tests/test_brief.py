"""The --brief view: what is exposed, the line to change, the first step; never cleaner than the full report."""
import unittest

from qready.report import ISSUES_URL, brief, text


def rep(findings, label="QUANTUM-EXPOSED"):
    return {"version": "t", "target": "Prog1", "kind": "program", "not_confirmed": [],
            "meta": {"loader": "x", "sbpf_version": "v0", "elf_bytes": 1, "upgrade_authority": None},
            "verdict": {"label": label, "text": "."}, "findings": findings}


def finding(fid="QR-SECP256K1-RECOVER", severity="high", where=None, consider=("Do A first. Then B.",), title="Recovers signers"):
    return {"id": fid, "severity": severity, "threat": "quantum", "title": title, "source": None,
            "dependency": {"what": title, "evidence": ["src/a.rs:9: k256", "src/b.rs:3: k256"]},
            "runtime_usage": "Not observed.", "where_to_change": where, "consider": list(consider),
            "security_risk": {"why": "w", "exploitability": "not assessed", "migration": []}}


def site(line, kind="call"):
    return {"file": "src/lib.rs", "line": line, "function": "verify", "code": "x", "kind": kind, "called_from": []}


class BriefTests(unittest.TestCase):
    def test_line_function_first_step_and_match(self):
        out = brief(rep([finding(where={"source": {"sites": [site(146)], "matches_deployed": True}})]), color=False)
        self.assertIn("src/lib.rs:146 in verify", out)
        self.assertIn("source matches the deployed bytecode", out)
        self.assertIn("Do A first.", out)
        self.assertNotIn("Then B", out)
        self.assertIn("not a proof that it runs", out)
        self.assertIn(ISSUES_URL, out)

    def test_unmatched_source_says_so(self):
        out = brief(rep([finding(where={"source": {"sites": [site(1)], "matches_deployed": False}})]), color=False)
        self.assertIn("NOT proven to match", out)
        self.assertNotIn("this source matches", out)

    def test_a_call_comes_before_a_point_check_and_the_rest_is_counted(self):
        w = {"source": {"sites": [site(5, "check"), site(7), site(8)], "more_sites": 2, "matches_deployed": True}}
        out = brief(rep([finding(where=w)]), color=False)
        self.assertIn("src/lib.rs:7 in verify", out)
        self.assertIn("and 3 more place(s)", out)

    def test_without_source_it_says_bytecode_only(self):
        w = {"bytecode": [{"syscall": "sol_secp256k1_recover", "offset": "0x164a8"}]}
        self.assertIn("bytecode only: sol_secp256k1_recover call at file offset 0x164a8",
                      brief(rep([finding(where=w)]), color=False))

    def test_source_scan_uses_its_evidence_line(self):
        out = brief(rep([finding()]), color=False)
        self.assertIn("src/a.rs:9", out)
        self.assertIn("and 1 more place(s)", out)

    def test_a_listed_id_is_never_shown_as_clean(self):
        f = finding("QR-IDLIST-ED25519", "info", title="Ed25519 id listed, use not confirmed")
        out = brief(rep([f], "LOW EXPOSURE"), color=False)
        self.assertIn("(Ed25519) is listed, use not confirmed", out)
        self.assertNotIn("nothing to plan for", out)

    def test_clean_program(self):
        out = brief(rep([finding("QR-HASHES", "ok")], "LOW EXPOSURE"), color=False)
        self.assertIn("nothing to plan for", out)
        self.assertNotIn("Recovers signers", out)

    def test_it_is_shorter_than_the_full_report(self):
        r = rep([finding(where={"source": {"sites": [site(146)], "matches_deployed": True}})])
        self.assertLess(len(brief(r, color=False)), len(text(r, color=False)))


if __name__ == "__main__":
    unittest.main()
