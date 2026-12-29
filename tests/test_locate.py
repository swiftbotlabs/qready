"""Where to change it: source lines, crates and migration notes per finding. Positive and negative controls.

The fixture trees are written to a temp folder; nothing is fetched, built or run. The one live test (QREADY_LIVE=1)
reads the public verified-build registry for a program whose build is known to match.
"""
import json
import os
import tempfile
import textwrap
import unittest

from qready import locate as L
from qready.report import markdown, sarif, text
from qready.rules import Finding, consider
from qready.scan import scan_elf_bytes, deployed_hash
from tests.elfbuild import build, ins, static_call, EXIT

PID = "Prog1111111111111111111111111111111111111111"
NOP = ins(0xB7, dst=3, imm=7)
RECOVER_SO = lambda: build(NOP + static_call("sol_secp256k1_recover") + EXIT, e_flags=3)
META = {"cluster_rpc": "https://api.mainnet-beta.solana.com", "loader": "upgradeable", "upgrade_authority": None,
        "authority_kind": None, "last_deploy_slot": 100}


def tree(files):
    root = tempfile.mkdtemp(prefix="qready-test-src-")
    for rel, body in files.items():
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(textwrap.dedent(body).lstrip("\n"))
    return root


WORKSPACE = {
    "Cargo.toml": """
        [workspace]
        members = ["programs/vault", "crates/sigs", "crates/unused"]
        [workspace.dependencies]
        solana-secp256k1-recover = "3.1.1"
        sigs = { path = "crates/sigs" }
        """,
    "Cargo.lock": """
        version = 3
        [[package]]
        name = "solana-secp256k1-recover"
        version = "3.1.1"
        """,
    "programs/vault/Cargo.toml": """
        [package]
        name = "vault"
        version = "0.1.0"
        [lib]
        crate-type = ["cdylib", "lib"]
        [dependencies]
        solana-secp256k1-recover.workspace = true
        sigs.workspace = true
        [dev-dependencies]
        k256 = "0.13"
        """,
    "programs/vault/src/lib.rs": """
        use solana_program::declare_id;
        declare_id!("%s");
        pub fn process_withdraw(data: &[u8]) {
            sigs::check_guardian(data);
        }
        """ % PID,
    "crates/sigs/Cargo.toml": """
        [package]
        name = "sigs"
        version = "0.1.0"
        """,
    "crates/sigs/src/lib.rs": """
        use solana_secp256k1_recover::secp256k1_recover;

        // secp256k1_recover(hash, 0, sig) in a comment is not a call
        pub fn check_guardian(data: &[u8]) {
            let key = secp256k1_recover(&data[0..32], 0, &data[32..96]);
        }

        #[cfg(test)]
        mod tests {
            fn t() { secp256k1_recover(&[0; 32], 0, &[0; 64]); }
        }
        """,
    "crates/sigs/tests/it.rs": """
        fn it() { secp256k1_recover(&[0; 32], 0, &[0; 64]); }
        """,
    "crates/unused/Cargo.toml": """
        [package]
        name = "unused"
        version = "0.1.0"
        """,
    "crates/unused/src/lib.rs": """
        pub fn other() { secp256k1_recover(&[0; 32], 0, &[0; 64]); }
        """,
}


class LocateTests(unittest.TestCase):
    def test_positive_call_line_function_caller_and_crate(self):
        root = tree(WORKSPACE)
        found, meta = L.locate(root, PID, ["QR-SECP256K1-RECOVER"])
        self.assertEqual(meta["program_crate"], "programs/vault")
        loc = found["QR-SECP256K1-RECOVER"]
        self.assertEqual([(s["file"], s["line"], s["function"]) for s in loc["sites"]],
                         [("crates/sigs/src/lib.rs", 5, "check_guardian")])
        self.assertEqual([c["function"] for c in loc["sites"][0]["called_from"]], ["process_withdraw"])
        self.assertIn("use solana_secp256k1_recover::secp256k1_recover;", loc["sites"][0]["import"])
        self.assertEqual([(d["file"], d["line"], d["crate"], d["versions"]) for d in loc["dependencies"]],
                         [("programs/vault/Cargo.toml", 7, "solana-secp256k1-recover", ["3.1.1"])])

    def test_negative_comments_tests_and_unlinked_crates_are_not_locations(self):
        root = tree(WORKSPACE)
        found, _ = L.locate(root, PID, ["QR-SECP256K1-RECOVER"])
        files = {(s["file"], s["line"]) for s in found["QR-SECP256K1-RECOVER"]["sites"]}
        self.assertNotIn(("crates/sigs/src/lib.rs", 3), files)            # comment
        self.assertNotIn(("crates/sigs/src/lib.rs", 10), files)           # #[cfg(test)] module
        self.assertFalse(any(f.startswith("crates/sigs/tests") for f, _ in files))
        self.assertFalse(any(f.startswith("crates/unused") for f, _ in files))   # not linked into the program
        # k256 is only a dev-dependency: not a crate behind the deployed call
        self.assertNotIn("k256", [d["crate"] for d in found["QR-SECP256K1-RECOVER"]["dependencies"]])

    def test_negative_clean_program_has_no_location(self):
        files = dict(WORKSPACE)
        files["crates/sigs/src/lib.rs"] = "pub fn check_guardian(data: &[u8]) { let _ = data.len(); }\n"
        found, _ = L.locate(tree(files), PID, ["QR-SECP256K1-RECOVER", "QR-BN254", "QR-CURVE-OPS"])
        for fid, loc in found.items():
            self.assertEqual(loc["sites"], [], fid)

    def test_interface_crate_gives_way_to_the_program_that_links_it(self):
        root = tree({
            "interface/Cargo.toml": "[package]\nname = \"tok-interface\"\nversion = \"1.0.0\"\n",
            "interface/src/lib.rs": "solana_program::declare_id!(\"%s\");\n" % PID,
            "math/Cargo.toml": "[package]\nname = \"math\"\nversion = \"1.0.0\"\n",
            "math/src/lib.rs": """
                use solana_curve25519::ristretto::add_ristretto;
                pub fn add(a: &P, b: &P) -> P { add_ristretto(a, b).unwrap() }
                """,
            "program/Cargo.toml": """
                [package]
                name = "tok"
                version = "1.0.0"
                [lib]
                crate-type = ["cdylib", "lib"]
                [dependencies]
                tok-interface = { path = "../interface" }
                math = { path = "../math" }
                """,
            "program/src/lib.rs": """
                pub use tok_interface::{check_id, id, ID};
                fn process_mint(x: &P) { let y = math::add(x, x); let z = x.add(1); }
                """,
        })
        self.assertTrue(L.program_crate(root, PID).endswith("/program"))
        found, meta = L.locate(root, PID, ["QR-CURVE-OPS"])
        s = found["QR-CURVE-OPS"]["sites"][0]
        self.assertEqual((s["file"], s["function"]), ("math/src/lib.rs", "add"))
        # 'add' is a common name: only the module-qualified call counts, not x.add(1)
        self.assertEqual([c["function"] for c in s["called_from"]], ["process_mint"])
        self.assertEqual(s["called_from"][0]["candidates"], 1)

    def test_code_built_only_off_chain_is_not_a_location(self):
        files = dict(WORKSPACE)
        files["crates/sigs/src/lib.rs"] = """
            pub fn check_guardian(data: &[u8]) {
                #[cfg(not(target_os = "solana"))]
                {
                    let k = secp256k1_recover(&data[0..32], 0, &data[32..96]);
                }
                #[cfg(target_os = "solana")]
                {
                    let k = sol_secp256k1_recover(data.as_ptr(), 0, data.as_ptr());
                }
            }
            """
        found, _ = L.locate(tree(files), PID, ["QR-SECP256K1-RECOVER"])
        self.assertEqual([(s["line"], s["function"]) for s in found["QR-SECP256K1-RECOVER"]["sites"]],
                         [(8, "check_guardian")])

    def test_a_line_in_a_struct_is_not_given_the_function_above_it(self):
        files = dict(WORKSPACE)
        files["crates/sigs/src/lib.rs"] = """
            pub fn check_guardian(data: &[u8]) {
                let _ = data.len();
            }

            pub struct Claim<'info> {
                #[account(address = anchor_lang::solana_program::ed25519_program::ID)]
                pub ed25519_program: UncheckedAccount<'info>,
            }

            pub fn verify_claim(ix: &AccountInfo) {
                let i = load_instruction_at_checked(0, ix);
            }
            """
        found, _ = L.locate(tree(files), PID, ["QR-PRECOMPILE-ED25519"])
        got = [(s["line"], s["function"], s["item"], s["kind"]) for s in found["QR-PRECOMPILE-ED25519"]["sites"]]
        self.assertEqual(got, [(6, None, "struct Claim", "call"), (11, "verify_claim", None, "check")])

    def test_no_crate_declares_the_id(self):
        self.assertIsNone(L.program_crate(tree(WORKSPACE), "Other111111111111111111111111111111111111111"))


class BuildMatchTests(unittest.TestCase):
    STATUS = {"is_verified": True, "executable_hash": "ab" * 32, "commit": None,
              "repo_url": "https://github.com/acme/vault/tree/0123456789abcdef0123456789abcdef01234567",
              "last_verified_at": "2026-12-01T00:00:00"}

    def test_equal_hash_is_a_match_and_names_repo_and_commit(self):
        m = L.build_match(PID, "ab" * 32, status=self.STATUS)
        self.assertTrue(m["matched"])
        self.assertEqual((m["repo"], m["commit"]), ("https://github.com/acme/vault",
                                                     "0123456789abcdef0123456789abcdef01234567"))

    def test_different_hash_or_no_build_is_not_a_match(self):
        self.assertFalse(L.build_match(PID, "cd" * 32, status=self.STATUS)["matched"])
        self.assertIn("redeployed", L.build_match(PID, "cd" * 32, status=self.STATUS)["why"])
        self.assertFalse(L.build_match(PID, "ab" * 32, status={})["matched"])

    def test_deployed_hash_strips_trailing_zeros(self):
        self.assertEqual(deployed_hash(b"abc\0\0\0"), deployed_hash(b"abc"))

    @unittest.skipUnless(os.environ.get("QREADY_LIVE"), "set QREADY_LIVE=1 for the registry check")
    def test_live_registry_answers_for_a_verified_program(self):
        st = L.registry_status("gtwqvLL93XK7pC2eMvfGamqokvs19AytzaVhrL2iKiz")
        self.assertTrue(st.get("executable_hash"))


class ConsiderAndReportTests(unittest.TestCase):
    def test_notes_only_where_action_is_needed(self):
        fs = [Finding("QR-SECP256K1-RECOVER", "high", "quantum, future", "t", [], "w", []),
              Finding("QR-HASHES", "ok", "not affected", "t", [], "w", []),
              Finding("QR-CURVE-CHECK", "info", "not affected", "t", [], "w", []),
              Finding("QR-PRECOMPILE-ED25519", "high", "quantum, future", "t", [], "w", [])]
        consider(fs)
        self.assertEqual(len(fs[0].consider), 3)
        self.assertIn("Falcon-512 signature is 666 bytes", fs[0].consider[2])
        self.assertEqual(fs[1].consider, [])
        self.assertEqual(fs[2].consider, [])
        self.assertIn("(Ed25519)", fs[3].consider[0])

    def test_immutable_program_adds_the_new_program_note(self):
        fs = [Finding("QR-BN254", "high", "classical", "t", [], "w", []),
              Finding("QR-IMMUTABLE", "info", "quantum, future", "t", [], "w", [], category="authority")]
        consider(fs)
        self.assertTrue(fs[0].consider[-1].startswith("This program is immutable"))

    def test_scan_with_source_fills_bytecode_and_source_and_every_format_shows_it(self):
        root = tree(WORKSPACE)
        rep = scan_elf_bytes(RECOVER_SO(), PID, "program", meta=dict(META), source_root=root,
                             source_match={"matched": True, "why": "test"}, source_label="acme/vault@0123")
        f = next(x for x in rep["findings"] if x["id"] == "QR-SECP256K1-RECOVER")
        self.assertEqual(f["where_to_change"]["bytecode"][0]["syscall"], "sol_secp256k1_recover")
        self.assertEqual(f["where_to_change"]["source"]["sites"][0]["line"], 5)
        self.assertTrue(f["consider"])
        t = text(rep, color=False)
        self.assertIn("Where to change it:", t)
        self.assertIn("crates/sigs/src/lib.rs:5 in fn check_guardian, called from process_withdraw", t)
        self.assertIn("source matches the deployed bytecode", t)
        self.assertIn("What to consider for the migration:", t)
        md = markdown(rep)
        self.assertIn("**Where to change it**", md)
        self.assertIn("**What to consider for the migration**", md)
        res = next(r for r in sarif(rep)["runs"][0]["results"] if r["ruleId"] == "QR-SECP256K1-RECOVER")
        uris = [(l["physicalLocation"]["artifactLocation"]["uri"], l["physicalLocation"]["region"]["startLine"])
                for l in res["locations"] if "physicalLocation" in l]
        self.assertIn(("crates/sigs/src/lib.rs", 5), uris)
        self.assertIn(("programs/vault/Cargo.toml", 7), uris)
        json.dumps(rep)

    def test_unmatched_source_is_labelled_not_proven(self):
        rep = scan_elf_bytes(RECOVER_SO(), PID, "program", meta=dict(META), source_root=tree(WORKSPACE))
        t = text(rep, color=False)
        self.assertIn("source NOT proven to match the deployed bytecode", t)
        self.assertFalse(rep["meta"]["source_tree"]["matches_deployed"])

    def test_without_source_only_the_bytecode_location_is_given(self):
        rep = scan_elf_bytes(RECOVER_SO(), "fixture.so", "file")
        f = next(x for x in rep["findings"] if x["id"] == "QR-SECP256K1-RECOVER")
        self.assertEqual(set(f["where_to_change"]), {"bytecode"})
        self.assertNotIn("source:", " ".join(x for x in text(rep, color=False).split("\n") if "· source:" in x))


if __name__ == "__main__":
    unittest.main()
