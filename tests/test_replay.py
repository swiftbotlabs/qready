"""Tests for the replay harness (qready.replay).

The patcher is tested offline with controls. The actual LiteSVM replay of a real Pyth transaction needs
solders + network, so it is gated behind QREADY_LIVE, like the mainnet scan tests.
"""
import os
import unittest

from qready.replay import patch_syscall_calls, RECOVER_CU


class PatchTests(unittest.TestCase):
    def test_patches_call_to_mov_r0_0(self):
        # a CALL (0x85) at offset 0x10, surrounded by other bytes that must not change
        elf = bytearray(b"\xAA" * 0x10 + bytes([0x85, 0x10, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00]) + b"\xBB" * 8)
        out = patch_syscall_calls(bytes(elf), [0x10])
        self.assertEqual(out[0x10:0x18], bytes([0xB7, 0, 0, 0, 0, 0, 0, 0]))   # mov r0, 0
        self.assertEqual(out[:0x10], b"\xAA" * 0x10)                            # nothing else touched
        self.assertEqual(out[0x18:], b"\xBB" * 8)

    def test_rejects_non_call_offset(self):
        elf = bytes([0x95, 0, 0, 0, 0, 0, 0, 0])   # EXIT, not a CALL
        with self.assertRaises(ValueError):
            patch_syscall_calls(elf, [0])

    def test_patches_every_listed_site(self):
        call = bytes([0x85, 0, 0, 0, 1, 0, 0, 0])
        elf = call + b"\x07" * 8 + call
        out = patch_syscall_calls(elf, [0, 16])
        self.assertEqual(out[0], 0xB7)
        self.assertEqual(out[16], 0xB7)
        self.assertEqual(out[8:16], b"\x07" * 8)    # the middle instruction is untouched


@unittest.skipUnless(os.environ.get("QREADY_LIVE"), "set QREADY_LIVE=1 to replay a real Pyth tx (needs solders)")
class LiveReplayTests(unittest.TestCase):
    def test_harness_loads_and_runs_the_real_program(self):
        # The harness must load the deployed Pyth program into LiteSVM, run a real instruction on both the
        # real and the recover-patched copy, and report compute units for each. (A standalone Pyth leaf stops
        # at its CPI/PDA write-authority check before reaching recover, so we do not assert the syscall fired
        # here; and a compute-unit cost alone does not prove it either, see tests/test_census.py.)
        import importlib.util
        if importlib.util.find_spec("solders") is None:
            self.skipTest("solders not installed")
        import sys
        sys.path.insert(0, "tools")
        import replay_pyth
        out = replay_pyth.main()
        self.assertIsNotNone(out, "no Pyth inner instruction found to replay")
        self.assertIsInstance(out["real"]["cu"], int)
        self.assertIsInstance(out["patched"]["cu"], int)
        self.assertTrue(any("Instruction:" in l for l in out["real"]["logs"]),
                        "the real deployed program did not reach its instruction handler")


if __name__ == "__main__":
    unittest.main()
