"""Regression tests for the compute-unit census (tools/recover_census.py).

These pin the fix for the false Update #4 result: the census must NOT infer that
sol_secp256k1_recover ran from an invocation's compute cost alone. Pyth's ordinary PostUpdate costs
about 28,800 CU and runs no recover; the earlier "cost >= 25,000 CU means a recover ran" rule counted
it as one. The tool now reports a CU distribution only and defers the "did it run" question to replay.
"""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools.recover_census import census, recover_confirmed_from_cost, RECOVER_CU

PROGRAM = "PYTHreceiver1111111111111111111111111111111"
# base64 of an 8-byte instruction discriminator b"\x01\x02\x03\x04\x05\x06\x07\x08"
_DATA = base64.b64encode(bytes([1, 2, 3, 4, 5, 6, 7, 8])).decode()


class FakeRpc:
    """Returns two Pyth-like PostUpdate transactions: ~28,800 CU invocations, no recover."""
    def __init__(self, cus):
        self._cus = cus

    def call(self, method, params, retries=4):
        if method == "getSignaturesForAddress":
            return [{"signature": f"sig{i}", "err": None} for i in range(len(self._cus))]
        if method == "getTransaction":
            i = int(params[0].replace("sig", ""))
            return {
                "meta": {
                    "logMessages": [
                        f"Program {PROGRAM} invoke [1]",
                        f"Program {PROGRAM} consumed {self._cus[i]} of 200000 compute units",
                        f"Program {PROGRAM} success",
                    ],
                    "innerInstructions": [],
                },
                "transaction": {
                    "message": {
                        "accountKeys": ["payer11111111111111111111111111111111111111", PROGRAM],
                        "instructions": [{"programIdIndex": 1, "data": _DATA}],
                    }
                },
            }
        raise AssertionError(f"unexpected rpc call {method}")


class CensusTests(unittest.TestCase):
    def test_cost_never_confirms_a_recover(self):
        # The guard must refuse for the exact values that fooled the old rule.
        self.assertIsNone(recover_confirmed_from_cost(RECOVER_CU))      # 25,000
        self.assertIsNone(recover_confirmed_from_cost(28_800))          # Pyth PostUpdate
        self.assertIsNone(recover_confirmed_from_cost(114_400))         # even an atomic-sized cost

    def test_output_has_no_recover_count(self):
        out = census(PROGRAM, rpc=FakeRpc([28_800, 28_740]))
        # The false metric must be gone, under any name.
        for bad in ("invocations_ran_recover_cost", "ran_recover", "recover_count", "recovers"):
            self.assertNotIn(bad, out, f"census must not report {bad} (cost cannot prove a recover)")

    def test_reports_distribution_and_an_honest_note(self):
        out = census(PROGRAM, rpc=FakeRpc([28_800, 28_740]))
        self.assertEqual(out["invocations"], 2)
        self.assertEqual(out["min_cu"], 28_740)
        self.assertEqual(out["max_cu"], 28_800)
        # Both ~28,800 CU invocations land in the 25k-50k band; none are called recovers.
        self.assertEqual(out["cu_bands"]["25k-50k"], 2)
        self.assertEqual(out["cu_bands"][">=100k"], 0)
        self.assertIn("replay", out["note"].lower())
        self.assertIn("not prove", out["note"].lower())

    def test_extracts_instruction_discriminator(self):
        out = census(PROGRAM, rpc=FakeRpc([28_800]))
        self.assertIn("0102030405060708", out["instruction_discriminators"])


if __name__ == "__main__":
    unittest.main()
