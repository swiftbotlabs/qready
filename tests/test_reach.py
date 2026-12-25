"""Positive and negative controls for the call-graph reachability analysis (qready.reach)."""
import struct
import unittest

from qready import reach
from qready.elf import parse
from tests.elfbuild import build, ins, lddw, static_call, EXIT, call_rel, callx

RECOVER = "sol_secp256k1_recover"
V3 = 3
BIG = 0x0123456789ABCDEF  # a 64-bit discriminator constant, >= 2**32


def site(prog):
    return [c.offset for c in prog.calls if c.name == RECOVER]


def asm(*parts):
    """Concatenate instruction blocks and return (bytes, {label: byte_offset}). A str part is a label marker."""
    out = bytearray()
    labels = {}
    for p in parts:
        if isinstance(p, str):
            labels[p] = len(out)
        else:
            out += p
    return bytes(out), labels


class IdCheckTests(unittest.TestCase):
    """The program's check of its own id was once reported as an instruction match (Jupiter v6, December 2026)."""
    PID = bytes(range(1, 33))
    WORDS = [int.from_bytes(bytes(range(1, 33))[i:i + 8], "little") for i in range(0, 32, 8)]

    def test_own_id_is_not_a_gate_on_the_call(self):
        s = reach.split_id_check(reach.Site(0, "direct", [], list(self.WORDS), False), self.PID)
        self.assertTrue(s.id_check and s.ungated)
        self.assertEqual(s.gates, [])

    def test_other_gates_and_partial_matches_are_kept(self):
        s = reach.split_id_check(reach.Site(0, "direct", [], self.WORDS + [0xABC], False), self.PID)
        self.assertEqual((s.gates, s.ungated, s.id_check), ([0xABC], False, True))
        s = reach.split_id_check(reach.Site(0, "direct", [], self.WORDS[:3], False), self.PID)
        self.assertEqual((len(s.gates), s.id_check), (3, False))


class Reach(unittest.TestCase):
    def analyse(self, text):
        d = build(text, e_flags=V3)
        prog = parse(d)
        offs = site(prog)
        self.assertTrue(offs, "test program has no recover call site")
        _, sites = reach.analyse(d, offs)
        return sites[0]

    def test_direct_through_internal_call(self):
        # entry -> internal call -> recover; a plain reachable chain
        text, L = asm(
            ins(0xB7, dst=1), call_rel(0, 0), EXIT,          # placeholder call, patched below
            "fn", static_call(RECOVER), EXIT)
        text = bytearray(text)
        text[8:16] = call_rel(L["fn"], 8)
        s = self.analyse(bytes(text))
        self.assertEqual(s.status, reach.DIRECT)
        self.assertTrue(s.ungated)

    def test_not_reached_dead_function(self):
        # entry exits immediately; the recover call sits in a function nobody calls
        text, L = asm(
            EXIT,
            "dead", static_call(RECOVER), EXIT)
        s = self.analyse(text)
        self.assertEqual(s.status, reach.NOT_REACHED)
        self.assertEqual(s.path, [])

    def test_gate_is_detected(self):
        # entry: if r1 != BIG goto SKIP; else fall through to recover. The equality is the gate.
        text, L = asm(
            lddw(2, BIG),                       # r2 = BIG            (off 0..15)
            ins(0x5D, dst=1, src=2, off=2),     # if r1 != r2 goto +2 -> SKIP (off 16)
            static_call(RECOVER),               # recover            (off 24)
            EXIT,                               # (off 32)
            "skip", EXIT)                       # SKIP               (off 40)
        s = self.analyse(text)
        self.assertEqual(s.status, reach.DIRECT)
        self.assertFalse(s.ungated, "a dominating equality gate should make the site gated")
        self.assertIn(BIG, s.gates)

    def test_ungated_when_branch_does_not_dominate(self):
        # the equality guards an unrelated branch; recover is reached whatever r1 is
        text, L = asm(
            lddw(2, BIG),
            ins(0x5D, dst=1, src=2, off=1),     # if r1 != r2 goto +1 (skips one nop); both sides continue
            ins(0xB7, dst=3),                   # nop-ish
            static_call(RECOVER),
            EXIT)
        s = self.analyse(text)
        self.assertEqual(s.status, reach.DIRECT)
        self.assertTrue(s.ungated)

    def test_indirect_via_function_pointer(self):
        # entry loads a function's address and calls it through callx; the function recovers.
        TA = 0x100000000
        head = bytearray()
        head += lddw(3, 0)            # r3 = <fn addr>, patched (off 0..15)
        head += callx(3)              # callx r3        (off 16)
        head += EXIT                  # (off 24)
        fn_off = len(head)
        body = static_call(RECOVER) + EXIT
        text = bytes(head) + body
        text = bytearray(text)
        text[0:16] = lddw(3, TA + fn_off)   # real function virtual address
        d = build(bytes(text), e_flags=V3, text_addr=TA)
        # e_entry must match the high text address
        d = bytearray(d); struct.pack_into("<Q", d, 0x18, TA); d = bytes(d)
        prog = parse(d)
        _, sites = reach.analyse(d, site(prog))
        self.assertEqual(sites[0].status, reach.INDIRECT)


if __name__ == "__main__":
    unittest.main()
