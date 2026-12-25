"""Call-graph reachability: can execution get from the program's entrypoint to a flagged call site?

Reads the bytecode only; nothing is executed. The graph follows every jump, both sides of every branch and every direct
call. Indirect calls (`callx`, used for Rust trait objects and closures) are handled conservatively: as soon as one is
reachable, every function whose address is stored in read-only data, or loaded by reachable code, counts as a target.

So the three answers mean:

  direct        a chain of direct calls and jumps leads from the entrypoint to the call site
  indirect      only reachable if one of the program's indirect calls can go there; not proven either way
  not reached   no path at all, even with every indirect call allowed to go to every known function pointer

"direct" is about the graph, not about live traffic: a branch on the way may never be taken in practice.
"""
import struct
from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, field

from .elf import _exec_ranges, _sections

REGION = 1 << 32
CALL, CALLX, EXIT, JA, LDDW = 0x85, 0x8D, 0x95, 0x05, 0x18
MOV32, MOV64, HOR64 = 0xB4, 0xB7, 0xF7
R_64_64, R_RELATIVE, R_64_32 = 1, 8, 10
DIRECT, INDIRECT, NOT_REACHED, UNKNOWN = "direct", "indirect", "not reached", "unknown"


class ReachError(ValueError):
    pass


@dataclass
class Site:
    offset: int
    status: str
    path: list = field(default_factory=list)      # function start offsets, entrypoint first
    gates: list = field(default_factory=list)     # 64-bit constants compared for equality on the way (instruction tags)
    ungated: bool = True                          # a path exists that passes none of those comparisons
    id_check: bool = False                        # every path passes the program's check of its own id


class CodeGraph:
    def __init__(self, d: bytes):
        self.d = d
        self.flags = struct.unpack_from("<I", d, 0x30)[0]
        self.v2 = self.flags == 2
        self.static = 3 <= self.flags < 0x20
        secs = _sections(d)
        ranges, _ = _exec_ranges(d, secs)
        if len(ranges) != 1:
            raise ReachError("expected one code range, found %d" % len(ranges))
        self.start, end = ranges[0]
        self.n = (end - self.start) // 8
        text = secs.get(".text")
        if text and text["off"] == self.start:
            self.vaddr = text["addr"]
        else:
            self.vaddr = self._segment_vaddr(self.start)
        entry = struct.unpack_from("<Q", d, 0x18)[0]
        self.entry = self._pc(entry)
        if self.entry is None:
            raise ReachError("entrypoint 0x%x is outside the code" % entry)
        self._relocations(secs)
        self._decode()
        self.data_refs = self._data_refs()

    # --- addresses -----------------------------------------------------------------------------------------------
    def _segment_vaddr(self, off):
        phoff = struct.unpack_from("<Q", self.d, 0x20)[0]
        size, num = struct.unpack_from("<HH", self.d, 0x36)
        for i in range(num):
            typ, _, p_off, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", self.d, phoff + i * size)
            if typ == 1 and p_off <= off < p_off + p_filesz:
                return p_vaddr + off - p_off
        raise ReachError("no segment maps the code")

    def _pc(self, addr):
        """Instruction index of a virtual address, or None if it is not in the code."""
        base = self.vaddr
        if base < REGION <= addr:          # v0-v2 files store low addresses; the loader adds the region base
            addr -= REGION
        q, r = divmod(addr - base, 8)
        return q if r == 0 and 0 <= q < self.n else None

    def off(self, pc):
        return self.start + pc * 8

    def pc_of_offset(self, off):
        return (off - self.start) // 8

    # --- decoding ------------------------------------------------------------------------------------------------
    def _relocations(self, secs):
        self.reloc_calls = {}      # pc -> target pc, or None for a syscall
        self.reloc_code = set()    # pcs of lddw instructions the loader patches with an address
        self.reloc_data = []       # file offsets outside the code that hold an address
        rd, ds = secs.get(".rel.dyn"), secs.get(".dynsym")
        if self.static or not rd:
            return
        text_lo, text_hi = self.vaddr, self.vaddr + self.n * 8
        for i in range(rd["size"] // 16):
            r_off, info = struct.unpack_from("<QQ", self.d, rd["off"] + i * 16)
            typ, si = info & 0xFFFFFFFF, info >> 32
            in_text = text_lo <= r_off < text_hi
            pc = (r_off - text_lo) // 8
            if typ == R_64_32 and in_text and ds:
                shndx, value = struct.unpack_from("<HQ", self.d, ds["off"] + si * 24 + 6)
                self.reloc_calls[pc] = self._pc(value) if shndx and value else None
            elif typ in (R_RELATIVE, R_64_64):
                if in_text:
                    self.reloc_code.add(pc)
                else:
                    self.reloc_data.append(r_off)

    def _decode(self):
        d, n = self.d, self.n
        self.op = op = bytearray(n)
        self.succ = succ = [()] * n         # jump and fall-through targets
        self.call = {}                      # pc -> called pc
        self.callx = set()
        self.code_refs = {}                 # pc of the load -> function pc whose address it takes
        self.const = {}                     # pc -> (register, 64-bit constant) for lddw
        movs, pc = {}, 0
        while pc < n:
            o, regs, joff, imm = struct.unpack_from("<BBhi", d, self.start + pc * 8)
            op[pc] = o
            nxt = pc + 1
            if o == LDDW and not self.v2:
                hi = struct.unpack_from("<I", d, self.start + pc * 8 + 12)[0] if pc + 1 < n else 0
                self._constant(pc, regs & 15, (imm & 0xFFFFFFFF) | hi << 32)
                nxt = pc + 2
                succ[pc] = (nxt,) if nxt < n else ()
                pc = nxt
                continue
            cls = o & 7
            if o == EXIT:
                succ[pc] = ()
            elif o == JA:
                succ[pc] = self._in(pc + 1 + joff)
            elif o == CALL:
                succ[pc] = self._in(nxt)
                target = self._call_target(pc, regs >> 4, imm)
                if target is not None:
                    self.call[pc] = target
            elif o == CALLX:
                succ[pc] = self._in(nxt)
                self.callx.add(pc)
            elif cls == 5 or (cls == 6 and self.static):
                succ[pc] = self._in(nxt) + self._in(pc + 1 + joff)
            else:
                succ[pc] = self._in(nxt)
                if o in (MOV32, MOV64):
                    movs[regs & 15] = imm & 0xFFFFFFFF
                elif o == HOR64 and self.v2 and (regs & 15) in movs:
                    self._constant(pc, regs & 15, movs.pop(regs & 15) | (imm & 0xFFFFFFFF) << 32)
            pc = nxt

    def _in(self, pc):
        return (pc,) if 0 <= pc < self.n else ()

    def _constant(self, pc, reg, value):
        self.const[pc] = (reg, value)
        # In v0-v2 files only a relocated load is an address; in v3 addresses are final and lie above 2^32.
        if self.static or self.v2 or pc in self.reloc_code:
            t = self._pc(value) if (value >= REGION or pc in self.reloc_code) else None
            if t is not None:
                self.code_refs[pc] = t

    def _call_target(self, pc, src, imm):
        if pc in self.reloc_calls:
            return self.reloc_calls[pc]          # loader-resolved: internal target pc, or None for a syscall
        if src == 1:                              # bpf-to-bpf internal call, pc-relative (all SBPF versions)
            t = pc + 1 + imm
            return t if 0 <= t < self.n else None
        return None                               # src == 0: a syscall dispatched by hash (a leaf)

    def _data_refs(self):
        """Functions whose address sits in read-only data (vtables, function tables)."""
        refs = set()
        if self.static:
            end = self.start
            for off in range(end % 8, end - 7, 8):
                v = struct.unpack_from("<Q", self.d, off)[0]
                if v >= REGION:
                    t = self._pc(v)
                    if t is not None:
                        refs.add(t)
            return refs
        for off in self.reloc_data:
            if off + 8 > len(self.d):
                continue
            hi = struct.unpack_from("<I", self.d, off + 4)[0]     # legacy toolchains store the address here
            t = self._pc(hi or struct.unpack_from("<Q", self.d, off)[0])
            if t is not None:
                refs.add(t)
        return refs

    # --- search --------------------------------------------------------------------------------------------------
    def walk(self, roots, indirect, blocked=()):
        """All instructions reachable from `roots`. Returns {pc: previous pc}. `blocked` holds (from, to) edges."""
        prev = {r: None for r in roots}
        todo = deque(roots)
        opened, waiting = False, []
        succ, call = self.succ, self.call

        def visit(frm, to):
            if to not in prev and (frm, to) not in blocked:
                prev[to] = frm
                todo.append(to)

        while todo:
            pc = todo.popleft()
            for t in succ[pc]:
                visit(pc, t)
            t = call.get(pc)
            if t is not None:
                visit(pc, t)
            if indirect:
                if pc in self.callx and not opened:
                    opened = True
                    for t in self.data_refs:
                        visit(pc, t)
                    for frm, t in waiting:
                        visit(frm, t)
                t = self.code_refs.get(pc)
                if t is not None:
                    visit(pc, t) if opened else waiting.append((pc, t))
        return prev

    def ancestors(self, pc, indirect):
        """All instructions from which `pc` can be reached (one backward search)."""
        if not hasattr(self, "_rev"):
            self._rev = rev = {}
            for p, targets in enumerate(self.succ):
                for t in targets:
                    rev.setdefault(t, []).append(p)
            for p, t in self.call.items():
                rev.setdefault(t, []).append(p)
        pointers = (self.data_refs | set(self.code_refs.values())) if indirect else ()
        seen, todo, opened = {pc}, [pc], False
        while todo:
            q = todo.pop()
            back = self._rev.get(q, ())
            if q in pointers and not opened:
                opened = True
                back = list(back) + list(self.callx)
            for p in back:
                if p not in seen:
                    seen.add(p)
                    todo.append(p)
        return seen

    def functions(self):
        if not hasattr(self, "_funcs"):
            self._funcs = sorted({self.entry, *self.call.values(), *self.code_refs.values(), *self.data_refs})
        return self._funcs

    def function_of(self, pc):
        f = self.functions()
        return f[max(0, bisect_right(f, pc) - 1)]

    def _path(self, prev, pc):
        """Function starts from the entrypoint down to the function holding `pc`."""
        out = [pc]
        while prev[pc] is not None:
            p = prev[pc]
            if pc not in self.succ[p]:         # a call (or an indirect edge), not a jump
                out.append(p)
            pc = p
        return [self.function_of(p) for p in reversed(out)]

    def equality_edges(self):
        """(from, to, constant) for branches taken when a register equals a 64-bit constant (instruction tags)."""
        out = []
        for pc in range(self.n):
            o = self.op[pc]
            if o not in (0x1D, 0x5D):          # jeq / jne, register form
                continue
            regs, joff = struct.unpack_from("<Bh", self.d, self.start + pc * 8 + 1)
            value = self._reg_constant(pc, regs & 15)
            if value is None:
                value = self._reg_constant(pc, regs >> 4)
            if value is None or value < REGION:
                continue
            to = pc + 1 + joff if o == 0x1D else pc + 1
            if 0 <= to < self.n:
                out.append((pc, to, value))
        return out

    def _reg_constant(self, pc, reg, back=12):
        """Value of `reg` at `pc` when a 64-bit load set it a few instructions earlier in the same straight run."""
        p = pc - 1
        for _ in range(back):
            if p < 0:
                return None
            if p not in self.const and p - 1 in self.const:
                p -= 1                          # second half of an lddw
            if p in self.const and self.const[p][0] == reg:
                return self.const[p][1]
            o, regs = self.op[p], self.d[self.off(p) + 1]
            if o in (CALL, CALLX, EXIT, JA):
                return None
            if (o & 7) in (0, 1, 4, 7) and (regs & 15) == reg and p not in self.const:
                return None                     # overwritten by something we do not track
            p -= 1
        return None


def split_id_check(site, program_id: bytes):
    """Take the program's check of its own id out of site.gates. Programs commonly compare their 32-byte id, as four
    64-bit words, near the entrypoint before nearly everything else, so it says nothing about one call site."""
    words = {int.from_bytes(program_id[i:i + 8], "little") for i in range(0, 32, 8)}
    if words <= set(site.gates):
        site.id_check = True
        site.gates = [g for g in site.gates if g not in words]
        site.ungated = not site.gates
    return site


def analyse(d: bytes, offsets):
    """Reachability of the call instructions at the given file offsets. Returns (stats, [Site])."""
    g = CodeGraph(d)
    direct = g.walk([g.entry], indirect=False)
    full = g.walk([g.entry], indirect=True)
    gate_edge = None
    sites = []
    for off in offsets:
        pc = g.pc_of_offset(off)
        if pc in direct:
            status, prev = DIRECT, direct
        elif pc in full:
            status, prev = INDIRECT, full
        else:
            sites.append(Site(off, NOT_REACHED))
            continue
        if gate_edge is None:
            gate_edge = {(a, b): v for a, b, v in g.equality_edges()}
        ind = status == INDIRECT
        # equality-branch edges that lie on this concrete entrypoint->site path
        path_edges = []
        q = pc
        while prev[q] is not None:
            path_edges.append((prev[q], q))
            q = prev[q]
        on_path = [(e, gate_edge[e]) for e in path_edges if e in gate_edge]
        # a gate dominates the site if removing that one edge disconnects it from the entrypoint
        dominators = [v for e, v in on_path if pc not in g.walk([g.entry], indirect=ind, blocked={e})]
        sites.append(Site(off, status, [g.off(f) for f in g._path(prev, pc)],
                          sorted(set(dominators)), ungated=not dominators))
    stats = {"instructions": g.n, "reached_direct": len(direct), "reached_any": len(full),
             "indirect_calls": len(g.callx), "function_pointers": len(g.data_refs | set(g.code_refs.values()))}
    return stats, sites
