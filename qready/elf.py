"""Minimal SBPF ELF reader: syscall imports (dynamic and static), call sites, 64-bit constants.

Only reads bytes. Nothing in the program is executed.
"""
import struct
from dataclasses import dataclass, field

from .util import murmur3_32

# Every syscall name the Solana SDK defines (solana-define-syscall, Dec 2026) plus a few legacy ones.
KNOWN_SYSCALLS = [
    "abort", "sol_panic_", "sol_log_", "sol_log_64_", "sol_log_compute_units_", "sol_log_pubkey", "sol_log_data",
    "sol_sha256", "sol_keccak256", "sol_blake3", "sol_sha512", "sol_keccak_p1600", "sol_poseidon",
    "sol_secp256k1_recover", "sol_big_mod_exp",
    "sol_alt_bn128_group_op", "sol_alt_bn128_compression",
    "sol_curve_validate_point", "sol_curve_group_op", "sol_curve_multiscalar_mul", "sol_curve_pairing_map",
    "sol_curve_decompress",
    "sol_create_program_address", "sol_try_find_program_address",
    "sol_invoke_signed_c", "sol_invoke_signed_rust", "sol_invoke_signed_v2",
    "sol_get_clock_sysvar", "sol_get_epoch_schedule_sysvar", "sol_get_fees_sysvar", "sol_get_rent_sysvar",
    "sol_get_last_restart_slot", "sol_get_epoch_rewards_sysvar", "sol_get_sysvar", "sol_get_epoch_stake",
    "sol_get_leader", "sol_get_processed_sibling_instruction", "sol_get_stack_height",
    "sol_set_return_data", "sol_get_return_data", "sol_remaining_compute_units",
    "sol_memcpy_", "sol_memmove_", "sol_memcmp_", "sol_memset_", "sol_alloc_free_",
]
HASH_TO_SYSCALL = {murmur3_32(n.encode()): n for n in KNOWN_SYSCALLS}

R_BPF_64_32 = 10
OP_CALL, OP_LDDW, OP_MOV64_IMM, OP_MOV32_IMM, OP_HOR64_IMM, OP_EXIT = 0x85, 0x18, 0xB7, 0xB4, 0xF7, 0x95


class ElfError(ValueError):
    pass


@dataclass
class CallSite:
    name: str
    offset: int          # byte offset of the call instruction in the file
    how: str             # "relocation" or "static hash"
    r1_imm: int | None = None  # first argument if it is a constant set just before the call


@dataclass
class Program:
    size: int
    machine: int
    e_flags: int
    sbpf_version: str
    imports: set = field(default_factory=set)        # syscall names named in .dynsym / .dynstr
    calls: list = field(default_factory=list)        # CallSite
    constants64: set = field(default_factory=set)    # 64-bit immediates built in code
    raw: bytes = b""

    def calls_to(self, name):
        return [c for c in self.calls if c.name == name]

    def uses(self, name):
        return name in self.imports or any(c.name == name for c in self.calls)

    def contains_key(self, key: bytes):
        """Where a 32-byte key appears: as raw bytes (rodata) or as four 64-bit code constants."""
        if key in self.raw:
            return "raw bytes at file offset 0x%x" % self.raw.index(key)
        chunks = [int.from_bytes(key[i:i + 8], "little") for i in range(0, 32, 8)]
        if all(c in self.constants64 for c in chunks):
            return "four 64-bit constants in code"
        return None


SEC_BEGIN, SEC_END = b"=======BEGIN SECURITY.TXT V1=======\0", b"=======END SECURITY.TXT V1======="


def security_txt(d: bytes):
    """The program's embedded security.txt (solana-security-txt), as a dict, or None."""
    i = d.find(SEC_BEGIN)
    if i < 0:
        return None
    j = d.find(SEC_END, i)
    if j < 0 or j - i > 16384:
        return None
    parts = d[i + len(SEC_BEGIN):j].split(b"\0")
    out = {}
    for k, v in zip(parts[0::2], parts[1::2]):
        k = k.decode("utf-8", "replace").strip()
        if k and len(k) < 40:
            out[k] = v.decode("utf-8", "replace").strip()[:500]
    return out or None


def _sections(d):
    shoff, = struct.unpack_from("<Q", d, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x3A)
    if shoff == 0 or shnum == 0 or shoff + shnum * shentsize > len(d):
        return {}
    raw = []
    for i in range(shnum):
        name, typ, flags, addr, off, size, link, info, align, entsize = struct.unpack_from(
            "<IIQQQQIIQQ", d, shoff + i * shentsize)
        raw.append((name, typ, flags, addr, off, size, link, entsize))
    if shstrndx >= len(raw):
        return {}
    stroff = raw[shstrndx][4]
    out = {}
    for (name, typ, flags, addr, off, size, link, entsize) in raw:
        end = d.find(b"\0", stroff + name)
        nm = d[stroff + name:end].decode("latin-1") if end >= 0 else ""
        out.setdefault(nm, dict(type=typ, flags=flags, addr=addr, off=off, size=size, link=link, entsize=entsize))
    return out


def _exec_ranges(d, secs):
    """File ranges that hold bytecode: executable sections, else executable PT_LOAD segments."""
    ranges = [(s["off"], s["off"] + s["size"]) for s in secs.values()
              if s["flags"] & 0x4 and s["type"] == 1 and s["size"] > 0]  # SHF_EXECINSTR, SHT_PROGBITS
    if ranges:
        return ranges, secs
    phoff, = struct.unpack_from("<Q", d, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", d, 0x36)
    for i in range(phnum):
        p_type, p_flags, p_off, p_vaddr, p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", d, phoff + i * phentsize)
        if p_type == 1 and p_flags & 1 and p_filesz:
            ranges.append((p_off, min(len(d), p_off + p_filesz)))
    return ranges, secs


def _r1_before(d, start, off, max_back=24):
    """Constant loaded into r1 shortly before the call at `off`, if any."""
    pos = off - 8
    steps = 0
    while pos >= start and steps < max_back:
        op, regs = d[pos], d[pos + 1]
        dst = regs & 0x0F
        if op in (OP_CALL, OP_EXIT):
            return None
        if dst == 1 and op in (OP_MOV64_IMM, OP_MOV32_IMM):
            return struct.unpack_from("<i", d, pos + 4)[0] & 0xFFFFFFFF
        if dst == 1 and (op & 0x07) in (0x00, 0x01, 0x04, 0x07):
            return None  # r1 written by another load or ALU op: value unknown
        pos -= 8
        steps += 1
    return None


def parse(d: bytes) -> Program:
    if len(d) < 64 or d[:4] != b"\x7fELF":
        raise ElfError("not an ELF file")
    if d[4] != 2 or d[5] != 1:
        raise ElfError("not a 64-bit little-endian ELF")
    machine, = struct.unpack_from("<H", d, 0x12)
    e_flags, = struct.unpack_from("<I", d, 0x30)
    if machine not in (247, 263):  # EM_BPF, EM_SBPF
        raise ElfError("ELF machine %d is not BPF/SBPF" % machine)
    version = {0: "v0 (legacy)", 1: "v1", 2: "v2", 3: "v3", 0x20: "v0 (legacy, dynamic frames)"}.get(e_flags,
                                                                                                         "e_flags=%#x" % e_flags)
    prog = Program(size=len(d), machine=machine, e_flags=e_flags, sbpf_version=version, raw=d)
    secs = _sections(d)

    # 1. Dynamic imports (SBPF v0-v2): undefined symbols in .dynsym, plus R_BPF_64_32 call relocations.
    syms = []
    if ".dynsym" in secs and ".dynstr" in secs:
        ds, dstr = secs[".dynsym"], secs[".dynstr"]
        for i in range(ds["size"] // 24):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", d, ds["off"] + i * 24)
            end = d.find(b"\0", dstr["off"] + st_name)
            nm = d[dstr["off"] + st_name:end].decode("latin-1")
            syms.append((nm, st_shndx))
            if st_shndx == 0 and nm:
                prog.imports.add(nm)
    ranges, _ = _exec_ranges(d, secs)
    text = secs.get(".text")
    if ".rel.dyn" in secs and syms:
        rd = secs[".rel.dyn"]
        for i in range(rd["size"] // 16):
            r_offset, r_info = struct.unpack_from("<QQ", d, rd["off"] + i * 16)
            typ, si = r_info & 0xFFFFFFFF, r_info >> 32
            if typ != R_BPF_64_32 or si >= len(syms) or syms[si][1] != 0:
                continue
            fo = r_offset
            if text and text["addr"] <= r_offset < text["addr"] + text["size"]:
                fo = r_offset - text["addr"] + text["off"]
            nm = syms[si][0]
            start = text["off"] if text else 0
            r1 = _r1_before(d, start, fo) if 0 <= fo < len(d) - 8 else None
            prog.calls.append(CallSite(nm, fo, "relocation", r1))

    # 2. Static syscalls (SBPF v3, SIMD-0178): call imm = murmur3_32(name), src reg 0.
    #    Also collect 64-bit constants (lddw, or mov32 + hor64 on v2+).
    for start, end in ranges:
        end -= (end - start) % 8
        last_mov = {}
        pos = start
        while pos < end:
            op, regs = d[pos], d[pos + 1]
            imm = struct.unpack_from("<I", d, pos + 4)[0]
            if op == OP_CALL and (regs >> 4) == 0 and imm in HASH_TO_SYSCALL:
                nm = HASH_TO_SYSCALL[imm]
                prog.calls.append(CallSite(nm, pos, "static hash", _r1_before(d, start, pos)))
            elif op == OP_LDDW and pos + 16 <= end:
                hi = struct.unpack_from("<I", d, pos + 12)[0]
                prog.constants64.add(imm | (hi << 32))
                pos += 16
                continue
            elif op in (OP_MOV32_IMM, OP_MOV64_IMM):
                last_mov[regs & 0x0F] = imm
            elif op == OP_HOR64_IMM and (regs & 0x0F) in last_mov:
                prog.constants64.add(last_mov.pop(regs & 0x0F) | (imm << 32))
            pos += 8
    return prog
