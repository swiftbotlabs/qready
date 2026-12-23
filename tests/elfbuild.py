"""Build tiny synthetic SBPF ELF files for tests (positive and negative controls)."""
import struct

from qready.util import murmur3_32


def ins(op, dst=0, src=0, off=0, imm=0):
    return struct.pack("<BBhi", op, (src << 4) | dst, off, imm if imm < 2 ** 31 else imm - 2 ** 32)


def mov_r1(imm):
    return ins(0xB7, dst=1, imm=imm)


def lddw(dst, value):
    lo, hi = value & 0xFFFFFFFF, value >> 32
    return ins(0x18, dst=dst, imm=lo) + ins(0x00, imm=hi)


def lddw_key(key: bytes):
    """Load a 32-byte key as four 64-bit constants, as rustc does for Pubkey comparisons."""
    return b"".join(lddw(2, int.from_bytes(key[i:i + 8], "little")) for i in range(0, 32, 8))


def static_call(name):
    return ins(0x85, imm=murmur3_32(name.encode()))


EXIT = ins(0x95)


def build(text: bytes, rodata: bytes = b"", dyn_calls=(), e_flags=0, text_addr=0x120):
    """dyn_calls: list of (text_offset, syscall_name) for v0-style relocated calls (imm = -1)."""
    text = bytearray(text)
    for off, _ in dyn_calls:
        text[off:off + 8] = ins(0x85, imm=0xFFFFFFFF)
    names = sorted({n for _, n in dyn_calls})
    dynstr = b"\0" + b"".join(n.encode() + b"\0" for n in names)
    name_off = {}
    pos = 1
    for n in names:
        name_off[n] = pos
        pos += len(n) + 1
    dynsym = b"\0" * 24 + b"".join(struct.pack("<IBBHQQ", name_off[n], 0x10, 0, 0, 0, 0) for n in names)
    sym_index = {n: i + 1 for i, n in enumerate(names)}

    shstr = b"\0.text\0.rodata\0.dynsym\0.dynstr\0.rel.dyn\0.shstrtab\0"
    sh_name = {n: shstr.index(n.encode() + b"\0") for n in (".text", ".rodata", ".dynsym", ".dynstr", ".rel.dyn",
                                                             ".shstrtab")}
    TEXT_ADDR = text_addr
    body = bytearray(b"\0" * 64)
    def put(data, align=8):
        while len(body) % align:
            body.append(0)
        o = len(body)
        body.extend(data)
        return o
    t_off = put(bytes(text))
    r_off = put(rodata)
    reldyn = b"".join(struct.pack("<QQ", TEXT_ADDR + off, (sym_index[n] << 32) | 10) for off, n in dyn_calls)
    ds_off = put(dynsym) if names else 0
    dstr_off = put(dynstr) if names else 0
    rel_off = put(reldyn) if dyn_calls else 0
    shs_off = put(shstr)
    secs = [(0, 0, 0, 0, 0, 0, 0, 0)]
    secs.append((sh_name[".text"], 1, 0x6, TEXT_ADDR, t_off, len(text), 0, 0))
    secs.append((sh_name[".rodata"], 1, 0x2, 0, r_off, len(rodata), 0, 0))
    if names:
        secs.append((sh_name[".dynsym"], 11, 0x2, 0, ds_off, len(dynsym), 4, 24))
        secs.append((sh_name[".dynstr"], 3, 0x2, 0, dstr_off, len(dynstr), 0, 0))
    if dyn_calls:
        secs.append((sh_name[".rel.dyn"], 9, 0x2, 0, rel_off, len(reldyn), 3, 16))
    secs.append((sh_name[".shstrtab"], 3, 0, 0, shs_off, len(shstr), 0, 0))
    while len(body) % 8:
        body.append(0)
    shoff = len(body)
    for (nm, typ, flags, addr, off, size, link, entsize) in secs:
        body.extend(struct.pack("<IIQQQQIIQQ", nm, typ, flags, addr, off, size, link, 0, 8, entsize))
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    hdr += struct.pack("<HHIQQQIHHHHHH", 3, 263, 1, TEXT_ADDR, 0, shoff, e_flags, 64, 56, 0, 64, len(secs),
                       len(secs) - 1)
    body[0:64] = hdr
    return bytes(body)


def call_rel(target_off, from_off):
    """A bpf-to-bpf internal CALL (src=1), pc-relative, from `from_off` to `target_off`."""
    imm = (target_off - from_off) // 8 - 1
    return ins(0x85, src=1, imm=imm)


def callx(reg):
    return ins(0x8D, dst=reg)
