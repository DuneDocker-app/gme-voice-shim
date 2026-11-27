"""Disassemble x64 functions in a PE file, annotating strings, imports and exports.

Usage: python -I disasm.py <dll> <target> [<target> ...] [--max N]
A target is a hex RVA (e.g. 2160) or an export name. Needs capstone (pip install capstone).
Disassembly stops at the first ret/int3/jmp-out after the start, or after --max instructions.
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peinfo import PE  # noqa: E402

import capstone  # noqa: E402


def image_base(pe):
    e = struct.unpack_from("<I", pe.d, 0x3C)[0]
    return struct.unpack_from("<Q", pe.d, e + 24 + 24)[0]


def import_slots(pe):
    """Map IAT slot RVA -> 'dll!name' (normal and delay imports)."""
    out = {}

    def walk(names_rva, iat_rva, dll):
        if not names_rva or not iat_rva:
            return
        o = pe.off(names_rva)
        k = 0
        while True:
            v = struct.unpack_from("<Q", pe.d, o + 8 * k)[0]
            if v == 0:
                break
            name = "#%d" % (v & 0xFFFF) if v >> 63 else pe.cstr((v & 0x7FFFFFFF) + 2)
            out[iat_rva + 8 * k] = "%s!%s" % (dll, name)
            k += 1

    rva, _ = pe.dirs[1]
    if rva:
        o = pe.off(rva)
        while True:
            oft, _, _, name, ft = struct.unpack_from("<IIIII", pe.d, o)
            if name == 0:
                break
            walk(oft or ft, ft, pe.cstr(name))
            o += 20
    rva, _ = pe.dirs[13]
    if rva:
        o = pe.off(rva)
        while True:
            vals = struct.unpack_from("<8I", pe.d, o)
            if vals[1] == 0:
                break
            walk(vals[4], vals[3], pe.cstr(vals[1]))
            o += 32
    return out


def export_map(pe):
    rva, _ = pe.dirs[0]
    out = {}
    if not rva:
        return out
    o = pe.off(rva)
    nnames, faddr, naddr, oaddr = struct.unpack_from("<IIII", pe.d, o + 24)
    for i in range(nnames):
        name = pe.cstr(struct.unpack_from("<I", pe.d, pe.off(naddr) + 4 * i)[0])
        ordi = struct.unpack_from("<H", pe.d, pe.off(oaddr) + 2 * i)[0]
        out[struct.unpack_from("<I", pe.d, pe.off(faddr) + 4 * ordi)[0]] = name
    return out


def string_at(pe, rva):
    o = pe.off(rva)
    if o is None:
        return None
    d = pe.d
    n = 0
    while o + n < len(d) and 0x20 <= d[o + n] < 0x7F and n < 120:
        n += 1
    if n >= 3 and o + n < len(d) and d[o + n] == 0:
        return '"%s"' % d[o:o + n].decode()
    n = 0
    while o + 2 * n + 1 < len(d) and 0x20 <= d[o + 2 * n] < 0x7F and d[o + 2 * n + 1] == 0 and n < 120:
        n += 1
    if n >= 3:
        return 'L"%s"' % d[o:o + 2 * n].decode("utf-16le")
    return None


def main():
    args = sys.argv[1:]
    limit = 160
    if "--max" in args:
        i = args.index("--max")
        limit = int(args[i + 1])
        del args[i:i + 2]
    pe = PE(args[0])
    base = image_base(pe)
    imports = import_slots(pe)
    exports = export_map(pe)
    by_name = {v: k for k, v in exports.items()}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    for t in args[1:]:
        start = by_name[t] if t in by_name else int(t, 16)
        print("=== %s rva 0x%x%s" % (t, start, " (" + exports[start] + ")" if start in exports else ""))
        o = pe.off(start)
        code = pe.d[o:o + 16 * limit]
        count = 0
        for ins in md.disasm(code, start):
            note = ""
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    tgt = ins.address + ins.size + op.mem.disp
                    if tgt in imports:
                        note = imports[tgt]
                    elif tgt in exports:
                        note = "export " + exports[tgt]
                    else:
                        s = string_at(pe, tgt)
                        note = s if s else "rva 0x%x" % tgt
                elif op.type == capstone.x86.X86_OP_IMM and ins.mnemonic in ("call", "jmp") or (
                        op.type == capstone.x86.X86_OP_IMM and ins.mnemonic.startswith("j")):
                    tgt = op.imm
                    note = ("-> " + exports[tgt]) if tgt in exports else ("-> 0x%x" % tgt)
            print("  %6x  %-8s %-44s %s" % (ins.address, ins.mnemonic, ins.op_str, ("; " + note) if note else ""))
            count += 1
            if ins.mnemonic == "int3" or count >= limit:
                break
            if ins.mnemonic == "ret" and count > 1:
                break
        print()


if __name__ == "__main__":
    main()
