"""Read MSVC x64 vtables from a PE file: RTTI class name, base classes and method targets.

Usage: python -I vtables.py <dll> <vtable-rva-hex> [<vtable-rva-hex> ...]
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peinfo import PE  # noqa: E402


def image_base(pe):
    e = struct.unpack_from("<I", pe.d, 0x3C)[0]
    return struct.unpack_from("<Q", pe.d, e + 24 + 24)[0]


def sec_of(pe, rva):
    for name, va, sz, _, _ in pe.secs:
        if va <= rva < va + sz:
            return name
    return None


def q(pe, rva):
    o = pe.off(rva)
    return None if o is None else struct.unpack_from("<Q", pe.d, o)[0]


def d32(pe, rva):
    o = pe.off(rva)
    return None if o is None else struct.unpack_from("<I", pe.d, o)[0]


def rtti(pe, base, vt_rva):
    col_va = q(pe, vt_rva - 8)
    if not col_va:
        return None, []
    col = col_va - base
    sig = d32(pe, col)
    td_rva = d32(pe, col + 12)
    chd_rva = d32(pe, col + 16)
    if sig != 1 or not td_rva:
        return None, []
    name = pe.cstr(td_rva + 16)
    bases = []
    if chd_rva:
        n = d32(pe, chd_rva + 8)
        arr = d32(pe, chd_rva + 12)
        for i in range(min(n or 0, 16)):
            bcd = d32(pe, arr + 4 * i)
            btd = d32(pe, bcd)
            bases.append(pe.cstr(btd + 16))
    return name, bases


def main():
    pe = PE(sys.argv[1])
    base = image_base(pe)
    for arg in sys.argv[2:]:
        vt = int(arg, 16)
        name, bases = rtti(pe, base, vt)
        print("vtable rva 0x%x  class %s" % (vt, name))
        if bases:
            print("  bases: " + ", ".join(bases))
        i = 0
        while i < 64:
            v = q(pe, vt + 8 * i)
            if not v or v < base:
                break
            t = v - base
            if sec_of(pe, t) != ".text":
                break
            o = pe.off(t)
            head = pe.d[o:o + 12].hex()
            print("  [%2d] rva 0x%x  bytes %s" % (i, t, head))
            i += 1
        print("  %d methods" % i)


main()
