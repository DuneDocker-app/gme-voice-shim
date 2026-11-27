"""Find x64 instructions in a PE's .text that reference a target RVA (RIP-relative or direct
call/jmp), and print each with the start of its enclosing function (after int3 padding).

Usage: python -I xref.py <dll> <rva-hex> [<rva-hex> ...]
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from peinfo import PE  # noqa: E402

import capstone  # noqa: E402


def main():
    pe = PE(sys.argv[1])
    targets = {int(a, 16) for a in sys.argv[2:]}
    text = next(s for s in pe.secs if s[0] == ".text")
    _, va, size, raw, rsz = text
    code = pe.d[raw:raw + rsz]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    md.skipdata = True
    for ins in md.disasm(code, va):
        hit = None
        try:
            ops = ins.operands
        except capstone.CsError:  # skipped data bytes have no operands
            continue
        for op in ops:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if t in targets:
                    hit = t
            elif op.type == capstone.x86.X86_OP_IMM and ins.mnemonic in ("call", "jmp") and op.imm in targets:
                hit = op.imm
        if hit is None:
            continue
        # Enclosing function: scan back for int3 padding.
        o = raw + (ins.address - va)
        start = o
        while start > raw and pe.d[start - 1] != 0xCC:
            start -= 1
        print("0x%x  %-8s %-40s ; target 0x%x, function starts near 0x%x"
              % (ins.address, ins.mnemonic, ins.op_str, hit, va + (start - raw)))


if __name__ == "__main__":
    main()
