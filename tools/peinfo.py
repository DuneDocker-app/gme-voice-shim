"""Minimal read-only PE inspector: exports, imports, delay imports, signature presence."""
import struct
import sys


class PE:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.d = f.read()
        d = self.d
        e = struct.unpack_from("<I", d, 0x3C)[0]
        assert d[e:e + 4] == b"PE\0\0"
        self.nsec = struct.unpack_from("<H", d, e + 6)[0]
        optsz = struct.unpack_from("<H", d, e + 20)[0]
        opt = e + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        self.is64 = magic == 0x20B
        ddoff = opt + (112 if self.is64 else 96)
        self.dirs = [struct.unpack_from("<II", d, ddoff + 8 * i) for i in range(16)]
        so = opt + optsz
        self.secs = []
        for i in range(self.nsec):
            name = d[so + 40 * i:so + 40 * i + 8].rstrip(b"\0").decode(errors="replace")
            vsz, va, rsz, raw = struct.unpack_from("<IIII", d, so + 40 * i + 8)
            self.secs.append((name, va, max(vsz, rsz), raw, rsz))

    def off(self, rva):
        for _, va, sz, raw, rsz in self.secs:
            if va <= rva < va + sz:
                return raw + (rva - va)
        return None

    def cstr(self, rva):
        o = self.off(rva)
        if o is None:
            return "?"
        end = self.d.index(b"\0", o)
        return self.d[o:end].decode(errors="replace")

    def exports(self):
        rva, sz = self.dirs[0]
        if not rva:
            return []
        o = self.off(rva)
        nnames, faddr, naddr, oaddr = struct.unpack_from("<IIII", self.d, o + 24)[0:1] + struct.unpack_from("<III", self.d, o + 28)
        nnames = struct.unpack_from("<I", self.d, o + 24)[0]
        out = []
        for i in range(nnames):
            nrva = struct.unpack_from("<I", self.d, self.off(naddr) + 4 * i)[0]
            out.append(self.cstr(nrva))
        return out

    def _thunks(self, rva):
        names = []
        if not rva:
            return names
        o = self.off(rva)
        step, fmt, flag = (8, "<Q", 1 << 63) if self.is64 else (4, "<I", 1 << 31)
        while True:
            v = struct.unpack_from(fmt, self.d, o)[0]
            if v == 0:
                break
            if v & flag:
                names.append("#ord%d" % (v & 0xFFFF))
            else:
                names.append(self.cstr((v & 0x7FFFFFFF) + 2))
            o += step
        return names

    def imports(self):
        out = {}
        rva, _ = self.dirs[1]
        if rva:
            o = self.off(rva)
            while True:
                oft, _, _, name, ft = struct.unpack_from("<IIIII", self.d, o)
                if name == 0:
                    break
                out.setdefault(self.cstr(name), []).extend(self._thunks(oft or ft))
                o += 20
        rva, _ = self.dirs[13]
        if rva:
            o = self.off(rva)
            while True:
                vals = struct.unpack_from("<8I", self.d, o)
                if vals[1] == 0:
                    break
                out.setdefault("[delay] " + self.cstr(vals[1]), []).extend(self._thunks(vals[4]))
                o += 32
        return out

    def signed(self):
        return self.dirs[4][1] > 0


def main():
    mode, path = sys.argv[1], sys.argv[2]
    pe = PE(path)
    if mode == "exports":
        for n in pe.exports():
            print(n)
    elif mode == "imports":
        filt = sys.argv[3].lower() if len(sys.argv) > 3 else None
        for dll, fns in pe.imports().items():
            if filt and filt not in dll.lower():
                continue
            print("== %s (%d)" % (dll, len(fns)))
            for fn in fns:
                print("  " + fn)
    elif mode == "dlls":
        for dll, fns in pe.imports().items():
            print("%s (%d)" % (dll, len(fns)))
    elif mode == "exportkinds":
        rva, sz = pe.dirs[0]
        o = pe.off(rva)
        nnames, faddr, naddr, oaddr = struct.unpack_from("<IIII", pe.d, o + 24)
        for i in range(nnames):
            name = pe.cstr(struct.unpack_from("<I", pe.d, pe.off(naddr) + 4 * i)[0])
            ordi = struct.unpack_from("<H", pe.d, pe.off(oaddr) + 2 * i)[0]
            frva = struct.unpack_from("<I", pe.d, pe.off(faddr) + 4 * ordi)[0]
            if rva <= frva < rva + sz:
                kind = "FORWARD " + pe.cstr(frva)
            else:
                kind = next((s[0] for s in pe.secs if s[1] <= frva < s[1] + s[2]), "?")
            print("%s %s" % (kind, name))
    elif mode == "signed":
        print("authenticode directory present:", pe.signed())


if __name__ == "__main__":
    main()
