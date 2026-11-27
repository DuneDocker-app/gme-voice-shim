"""Print unique ASCII and UTF-16LE strings in a file matching a regex (read-only, streamed)."""
import re
import sys

path, pattern = sys.argv[1], sys.argv[2]
rx = re.compile(pattern)
ascii_rx = re.compile(rb"[\x20-\x7e]{5,}")
wide_rx = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
seen = set()
chunk = 64 * 1024 * 1024
overlap = 4096
with open(path, "rb") as f:
    prev = b""
    while True:
        data = f.read(chunk)
        if not data:
            break
        buf = prev + data
        for m in ascii_rx.finditer(buf):
            s = m.group().decode()
            if rx.search(s):
                seen.add(s)
        for m in wide_rx.finditer(buf):
            s = m.group().decode("utf-16le")
            if rx.search(s):
                seen.add("[W] " + s)
        prev = buf[-overlap:]
for s in sorted(seen):
    print(s)
