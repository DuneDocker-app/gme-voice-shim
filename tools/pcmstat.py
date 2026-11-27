"""Per-second level and pitch of a raw 16-bit little-endian PCM dump.

Usage: python -I pcmstat.py <file.pcm> [--rate 48000] [--channels 2] [--seconds 20]
Prints, per second: RMS, peak and the zero-crossing frequency of channel 0, which reads
about 440 Hz for the proxy's test tone.
"""
import math
import struct
import sys


def main():
    args = sys.argv[1:]
    opts = {"--rate": 48000, "--channels": 2, "--seconds": 20}
    for k in list(opts):
        if k in args:
            i = args.index(k)
            opts[k] = int(args[i + 1])
            del args[i:i + 2]
    rate, ch, maxs = opts["--rate"], opts["--channels"], opts["--seconds"]
    with open(args[0], "rb") as f:
        data = f.read()
    n = len(data) // 2
    samples = struct.unpack("<%dh" % n, data[:2 * n])
    frames = n // ch
    print("%s: %d bytes, %.1f s at %d Hz x%d" % (args[0], len(data), frames / rate, rate, ch))
    for s in range(min(maxs, frames // rate + 1)):
        seg = samples[s * rate * ch:(s + 1) * rate * ch]
        if not seg:
            break
        c0 = seg[0::ch]
        rms = math.sqrt(sum(v * v for v in seg) / len(seg))
        peak = max(abs(v) for v in seg)
        zc = sum(1 for i in range(1, len(c0)) if (c0[i] < 0) != (c0[i - 1] < 0))
        hz = zc / 2 * rate / len(c0) if c0 else 0
        print("  t=%2ds  rms=%7.1f  peak=%6d  ~%6.1f Hz" % (s, rms, peak, hz))


if __name__ == "__main__":
    main()
