"""Port of dexfile-cli RecoverCommandTest.strip (MISSING): zero a method's code_off uleb in place, length kept."""
import struct, sys
def uleb(d, at):
    v = s = 0
    while True:
        b = d[at]; at += 1; v |= (b & 0x7F) << s; s += 7
        if b < 0x80: return v, at
def names(d):
    sids_off, = struct.unpack_from("<I", d, 60); tids_off, = struct.unpack_from("<I", d, 68); mids_off, = struct.unpack_from("<I", d, 92)
    def s(i):
        off, = struct.unpack_from("<I", d, sids_off + 4*i); _, at = uleb(d, off); return d[at:d.index(0, at)].decode()
    return lambda m: s(struct.unpack_from("<I", d, mids_off + 8*m + 4)[0])
src, dst, *wanted = sys.argv[1:]
d = bytearray(open(src, "rb").read()); name = names(d)
ncls, = struct.unpack_from("<I", d, 96); defs, = struct.unpack_from("<I", d, 100); n = 0
for c in range(ncls):
    at, = struct.unpack_from("<I", d, defs + 32*c + 24); counts = []
    for _ in range(4): v, at = uleb(d, at); counts.append(v)
    for _ in range(2*(counts[0]+counts[1])): _, at = uleb(d, at)
    for run in (2, 3):
        idx = 0
        for _ in range(counts[run]):
            v, at = uleb(d, at); idx += v; _, code = uleb(d, at); off, end = uleb(d, code); at = end
            if name(idx) in wanted:
                n += 1
                for b in range(code, end): d[b] = (0x80 if b < end - 1 else 0)
assert n == len(wanted), n
open(dst, "wb").write(d)
