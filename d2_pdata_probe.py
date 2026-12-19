#!/usr/bin/env python3
"""Probe the LIVE game image's PE exception directory (.pdata) via /proc/pid/mem.

Reads only.  Answers the run-223 question: does the decrypted image have a
RUNTIME_FUNCTION covering the demapped-section fetch fault rip 0x14807257c,
and does its UNWIND_INFO carry an exception handler (UNW_FLAG_EHANDLER)?

usage: python3 d2_pdata_probe.py PID [RIP]
"""
import struct
import sys

IMAGE = 0x140000000
DEFAULT_RIP = 0x14807257C


def mem_read(pid, addr, size):
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as f:
        f.seek(addr)
        return f.read(size)


def main():
    pid = int(sys.argv[1])
    rip = int(sys.argv[2], 16) if len(sys.argv) > 2 else DEFAULT_RIP
    rva = rip - IMAGE

    hdr = mem_read(pid, IMAGE, 0x1000)
    if hdr[:2] != b"MZ":
        print(f"no MZ at {IMAGE:#x}: {hdr[:8].hex()}")
        return
    e = struct.unpack_from("<I", hdr, 0x3C)[0]
    if hdr[e:e + 4] != b"PE\0\0":
        print(f"no PE at +{e:#x}")
        return
    coff = e + 4
    nsec = struct.unpack_from("<H", hdr, coff + 2)[0]
    optsz = struct.unpack_from("<H", hdr, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", hdr, opt)[0]
    pe32p = magic == 0x20B
    ddoff = opt + (112 if pe32p else 96)
    er, es = struct.unpack_from("<II", hdr, ddoff + 8 * 2)  # exception dir
    print(f"image base {IMAGE:#x} pe32+={pe32p} exception dir rva={er:#x} size={es:#x}")

    secs = []
    sec0 = opt + optsz
    for i in range(nsec):
        o = sec0 + 40 * i
        name = hdr[o:o + 8].rstrip(b"\0").decode(errors="replace")
        vsz, va = struct.unpack_from("<II", hdr, o + 8)
        secs.append((name, va, vsz))
        print(f"  {name:10s} va={va:#010x} vsz={vsz:#010x}")

    def which(r):
        for name, va, vsz in secs:
            if va <= r < va + vsz:
                return name
        return "?"

    print(f"fault rva {rva:#x} lives in section {which(rva)}")

    if not er or not es:
        print("NO exception directory in the live image")
        return

    pdata = mem_read(pid, IMAGE + er, es)
    n = len(pdata) // 12
    lo, hi = 0, n
    found = None
    while lo < hi:
        mid = (lo + hi) // 2
        beg, end, unw = struct.unpack_from("<III", pdata, 12 * mid)
        if rva < beg:
            hi = mid
        elif rva >= end:
            lo = mid + 1
        else:
            found = (beg, end, unw)
            break
    first = struct.unpack_from("<III", pdata, 0)
    last = struct.unpack_from("<III", pdata, 12 * (n - 1))
    print(f"RUNTIME_FUNCTIONs: {n}, coverage {first[0]:#x}..{last[1]:#x}")

    if not found:
        print(f"NO RUNTIME_FUNCTION covers rva {rva:#x} (rip {rip:#x})")
        i = max(0, lo - 1)
        beg, end, unw = struct.unpack_from("<III", pdata, 12 * i)
        print(f"  nearest-below #{i}: {beg:#x}..{end:#x} gap {rva - end:#x}")
        return

    beg, end, unw = found
    print(f"FOUND covering rva {rva:#x}: {beg:#x}..{end:#x} unwind_rva={unw:#x}")
    uo = mem_read(pid, IMAGE + unw, 16)
    ver = uo[0] & 7
    flags = (uo[0] >> 3) & 7
    cnt = uo[1]
    print(f"  unwind ver={ver} flags={flags:#05b} "
          f"(E={flags & 1}, U={flags & 2}, CHAIN={flags & 4}) codes={cnt}")
    if flags & 3:
        off = 4 + cnt * 2
        off = (off + 3) & ~3
        hnd, base = struct.unpack_from("<II", uo, off)
        print(f"  handler rva={hnd:#x} (va={IMAGE + hnd:#x}, in {which(hnd)}) "
              f"handlerData={base:#x}")


if __name__ == "__main__":
    main()
