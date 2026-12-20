#!/usr/bin/env python3
"""Read live engine page telemetry from the spinning run 259 game (pid 107980).
/proc/pid/mem reads are verified-safe (no ptrace)."""
import struct, sys

PID = int(sys.argv[1]) if len(sys.argv) > 1 else 107980
BASE = 0x70000000
PAGE = 0x10000  # engine slot is 64KB (TDT_ZERO ends 0xe000+, remap 0xd000..0xd800+)

def rd(off, n):
    with open(f"/proc/{PID}/mem", "rb", buffering=0) as f:
        f.seek(BASE + off)
        return f.read(n)

def u64(off):
    b = rd(off, 8)
    return struct.unpack("<Q", b)[0] if len(b) == 8 else None

def u32(off):
    b = rd(off, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None

cells = {
    "OKCNT":    (0x6c8, 8),
    "FAILCNT":  (0x6d0, 8),
    "LASTSSN":  (0x6d8, 4),
    "FAKECNT":  (0x6e0, 8),
    "FWDCNT":   (0x730, 8),
    "DENYCNT":  (0x738, 8),
    "BADSSNCNT":(0x740, 8),
    "BRET":     (0x760, 8),
    "BRCX":     (0x768, 8),
    "BRDX":     (0x770, 8),
    "DLSEQ":    (0xbf8, 8),
    "TAILDENY": (0x1dc, 4),
    "TAILCNT":  (0x1e0, 4),
    "TAILN":    (0x1e4, 4),
}
print(f"=== engine page @ 0x{BASE:x} pid {PID} ===")
for name, (off, sz) in cells.items():
    v = u64(off) if sz == 8 else u32(off)
    print(f"{name:10s} +{off:#x} = {v:#x} ({v})" if v is not None else f"{name:10s} +{off:#x} = <unreadable>")

# DIAG tables: per-SSN dispatch and fail counts, 2048 entries each
diagcnt  = rd(0x1000, 2048*4)
diagfail = rd(0x3000, 2048*4)
cvals = struct.unpack("<2048I", diagcnt)
fvals = struct.unpack("<2048I", diagfail)
top_c = sorted(((v, i) for i, v in enumerate(cvals) if v), reverse=True)[:12]
top_f = sorted(((v, i) for i, v in enumerate(fvals) if v), reverse=True)[:12]
print("\n=== top DIAGCNT (dispatches per SSN, <0x800 only) ===")
for v, i in top_c:
    print(f"  ssn {i:#05x}: {v}")
print("=== top DIAGFAIL (fails per SSN) ===")
for v, i in top_f:
    print(f"  ssn {i:#05x}: {v}")

# For each failing SSN, dump last rcx/rdx
print("=== last args of top failing SSNs (DIAGRCX/DIAGRDX) ===")
for v, i in top_f[:8]:
    rcx = u64(0x5000 + i*8)
    rdx = u64(0x9000 + i*8)
    print(f"  ssn {i:#05x} fails={v} rcx={rcx:#x} rdx={rdx:#x}")

# remap entries for those SSNs + neighbors of 0x5cb/0x15cb index space
remap = rd(0xd000, 2048*2)
rvals = struct.unpack("<2048H", remap)
print("=== remap of interesting indices ===")
for i in sorted(set([i for _, i in top_f[:8]] + [0x5cb, 0x15cb & 0x7ff])):
    print(f"  rt[{i:#05x}] = {rvals[i]:#x}")
