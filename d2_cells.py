#!/usr/bin/env python3
"""Read DRM state cells from the live game via /proc/pid/mem (read-only).
usage: python3 d2_cells.py [pid]
Cells (from VEH decode, session 52/53):
  0x14b312860 state byte
  0x14b3128b0 opmap head (c000001d branch)
  0x14b3128b8 opmap head 2
  0x14b3128c0 trap set head
  0x14b3128e0 re-entry guard
  0x14b3128e8 ?
  0x14b3128f0 desc_lo
  0x14b3128f8 desc size
  0x14b312900 custom-exception handler table
  0x14b319c00 nested counter
"""
import os
import struct
import sys

EXE_MARK = b"Dungeons-WinGDK-Shipping.exe"
CELLS = [
    (0x14B312860, 32, "state/around 860"),
    (0x14B3128B0, 32, "opmap/set heads b0-c0"),
    (0x14B3128E0, 32, "guard + desc e0-f8"),
    (0x14B312900, 64, "custom handler table 900"),
    (0x14B319C00, 32, "nested counter c00"),
]


def find_pid():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                if EXE_MARK in f.read(1 << 14):
                    return int(pid)
        except OSError:
            continue
    return 0


def main():
    pid = int(sys.argv[1]) if len(sys.argv) > 1 else find_pid()
    if not pid:
        print("no game pid")
        return 1
    print(f"pid={pid}")
    fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    for addr, ln, name in CELLS:
        try:
            b = os.pread(fd, ln, addr)
        except OSError as e:
            print(f"{name} @{addr:x}: ERR {e}")
            continue
        words = " ".join(f"{v:016x}" for v in struct.unpack(f"<{ln//8}Q", b))
        print(f"{name} @{addr:x}: {words}")
    os.close(fd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
