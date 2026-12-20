#!/usr/bin/env python3
"""Dump the DRM blob (the exe image region holding the VEH + gate code)
from the live game process via /proc/pid/mem (reads only, no ptrace).

Polls for the game pid, then for the VEH code at 0x147ec0058 to become
readable non-zero bytes (the packer decrypts the image during boot), then
dumps:
  /tmp/d2_veh_NNN.bin   flat 0x147ec0000-0x147ee0000 (VEH + post-gate lookup)
  /tmp/d2_blob_NNN.bin  chunked {u64 addr,u32 len}+data for the whole blob
                        0x147e00000-0x148100000
Exits after the dump; the game run keeps going.

usage: python3 d2_vehdump.py 443 [timeout_sec]
"""
import os
import struct
import sys
import time

EXE_MARK = b"Dungeons-WinGDK-Shipping.exe"
VEH = 0x147EC0058
VEH_LO, VEH_HI = 0x147EC0000, 0x147EE0000
BLOB_LO, BLOB_HI = 0x147E00000, 0x148100000


def find_game_pid():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                cmd = f.read(1 << 14)
        except OSError:
            continue
        if EXE_MARK not in cmd:
            continue
        try:
            with open(f"/proc/{pid}/maps", "rb") as f:
                m = f.read(1 << 22).decode("latin1")
        except OSError:
            continue
        for line in m.splitlines():
            rng = line.split()[0]
            lo, hi = (int(x, 16) for x in rng.split("-"))
            if lo <= VEH < hi:
                return int(pid)
    return 0


def readable(mem_fd, addr, n):
    try:
        b = os.pread(mem_fd, n, addr)
    except OSError:
        return None
    if len(b) != n or b == b"\0" * n or b == b"\xff" * n:
        return None
    return b


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else "x"
    timeout = int(sys.argv[2]) if len(sys.argv) > 2 else 5400
    t0 = time.time()
    pid, fd = 0, -1
    while time.time() - t0 < timeout:
        if not pid:
            pid = find_game_pid()
            if pid:
                try:
                    fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
                except OSError:
                    pid, fd = 0, -1
                else:
                    print(f"t={time.time()-t0:.0f}s pid={pid} attached-read",
                          flush=True)
        if pid and fd >= 0:
            b = readable(fd, VEH, 32)
            if b is not None:
                print(f"t={time.time()-t0:.0f}s VEH readable: {b[:16].hex()}",
                      flush=True)
                break
        time.sleep(15)
    else:
        print("TIMEOUT: VEH never readable", flush=True)
        return 1

    n = VEH_HI - VEH_LO
    flat = bytearray(n)
    got = 0
    for off in range(0, n, 0x1000):
        try:
            b = os.pread(fd, 0x1000, VEH_LO + off)
        except OSError:
            continue
        flat[off:off + len(b)] = b
        got += 1
    with open(f"/tmp/d2_veh_{run}.bin", "wb") as f:
        f.write(flat)
    print(f"veh flat: {got}/{n // 0x1000} pages -> /tmp/d2_veh_{run}.bin",
          flush=True)

    chunks = {}
    n = BLOB_HI - BLOB_LO
    for off in range(0, n, 0x1000):
        a = BLOB_LO + off
        try:
            b = os.pread(fd, 0x1000, a)
        except OSError:
            continue
        if b:
            chunks[a] = b
    ks = sorted(chunks)
    with open(f"/tmp/d2_blob_{run}.bin", "wb") as f:
        f.write(struct.pack("<I", len(ks)))
        for a in ks:
            f.write(struct.pack("<QI", a, len(chunks[a])))
            f.write(chunks[a])
    print(f"blob: {len(ks)} pages ({len(ks) * 4096 // 1024} KiB) "
          f"-> /tmp/d2_blob_{run}.bin", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
