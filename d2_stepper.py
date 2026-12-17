"""Single-step the spinning thread and log the instruction path.

Usage: python3 d2_stepper.py <pid> [max_steps]

Restores any stray INT3 at the SSN lookup first, then steps from the
current RIP, annotating each instruction's region.
"""

import ctypes
import os
import sys
import time

import d2_syscall_gate as gate

BASE = 0x140000000
GAME_LO, GAME_HI = 0x140001000, 0x148226000


def region(maps, rip):
    if GAME_LO <= rip < GAME_HI:
        return "game+0x%x" % (rip - BASE)
    for lo, hi, name in maps:
        if lo <= rip < hi:
            return "%s+0x%x" % (name, rip - lo)
    return "?? 0x%x" % rip


def main():
    pid = int(sys.argv[1])
    max_steps = int(sys.argv[2]) if len(sys.argv) > 2 else 4000
    libc = gate.libc
    # build a compact map of named regions
    maps = []
    for line in open("/proc/%d/maps" % pid):
        parts = line.split()
        if len(parts) < 6:
            continue
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        path = parts[5]
        short = ("ntdll.so" if path.endswith("ntdll.so")
                 else path.rsplit("/", 1)[-1][:24])
        maps.append((lo, hi, short))

    tid = pid  # single-threaded spinner
    libc.ptrace(16, tid, 0, 0)
    for _ in range(300):
        with open("/proc/%d/stat" % tid) as fh:
            st = fh.read().rsplit(")", 1)[1].split()[0]
        if st in ("t", "T"):
            break
        time.sleep(0.01)
    regs = gate.user_regs_struct()
    libc.ptrace(gate.PTRACE_GETREGS, tid, 0, ctypes.byref(regs))
    print("start rip=%s" % region(maps, regs.rip), flush=True)

    # restore stray INT3 at the lookup
    with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
        mf.seek(BASE + 0x80B1724)
        if mf.read(1) == b"\xcc":
            mf.seek(BASE + 0x80B1724)
            mf.write(b"\x40")
            print("restored stray INT3 at lookup", flush=True)

    path = []
    for i in range(max_steps):
        libc.ptrace(9, tid, 0, 0)  # STEP
        os.waitpid(tid, 0)
        libc.ptrace(gate.PTRACE_GETREGS, tid, 0, ctypes.byref(regs))
        path.append((regs.rip, regs.rax, regs.rsp))
    libc.ptrace(17, tid, 0, 0)

    # run-length encode the region transitions
    out = []
    prev = None
    for rip, rax, rsp in path:
        r = region(maps, rip)
        if r != prev:
            out.append((r, rip, rax))
            prev = r
    print("%d steps, %d region transitions" % (len(path), len(out)))
    for r, rip, rax in out[:120]:
        print("  %-30s rip=0x%x rax=%x" % (r, rip, rax))
    # detect loop closure: last rip vs first
    print("final rip=%s" % region(maps, path[-1][0]))
    seen = {}
    for idx, (rip, rax, rsp) in enumerate(path):
        if rip in seen and idx - seen[rip] > 50:
            print("LOOP: rip 0x%x repeats after %d steps" % (rip, idx - seen[rip]))
            break
        seen[rip] = idx
    return 0


if __name__ == "__main__":
    sys.exit(main())
