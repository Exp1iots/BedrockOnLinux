"""Sample the RIP (and optionally stack pointers) of a spinning thread.

Usage: python3 d2_rip_sample.py <pid> [samples] [interval]

Attaches briefly with PTRACE_ATTACH, reads GETREGS, detaches. Prints
RIP per sample with a mapping annotation when possible.
"""

import ctypes
import os
import sys
import time

libc = ctypes.CDLL("libc.so.6", use_errno=True)


class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10",
        "r9", "r8", "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax",
        "rip", "cs", "eflags", "rsp", "ss", "fs_base", "gs_base",
        "ds", "es", "fs", "gs")]


PTRACE_ATTACH = 16
PTRACE_DETACH = 17
PTRACE_GETREGS = 12


def sample(pid):
    regs = user_regs_struct()
    if libc.ptrace(PTRACE_ATTACH, pid, 0, 0) != 0:
        print("attach failed: %s" % ctypes.get_errno())
        return None
    try:
        deadline = time.time() + 3
        while time.time() < deadline:
            with open("/proc/%d/stat" % pid) as fh:
                state = fh.read().rsplit(")", 1)[1].split()[0]
            if state in ("t", "T"):
                break
            time.sleep(0.01)
        if libc.ptrace(PTRACE_GETREGS, pid, 0, ctypes.byref(regs)) != 0:
            print("getregs failed: %s" % ctypes.get_errno())
            return None
        return regs
    finally:
        libc.ptrace(PTRACE_DETACH, pid, 0, 0)


def maps_for(pid, addr):
    try:
        with open("/proc/%d/maps" % pid) as fh:
            for line in fh:
                lo, hi = line.split()[0].split("-")
                if int(lo, 16) <= addr < int(hi, 16):
                    return line.strip()
    except OSError:
        pass
    return "?"


def main():
    pid = int(sys.argv[1])
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    dt = float(sys.argv[3]) if len(sys.argv) > 3 else 0.7
    for i in range(n):
        regs = sample(pid)
        if regs is None:
            return 1
        print("#%d rip=0x%x rax=0x%x rbx=0x%x rcx=0x%x rdx=0x%x rsp=0x%x | %s"
              % (i, regs.rip, regs.rax, regs.rbx, regs.rcx,
                 regs.rdx, regs.rsp, maps_for(pid, regs.rip)))
        time.sleep(dt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
