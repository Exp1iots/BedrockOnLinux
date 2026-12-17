#!/usr/bin/env python3
"""Self-test for the d2_combo ptrace breakpoint harness.

A forked child loops on libc getpid(); the spy arms a 0xCC on getpid's
entry and must log hits. Mirrors gadget_spy/nt_spy mechanics:
    python3 d2_bpspy_selftest.py
"""
import ctypes
import ctypes.util
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2_syscall_gate as gate  # noqa: E402

libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
GETPID_ADDR = ctypes.cast(libc.getpid, ctypes.c_void_p).value


def main():
    print("getpid at 0x%x" % GETPID_ADDR)
    pid = os.fork()
    if pid == 0:
        deadline = time.time() + 30
        while time.time() < deadline:
            os.getpid()
            time.sleep(0.01)
        os._exit(0)
    time.sleep(0.3)
    GETREGS, SETREGS = gate.PTRACE_GETREGS, gate.PTRACE_SETREGS
    ATTACH, DETACH = 16, 17
    STEP, CONT = 9, 7
    assert gate.libc.ptrace(ATTACH, pid, 0, 0) == 0
    os.waitpid(pid, 0)
    with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
        mf.seek(GETPID_ADDR)
        orig = mf.read(1)
        mf.seek(GETPID_ADDR)
        mf.write(b"\xcc")
    print("armed (orig %s)" % orig.hex())
    gate.libc.ptrace(CONT, pid, 0, 0)
    hits = 0
    t0 = time.time()
    while hits < 5 and time.time() - t0 < 8:
        st = os.waitpid(pid, os.WNOHANG)
        if st == (0, 0):
            time.sleep(0.005)
            continue
        sig = os.WSTOPSIG(st[1])
        if sig != 5:
            print("forwarding signal %d" % sig)
            gate.libc.ptrace(CONT, pid, 0, sig)
            continue
        regs = gate.user_regs_struct()
        assert gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(regs)) == 0
        if regs.rip != GETPID_ADDR + 1:
            print("stray trap at 0x%x (sig %d)" % (regs.rip, sig))
            gate.libc.ptrace(CONT, pid, 0, 0)
            continue
        print("hit %d: rip=0x%x rax=0x%x" % (hits, regs.rip, regs.rax))
        hits += 1
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(GETPID_ADDR)
            mf.write(orig)
        regs.rip = GETPID_ADDR
        assert gate.libc.ptrace(SETREGS, pid, 0, ctypes.byref(regs)) == 0
        gate.libc.ptrace(STEP, pid, 0, 0)
        os.waitpid(pid, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(GETPID_ADDR)
            mf.write(b"\xcc")
        gate.libc.ptrace(CONT, pid, 0, 0)
    with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
        mf.seek(GETPID_ADDR)
        mf.write(orig)
    gate.libc.ptrace(DETACH, pid, 0, 0)
    try:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
    except OSError:
        pass
    print("selftest: %d hits" % hits)
    return 0 if hits == 5 else 1


if __name__ == "__main__":
    sys.exit(main())
