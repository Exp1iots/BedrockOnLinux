"""Break on the SSN-tree lookup (0x80b1724) and its return (0x80b1790)
in the live game, logging key (rcx), root (rax), and result (eax).

Usage: python3 d2_lookup_spy.py <pid> [max_hits]
"""

import ctypes
import os
import sys
import time

import d2_syscall_gate as gate

BASE = 0x140000000
LOOKUP = BASE + 0x80B1724
LOOKUP_RET = BASE + 0x80B1790
# wrapper_A gadget-call return (post-alloc store)
WRAP_A_RET = BASE + 0x80B08FE


def main():
    pid = int(sys.argv[1])
    max_hits = int(sys.argv[2]) if len(sys.argv) > 2 else 30
    sites = {LOOKUP: "lookup", LOOKUP_RET: "lookup-ret"}
    orig = {}
    detached = gate.stop_process(pid)
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            for a in sites:
                mf.seek(a)
                orig[a] = mf.read(1)
                mf.seek(a)
                mf.write(b"\xcc")
        print("spy: armed lookup=%x ret=%x" % (LOOKUP - BASE, LOOKUP_RET - BASE))
    finally:
        gate.resume(detached)

    GETREGS = gate.PTRACE_GETREGS
    STEP, CONT = 9, 7
    libc = gate.libc
    pending = None  # key of the lookup we're waiting to see return
    hits = 0
    try:
        # attach just the main thread
        tid = int(os.path.basename(
            sorted(os.listdir("/proc/%d/task" % pid))[0]))
        for _ in range(20):
            if libc.ptrace(16, tid, 0, 0) == 0:
                break
            time.sleep(0.1)
        else:
            print("spy: attach failed")
            return 1
        os.waitpid(tid, 0)
        libc.ptrace(CONT, tid, 0, 0)
        armed = set(sites)
        while hits < max_hits:
            st = os.waitpid(tid, os.WNOHANG)
            if st == (0, 0):
                time.sleep(0.002)
                continue
            if not os.WIFSTOPPED(st[1]):
                break
            sig = os.WSTOPSIG(st[1])
            if sig != 5:
                libc.ptrace(CONT, tid, 0, sig)
                continue
            regs = gate.user_regs_struct()
            if libc.ptrace(GETREGS, tid, 0, ctypes.byref(regs)) != 0:
                break
            site = regs.rip - 1
            if site not in armed:
                libc.ptrace(CONT, tid, 0, 0)
                continue
            armed.discard(site)
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(site)
                mf.write(orig[site])
            regs.rip = site
            libc.ptrace(gate.PTRACE_SETREGS, tid, 0, ctypes.byref(regs))
            if site == LOOKUP:
                pending = regs.rcx
                print("hit %d LOOKUP  key=0x%016x root=0x%x rdx=0x%x rip=%x"
                      % (hits, regs.rcx, regs.rax, regs.rdx, regs.rip),
                      flush=True)
            elif site == LOOKUP_RET:
                print("hit %d RET     eax=0x%08x (%s)  for key=0x%016x"
                      % (hits, regs.rax & 0xffffffff,
                         "SSN %d" % regs.eax if regs.rax < 0x10000
                         else "ERR", pending if pending is not None else -1),
                      flush=True)
            hits += 1
            # single-step until we leave this site, then re-arm
            while True:
                libc.ptrace(STEP, tid, 0, 0)
                os.waitpid(tid, 0)
                r2 = gate.user_regs_struct()
                libc.ptrace(GETREGS, tid, 0, ctypes.byref(r2))
                if r2.rip != site + 1:
                    break
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(site)
                mf.write(b"\xcc")
            armed.add(site)
            libc.ptrace(CONT, tid, 0, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            for a, b in orig.items():
                mf.seek(a)
                mf.write(b)
        print("spy: %d hits, restored" % hits)
    except Exception as exc:
        print("spy: %s" % exc)
        try:
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                for a, b in orig.items():
                    mf.seek(a)
                    mf.write(b)
        except Exception:
            pass
    finally:
        try:
            libc.ptrace(17, tid, 0, 0)
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
