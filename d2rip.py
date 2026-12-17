#!/usr/bin/env python3
"""Sample RIP of a running process a few times via ptrace."""
import ctypes, ctypes.util, sys, time

pid = int(sys.argv[1])
libc = ctypes.CDLL(ct.util_find if False else ctypes.util.find_library("c"), use_errno=True)

PTRACE_ATTACH = 16
PTRACE_DETACH = 17
PTRACE_GETREGS = 12

class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax",
        "rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss",
        "fs_base","gs_base","ds","es","fs","gs",)]

libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]

def getregs():
    regs = user_regs_struct()
    rc = libc.ptrace(PTRACE_GETREGS, pid, None, ctypes.byref(regs))
    if rc == -1:
        raise OSError(ctypes.get_errno(), "GETREGS failed")
    return regs

def sample(n=12, dt=0.05):
    rc = libc.ptrace(PTRACE_ATTACH, pid, None, None)
    if rc == -1:
        raise OSError(ctypes.get_errno(), "ATTACH failed")
    time.sleep(0.1)
    rips = []
    try:
        for _ in range(n):
            try:
                r = getregs()
                rips.append((r.rip, r.rax, r.rdx, r.rsp))
            except OSError as e:
                rips.append(("ERR", str(e), 0, 0))
            time.sleep(dt)
    finally:
        libc.ptrace(PTRACE_DETACH, pid, None, None)
    return rips

for rip, rax, rdx, rsp in sample():
    print("rip=0x%x rax=0x%x rdx=0x%x rsp=0x%x" % (rip, rax, rdx, rsp))
