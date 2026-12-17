import ctypes, ctypes.util, sys, time
pid = int(sys.argv[1])
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15","r14","r13","r12","rbp","rbx","r11","r10","r9","r8","rax",
        "rcx","rdx","rsi","rdi","orig_rax","rip","cs","eflags","rsp","ss",
        "fs_base","gs_base","ds","es","fs","gs",)]
libc.ptrace.restype = ctypes.c_long
libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
assert libc.ptrace(16, pid, None, None) == 0
time.sleep(0.1)
regs = user_regs_struct()
assert libc.ptrace(12, pid, None, ctypes.byref(regs)) == 0
libc.ptrace(17, pid, None, None)
for f, _ in user_regs_struct._fields_:
    print("%-9s 0x%x" % (f, getattr(regs, f)))
