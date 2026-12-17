"""Byte-patch Wine NT stubs inside the live game process so they return
the statuses Windows would return (the game's gate path reaches the C
functions directly, bypassing the TEB syscall table, so the FUNCTION
BYTES must be patched -- the ACP experiment proved that works).

Targets (runtime fn[] addresses resolved from the syscall table):

  NtAcceptConnectPort (fn[2])   -> mov eax,<status>; ret
      Wine's is a pure stub; nothing else in the process needs it.
  NtSetInformationProcess (fn[25]) -> class-0 gate returning <status0>,
      everything else jumps through a copy of the original prologue.

Env:
  D2_NT_ACP=<hex>    status for ACP (default C0000008 INVALID_HANDLE;
                     empty string disables the ACP patch)
  D2_NT_SIP=<hex>    status for class-0 SIP (default C0000003;
                     empty string disables the SIP patch)
"""

import os
import struct
import sys

import d2_syscall_gate as gate

NTDLL_TABLE_OFF = 0x9B280   # table struct file offset in ntdll.so


def find_table(fh, pid):
    target = NTDLL_TABLE_OFF
    with open("/proc/%d/maps" % pid) as mfh:
        for line in mfh:
            if not line.rstrip().endswith("ntdll.so"):
                continue
            parts = line.split()
            lo, hi = (int(x, 16) for x in parts[0].split("-"))
            off = int(parts[2], 16)
            if not (off <= target < off + (hi - lo)):
                continue
            cand = lo + (target - off)
            if struct.unpack("<Q", gate.read_mem(fh, cand + 0x10, 8))[0] == 0x102:
                return cand
    return None


def patch_acp(fh, fn_array, status):
    fn2 = struct.unpack("<Q", gate.read_mem(fh, fn_array + 16, 8))[0]
    old = gate.read_mem(fh, fn2, 8)
    stub = b"\xB8" + struct.pack("<I", status) + b"\xC3"
    gate.write_mem(fh, fn2, stub)
    if gate.read_mem(fh, fn2, 6) != stub:
        print("ntstub: ACP write failed")
        return False
    print("ntstub: ACP fn 0x%x %s -> mov eax,0x%08X; ret"
          % (fn2, old.hex(" "), status))
    return True


def patch_sip(fh, fn_array, status0, status8=None):
    fn25 = struct.unpack("<Q", gate.read_mem(fh, fn_array + 8 * 25, 8))[0]
    orig = gate.read_mem(fh, fn25, 32)
    # the first 23 bytes of Wine's NtSetInformationProcess prologue are
    # rip-relative-free (verified: lea/mov/lea/mov/lea), the instruction
    # at +0x17 is the first rip-relative one (call rel32)
    head = orig[:0x17]
    code = bytearray()
    code += b"\x85\xD2"                          # test edx,edx (class)
    code += b"\x75\x0B"                          # jne -> class8 check
    code += b"\xB8" + struct.pack("<I", status0)  # mov eax,status0
    code += b"\xC3"                              # ret
    assert len(code) == 10
    code += b"\x83\xFA\x08"                      # cmp edx,8
    code += b"\x75\x06"                          # jne -> relocated prologue
    if status8 is not None:
        code += b"\xB8" + struct.pack("<I", status8)  # mov eax,status8
        code += b"\xC3"                          # ret
    code += head                                 # relocated prologue
    code += b"\xFF\x25\x00\x00\x00\x00"          # jmp qword [rip+0]
    code += struct.pack("<Q", fn25 + 0x17)       # -> original +0x17
    gate.write_mem(fh, fn25, bytes(code))
    if gate.read_mem(fh, fn25, len(code)) != bytes(code):
        print("ntstub: SIP write failed")
        return False
    print("ntstub: SIP fn 0x%x prologue %s -> class0=0x%08X class8=%s, else orig+0x17"
          % (fn25, orig[:8].hex(" "), status0,
             ("0x%08X" % status8) if status8 is not None else "orig"))
    return True


def main():
    pid = int(sys.argv[1])
    acp = os.environ.get("D2_NT_ACP", "C0000008")
    sip = os.environ.get("D2_NT_SIP", "C0000003")
    try:
        detached = gate.stop_process(pid)
    except Exception as exc:
        print("ntstub: stop failed: %s" % exc)
        return 1
    ok = True
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            table = find_table(fh, pid)
            if table is None:
                print("ntstub: table not found")
                return 1
            fn_array = struct.unpack("<Q", gate.read_mem(fh, table, 8))[0]
            print("ntstub: table 0x%x fn_array 0x%x" % (table, fn_array))
            if acp and not patch_acp(fh, fn_array, int(acp, 16)):
                ok = False
            sip8 = os.environ.get("D2_NT_SIP8", "C0000005")
            if sip and not patch_sip(fh, fn_array, int(sip, 16),
                                     int(sip8, 16) if sip8 else None):
                ok = False
    finally:
        gate.resume(detached)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
