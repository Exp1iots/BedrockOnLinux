"""Redirect Wine NT handlers inside the live game process (diagnostics
for the Dungeons II ACP/tamper-sink spin).

Two env-gated operations, both performed with the game frozen via
ptrace (see gate.stop_process):

1. D2_STUB_SIP=<hex NTSTATUS>   (default 0xC0000003)
   Point Wine's syscall-table entry for NtSetInformationProcess
   (SSN 0x19) at a small stub in the game's .text padding that returns
   <NTSTATUS> for information class 0 and jumps to the real function
   for every other class.  Windows returns STATUS_INVALID_INFO_CLASS
   (0xC0000003) for a class-0 SET; Wine's stub returns
   STATUS_NOT_IMPLEMENTED (0xC0000010), which the protection reads as
   tamper and responds with the AcceptConnectPort spin.

2. D2_STUB_ACP=1
   Overwrite Wine's NtAcceptConnectPort (SSN 2) with xor eax,eax; ret.
   NOTE (tested): making the accept succeed WITHOUT filling the reply
   the way Windows does only moves the spin into Wine's path-parsing
   code -- the protection consumes uninitialised reply pointers.  Kept
   for experiments only.

Usage:
    python3 d2_stub_ok.py <pid>              # apply per env vars
    (called from d2_combo at patch time when D2_STUB_SIP is set)
"""

import os
import struct
import sys
import time

import d2_syscall_gate as gate

ACP_STUB = b"\x31\xC0\xC3"  # xor eax,eax; ret


def read_u64(fh, addr):
    fh.seek(addr)
    return struct.unpack("<Q", fh.read(8))[0]


def find_table(fh, tebs, pid=None):
    """Locate Wine's syscall table.

    Primary: the table struct lives at file offset 0x9b280 of ntdll.so
    (unique in the file: [+0]=fn array, [+8]=0, [+0x10]=limit 0x102),
    so read it straight from the data-segment mapping (available as
    soon as ntdll.so is mapped -- no TEB race).  Fallback: TEB+0x368.
    """
    if pid is not None:
        target = 0x9B280  # table file offset in ntdll.so
        try:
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
                    if read_u64(fh, cand + 0x10) == 0x102:
                        return None, "maps", cand
        except OSError:
            pass
    for teb in tebs:
        for off in (0x368, 0x370):
            try:
                cand = read_u64(fh, teb + off)
            except OSError:
                continue
            if not (0x1000 < cand < 0x7FFFFFFFFFFF):
                continue
            try:
                if read_u64(fh, cand + 0x10) == 0x102:
                    return teb, off, cand
            except OSError:
                continue
    return None, None, None


def sip_stub_bytes(status, orig, cave):
    """test edx,edx; jne real; mov eax,status; ret; real: jmp [rip+0]; orig

    The cave lives in the game exe while the real handler lives in
    ntdll.so -- far outside rel32 range -- so the tail jump is an
    absolute indirect through a quad right after the jmp.
    """
    code = bytearray()
    code += b"\x85\xD2"                       # test edx,edx
    code += b"\x75\x06"                       # jne +6 -> offset 10
    code += b"\xB8" + struct.pack("<I", status)  # mov eax,status
    code += b"\xC3"                           # ret
    assert len(code) == 10
    code += b"\xFF\x25\x00\x00\x00\x00"       # jmp qword [rip+0]
    code += struct.pack("<Q", orig)
    assert len(code) == 24
    return bytes(code)


def find_pristine_cave(fh, base, size=24):
    """A .text padding run that the gate patch has NOT already used."""
    text = gate.read_mem(fh, base + gate.TEXT_RVA, gate.TEXT_SIZE)
    rva = gate.TEXT_RVA
    lo, hi = 0x80C0000, 0x80D8000
    seg = text[lo - rva:hi - rva]
    pads = (b"\xcc" * size, b"\x90" * size, b"\x00" * size)
    cands = []
    for pad in pads:
        off = seg.find(pad)
        while off != -1:
            cands.append((lo + off, pad))
            off = seg.find(pad, off + 1)
    for pad in pads:
        off = text.find(pad)
        while off != -1:
            cands.append((rva + off, pad))
            off = text.find(pad, off + 1)
    for cand_rva, pad in cands:
        actual = gate.read_mem(fh, base + cand_rva, size)
        if all(b in (0x00, 0x90, 0xCC) for b in actual):
            return cand_rva, actual
    return None, None


def apply_sip_stub(fh, pid, base, status):
    """Install the class-0 NtSetInformationProcess stub. fh already open."""
    tebs = gate.find_tebs(fh, pid)
    teb, off, table = find_table(fh, tebs, pid)
    if table is None:
        print("stub_ok: syscall table not found (SIP patch skipped)")
        return False
    fn_array = read_u64(fh, table)
    fn19 = read_u64(fh, fn_array + 8 * 0x19)
    cave_rva, pad = find_pristine_cave(fh, base)
    if cave_rva is None:
        print("stub_ok: no pristine cave for SIP stub (skipped)")
        return False
    cave = base + cave_rva
    stub = sip_stub_bytes(status, fn19, cave)
    gate.write_mem(fh, cave, stub)
    check = gate.read_mem(fh, cave, len(stub))
    if check != stub:
        print("stub_ok: cave write did not stick")
        return False
    fh.seek(fn_array + 8 * 0x19)
    fh.write(struct.pack("<Q", cave))
    fh.seek(fn_array + 8 * 0x19)
    if read_u64(fh, fn_array + 8 * 0x19) != cave:
        print("stub_ok: fn[0x19] redirect did not stick")
        return False
    print("stub_ok: NtSetInformationProcess class 0 -> 0x%08X "
          "(cave +0x%x, was 0x%x)" % (status, cave_rva, fn19))
    return True


def apply_acp_stub(fh, fn_array):
    fn2 = read_u64(fh, fn_array + 8 * 2)
    fh.seek(fn2)
    old = fh.read(8)
    fh.seek(fn2)
    fh.write(ACP_STUB)
    fh.seek(fn2)
    if fh.read(3) != ACP_STUB:
        print("stub_ok: ACP patch did not stick")
        return False
    print("stub_ok: fn[2] NtAcceptConnectPort 0x%x %s -> xor eax,eax; ret"
          % (fn2, old.hex(" ")))
    return True


def main():
    pid = int(sys.argv[1])
    status = int(os.environ.get("D2_STUB_SIP", "C0000003"), 16)
    do_acp = bool(os.environ.get("D2_STUB_ACP"))
    try:
        detached = gate.stop_process(pid)
    except Exception as exc:
        print("stub_ok: stop failed: %s" % exc)
        return 1
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            tebs = gate.find_tebs(fh, pid)
            teb, off, table = find_table(fh, tebs, pid)
            if table is None:
                print("stub_ok: syscall table not found")
                return 1
            fn_array = read_u64(fh, table)
            print("stub_ok: TEB 0x%x +0x%x -> table 0x%x fn_array 0x%x"
                  % (teb, off, table, fn_array))
            if os.environ.get("D2_STUB_SIP"):
                base = 0x140000000
                if not apply_sip_stub(fh, pid, base, status):
                    return 1
            if do_acp:
                if not apply_acp_stub(fh, fn_array):
                    return 1
    finally:
        gate.resume(detached)
    return 0


if __name__ == "__main__":
    sys.exit(main())
