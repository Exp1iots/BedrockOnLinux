#!/usr/bin/env python3
"""Reroute Dungeons II's direct syscalls through Wine's syscall gate.

Why: the game's protection layer issues raw `syscall` instructions (4 static
gadgets in .text plus one gadget it copies into a runtime-allocated page).
Under Wine on Linux those reach the Linux kernel with Windows syscall numbers
and return garbage; the first one (NtAllocateVirtualMemory, SSN 0x18) comes
back as sched_yield's 0, the game reads that as success-with-NULL-base, skips
building its dispatch page, and crashes at +0x80d82da dereferencing the null
pointer (see crash.txt).

Wine (wow64 builds) maps a real NT syscall dispatcher at 0x7ffe1000 and its
own ntdll stubs call it through exactly this convention. This script patches
the game's gadgets in memory to call that gate instead, NOPs the return-
address shuffle in the 49 dispatch trampolines (our gadget returns through
the stack, not r15), and updates the integrity constants that hash the old
gadget bytes. It patches the running, decrypted image only; nothing on disk
changes and nothing is written unless every expected byte pattern verifies
first.

Usage (from another terminal, while the launcher is at the game's splash):
    sudo python3 d2_syscall_gate.py            # wait, patch, report
    sudo python3 d2_syscall_gate.py --dry-run  # verify patterns only
    python3 d2_syscall_gate.py --selftest \
        ~/.local/share/bedrock-on-linux/logs/decrypted/Dungeons-WinGDK-Shipping.exe

Needs root (ptrace on a process started by the GUI launcher).
"""

import argparse
import ctypes
import os
import re
import struct
import subprocess
import sys
import time

IMAGE_BASE = 0x140000000
TEXT_RVA = 0x1000
TEXT_SIZE = 0x8224BEB
GAME_PID = None
EXE_NAME = "Dungeons-WinGDK-Shipping.exe"

# Cave stub: call qword ptr [0x7ffe1000]; not r15; ret
# The "not r15" belongs to the gadget's obfuscation -- it decrypts the
# return address the gadget parked in r15 around the syscall.
GATE_STUB = (bytes.fromhex("ff14250010fe7f") + b"\x49\xf7\xd7" + b"\xc3")
assert len(GATE_STUB) == 11
GATE_CALL = bytes.fromhex("ff14250010fe7f") + b"\xc3"
assert len(GATE_CALL) == 8
# For the dynamic gadget (copied from the movabs immediate) the right
# replacement is a TAIL-CALL of the dispatcher: the original code is
# "syscall; xchg [rsp],r15; ret", i.e. run the syscall and return to the
# parked value on the stack.  "jmp [0x7ffe1000]" does exactly that: the
# dispatcher returns with its own `ret`, popping the parked value.
# ("call [gate]; ret" would land on the page's table data instead.)
GATE_JMP = bytes.fromhex("ff14250010fe7f") + b"\x90"
assert len(GATE_JMP) == 8

# not [rsp]; xchg [rsp],r15; syscall; not r15; xchg [rsp],r15; ret
OLD_STATIC = bytes.fromhex("48f714244c873c240f0549f7d74c873c24c3")
STATIC_SITES = (0x80CA6E4, 0x80CA7C2, 0x80CA835)
# variant: not [rsp]; xchg [rsp],r15; syscall  (tamper-sink tail kept as-is)
OLD_STATIC_SHORT = bytes.fromhex("48f714244c873c240f05")
VARIANT_SITE = 0x80CA8AB

# V-B static gadget: keep the original "not [rsp]; xchg [rsp],r15" prefix
# (stack-top call sites fault on the ORIGINAL `not [rsp]` instruction,
# which the game's handler is far more likely to accept than bytes we
# injected) and emulate the syscall inline.  No cave needed.
VB_STATIC = (OLD_STATIC[:8] + GATE_CALL + b"\x90" * 2)
assert len(VB_STATIC) == len(OLD_STATIC)

# V-C static gadget: keep the original "not [rsp]" as the FIRST instruction
# (the stack-growth probe must fault on the original instruction bytes for
# the game's handler to accept it), immediately undo it with a second
# not (normal-path exit state then matches v1's proven-good behaviour:
# [rsp] holds the caller's return, r15 untouched), then a bare gate call.
VC_STATIC = (OLD_STATIC[:4] + OLD_STATIC[:4] + GATE_CALL + b"\x90" * 2)
assert len(VC_STATIC) == len(OLD_STATIC)

# movabs rcx, <syscall;xchg [rsp],r15;ret;nop gadget>
OLD_IMM = bytes.fromhex("48b90f054c873c24c390")
IMM_SITE = 0x80AE524

# cmp r10,0x97e7 -- integrity check on the dynamic gadget's high word
OLD_CMP = bytes.fromhex("4981fae7970000")


def _new_cmp(imm_bytes):
    """The integrity check computes (table[0] >> 48 | 0x1725) and compares
    against the constant we patch in.  table[0]'s high word is bytes 6..7
    of the immediate we plant, so the constant depends on the imm mode."""
    word = int.from_bytes(imm_bytes[6:8], "little")
    return bytes.fromhex("4981fa") + struct.pack(
        "<I", (word | 0x1725) & 0xFFFFFFFF)


NEW_CMP_CALL = _new_cmp(GATE_CALL)   # 4981fa 7fd7 -> 0xd77f (call form)
NEW_CMP_JMP = _new_cmp(GATE_JMP)     # 4981fa 7a97 -> 0x977a (jmp form)

# dispatch trampolines: xchg [rsp],r15; jmp [rip+rel32] -> 0x14ae76fe0.
# The trampoline parks the return address in r15; our gadget returns through
# the stack instead, so the xchg must go (4 bytes -> nops).  The trampolines'
# integrity checks verify the word before the xchg and the jmp opcode after
# it, not the xchg itself.
TRAMP_XCHG = bytes.fromhex("4c873c24")
TRAMP_JMP = bytes.fromhex("ff25")
DYNAMIC_TABLE_RVA = 0xAE76FE0

PTRACE_ATTACH = 16
PTRACE_DETACH = 17
PTRACE_GETREGS = 12
PTRACE_SETREGS = 13
PTRACE_SINGLESTEP = 9
libc = ctypes.CDLL("libc.so.6", use_errno=True)


class user_regs_struct(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in (
        "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8",
        "rax", "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs",
        "eflags", "rsp", "ss", "fs_base", "gs_base", "ds", "es", "fs",
        "gs")]


def log(msg):
    print(msg, flush=True)


def _maps(pid):
    try:
        with open("/proc/%s/maps" % pid) as fh:
            return fh.read()
    except OSError:
        return ""


def _scan_maps(maps, exe_name):
    """Return (base, reason) if this process looks like the game image."""
    for line in maps.splitlines():
        rng, perms, rest = line.split(" ", 2)
        start = int(rng.split("-", 1)[0], 16)
        if start == IMAGE_BASE:
            return IMAGE_BASE, "mapping at image base"
    for line in maps.splitlines():
        rng, perms, off, _dev, _inode, pathname = (line.split(" ", 5) +
                                                   ["", "", ""])[:6]
        if pathname.rstrip().endswith(exe_name):
            return int(rng.split("-", 1)[0], 16), "file-backed %s" % pathname
    for line in maps.splitlines():
        rng, perms = line.split(" ", 2)[:2]
        start, end = (int(x, 16) for x in rng.split("-"))
        if "x" in perms and end - start == 0xBDEB000:
            return start, "anonymous exec mapping of SizeOfImage"
    return None, None


def find_game_pid(exe_name, timeout):
    """Poll /proc for the game image; log hints while waiting."""
    deadline = time.time() + timeout
    last_hint = None
    while time.time() < deadline:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            maps = _maps(entry)
            if not maps:
                continue
            base, reason = _scan_maps(maps, exe_name)
            if base is not None:
                return int(entry), base, reason
            if "Dungeons" in maps or "Dungeons" in _cmdline(entry):
                last_hint = (entry, maps)
        time.sleep(0.05)
    if last_hint is not None:
        pid, maps = last_hint
        log("\nlast candidate seen: pid %s; its mappings near the image:"
            % pid)
        for line in maps.splitlines():
            start = int(line.split("-", 1)[0], 16)
            if 0x100000000 <= start < 0x200000000:
                log("  " + line)
    return None, None, None


def _cmdline(pid):
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as fh:
            return fh.read().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def stop_process(pid):
    """PTRACE_ATTACH every thread and wait for each to reach tracing stop."""
    tids = os.listdir("/proc/%d/task" % pid)
    attached = []
    try:
        for tid in tids:
            tid = int(tid)
            if libc.ptrace(PTRACE_ATTACH, tid, 0, 0) != 0:
                raise OSError(ctypes.get_errno(),
                              "PTRACE_ATTACH %d failed" % tid)
            attached.append(tid)
        deadline = time.time() + 5
        pending = set(attached)
        while pending and time.time() < deadline:
            for tid in list(pending):
                try:
                    with open("/proc/%d/stat" % tid) as fh:
                        state = fh.read().rsplit(")", 1)[1].split()[0]
                except OSError:
                    pending.discard(tid)
                    continue
                if state in ("t", "T"):
                    pending.discard(tid)
            if pending:
                time.sleep(0.01)
        if pending:
            raise RuntimeError("threads never stopped: %s" % sorted(pending))
    except Exception:
        for tid in attached:
            libc.ptrace(PTRACE_DETACH, tid, 0, 0)
        raise
    return attached


def resume(detached):
    for tid in detached:
        if libc.ptrace(PTRACE_DETACH, tid, 0, 0) != 0:
            log("warning: PTRACE_DETACH %d failed: %s"
                % (tid, os.strerror(ctypes.get_errno())))


def read_mem(fh, addr, size):
    fh.seek(addr)
    return fh.read(size)


def write_mem(fh, addr, data):
    fh.seek(addr)
    fh.write(data)



def widen_teb_stacks(fh, pid):
    """Raise each thread's recorded TEB StackBase by 64 KiB.

    The game runs some protected code with rsp at the very top of the thread
    stack and expects the access violation that follows to be dispatched to
    its own SEH handler. Wine refuses handler frames outside the TEB's
    recorded stack limits, and in this engine the page above the stack is
    the read-only apisetschema.dll mapping. Raising StackBase in each
    thread's TEB keeps Wine's check happy without touching mapped pages.

    A TEB is located by its TIB: StackBase/StackLimit qwords that exactly
    bound one of the process's rw stack regions.
    """
    regions = []
    for line in _maps(pid).splitlines():
        parts = line.split(" ", 3)
        rng, perms = parts[0], parts[1]
        if "rw" not in perms:
            continue
        lo, hi = (int(x, 16) for x in rng.split("-"))
        regions.append((lo, hi))

    fixed = 0
    for slo, shi in regions:
        ssize = shi - slo
        if ssize < (1 << 20) or ssize > (64 << 20):
            continue
        needle = struct.pack("<QQ", shi, slo)
        for rlo, rhi in regions:
            rsize = rhi - rlo
            if rsize > 8 << 20:
                continue
            try:
                data = read_mem(fh, rlo, rsize)
            except (OSError, RuntimeError):
                continue
            off = data.find(needle)
            while off != -1 and off % 8 == 0:
                addr = rlo + off
                new_base = shi + int(
                    os.environ.get("D2_WIDEN_SIZE", "0x10000"), 0)
                write_mem(fh, addr, struct.pack("<Q", new_base))
                check = struct.unpack("<Q", read_mem(fh, addr, 8))[0]
                if check == new_base:
                    fixed += 1
                    log("TEB at %#x: StackBase %#x -> %#x"
                        % (addr, shi, new_base))
                off = data.find(needle, off + 8)
    log("widened %d TEB stack(s)" % fixed)
    return fixed


def find_tebs(fh, pid):
    """Return TEB addresses (located by the StackBase/StackLimit pair).

    Works both before and after widen_teb_stacks (which raises StackBase by
    D2_WIDEN_SIZE): probe both the original and the widened base.
    """
    widen = int(os.environ.get("D2_WIDEN_SIZE", "0x10000"), 0)
    regions = []
    for line in _maps(pid).splitlines():
        parts = line.split(" ", 3)
        rng, perms = parts[0], parts[1]
        if "rw" not in perms:
            continue
        lo, hi = (int(x, 16) for x in rng.split("-"))
        regions.append((lo, hi))
    tebs = set()
    for slo, shi in regions:
        ssize = shi - slo
        if ssize < (1 << 20) or ssize > (64 << 20):
            continue
        for delta in (0, widen):
            needle = struct.pack("<QQ", shi + delta, slo)
            for rlo, rhi in regions:
                if rhi - rlo > (8 << 20):
                    continue
                try:
                    data = read_mem(fh, rlo, rhi - rlo)
                except (OSError, RuntimeError):
                    continue
                off = data.find(needle)
                while off != -1:
                    if off % 8 == 0:
                        tebs.add(rlo + off)
                    off = data.find(needle, off + 8)
    return sorted(tebs)


def _ntdll_symbols():
    """{addr: name} for the unix ntdll.so of the active Proton."""
    so = None
    for cand in (
        os.path.expanduser("~/.local/share/bedrock-on-linux/proton/"
                           "GDK-Proton-xuser/files/lib/wine/x86_64-unix/"
                           "ntdll.so"),
    ):
        if os.path.exists(cand):
            so = cand
            break
    if not so:
        return {}
    try:
        out = subprocess.run(["nm", "-D", "--defined-only", so],
                             capture_output=True, text=True, timeout=30).stdout
    except Exception:
        return {}
    syms = {}
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].strip():
            try:
                syms[int(parts[0], 16)] = parts[2].split("@@")[0]
            except ValueError:
                pass
    return syms


def ressn_snapshot(fh, pid):
    """Dump KUSD version fields and Wine's syscall dispatch table layout.

    Background: Wine's SSN numbering diverges from Windows 10's at SSN 7
    (Wine puts NtDeviceIoControlFile at 7, Windows has NtWriteFile there),
    so every game gadget syscall with SSN >= 7 dispatches to the wrong Wine
    function. This snapshot reads the per-thread table (TEB+0x370) so we can
    remap it to Windows numbering.
    """
    syms = _ntdll_symbols()
    base = 0
    for line in _maps(pid).splitlines():
        if "x86_64-unix/ntdll.so" in line and "r" in line.split()[1]:
            base = int(line.split("-", 1)[0], 16)
            break
    log("ntdll.so base %#x (%d symbols)" % (base, len(syms)))

    kusd = read_mem(fh, 0x7ffe0000, 0x400)
    vals = struct.unpack_from("<10I", kusd, 0x260)
    log("KUSD+0x260 NtBuildNumber=%d 0x264 ProductType=%d 0x26c NativeArch=%d "
        "0x270 NtMajor=%d 0x274 NtMinor=%d" % vals[:5])
    log("KUSD+0x308 gate flag=%#x" % struct.unpack_from("<I", kusd, 0x308)[0])
    try:
        gate = struct.unpack("<Q", read_mem(fh, 0x7ffe1000, 8))[0]
        log("gate ptr [0x7ffe1000]=%#x" % gate)
    except OSError as exc:
        log("gate ptr unreadable: %s" % exc)

    tebs = find_tebs(fh, pid)
    log("TEBs (%d): %s" % (len(tebs), " ".join(hex(t) for t in tebs[:8])))
    seen_tables = set()
    for t in tebs:
        # find_tebs returns the address of the StackBase field (TEB+0x8).
        teb = t - 8
        try:
            p = struct.unpack("<Q", read_mem(fh, teb + 0x370, 8))[0]
        except OSError:
            continue
        if p in seen_tables or not p:
            continue
        seen_tables.add(p)
        hdr = struct.unpack("<4Q", read_mem(fh, p, 32))
        log("table %#x (TEB %#x): [+0]=%#x [+8]=%#x [+0x10]=%#x [+0x18]=%#x"
            % ((p, teb) + hdr))
        fn_arr, limit, argc_arr = hdr[0], hdr[2], hdr[3]
        n = min(limit, 800)
        try:
            fns = struct.unpack("<%dQ" % n, read_mem(fh, fn_arr, 8 * n))
        except (OSError, RuntimeError) as exc:
            log("  fn array unreadable: %s" % exc)
            continue
        names = [(fns[i] - base, syms.get(fns[i] - base, "?"))
                 if base else (0, "?") for i in range(n)]
        sample = " ".join("%d=%s" % (i, names[i][1]) for i in range(min(20, n)))
        log("  SSN->fn (first 20): %s" % sample)
        argc = read_mem(fh, argc_arr, n) if argc_arr else b""
        log("  argc bytes (first 40): %s"
            % " ".join(str(argc[i]) for i in range(min(40, len(argc)))))
    return seen_tables


def _find_syscall_gadget(fh, pid):
    """Return a tracee address holding a `syscall` (0f 05) instruction."""
    for line in _maps(pid).splitlines():
        parts = line.split(" ", 2)
        rng, perms = parts[0], parts[1]
        if "x" not in perms:
            continue
        lo, hi = (int(x, 16) for x in rng.split("-"))
        if hi - lo > 0x800000:
            continue
        try:
            data = read_mem(fh, lo, hi - lo)
        except (OSError, RuntimeError):
            continue
        off = data.find(b"\x0f\x05")
        if off != -1:
            return lo + off
    return None


def _inject_mprotect(fh, pid, sc_addr, addr, length):
    """Run mprotect(addr, length, PROT_READ|PROT_WRITE) inside the tracee."""
    tid = pid
    regs = user_regs_struct()
    if libc.ptrace(PTRACE_GETREGS, tid, 0, ctypes.byref(regs)) != 0:
        log("mprotect: GETREGS failed: %s" % os.strerror(ctypes.get_errno()))
        return False
    # consume the pending PTRACE_ATTACH stop so the later waitpid sees our
    # singlestep trap and not a stale SIGSTOP
    deadline = time.time() + 3
    while time.time() < deadline:
        try:
            wpid, status = os.waitpid(tid, os.WNOHANG)
        except ChildProcessError:
            break
        if wpid == tid:
            break
        time.sleep(0.01)
    saved = user_regs_struct.from_buffer_copy(regs)
    regs.rip = sc_addr
    regs.rax = 10  # __NR_mprotect
    regs.rdi = addr
    regs.rsi = length
    regs.rdx = 3  # PROT_READ | PROT_WRITE
    if libc.ptrace(PTRACE_SETREGS, tid, 0, ctypes.byref(regs)) != 0:
        log("mprotect: SETREGS failed: %s" % os.strerror(ctypes.get_errno()))
        return False
    rc = libc.ptrace(PTRACE_SINGLESTEP, tid, 0, 0)
    if rc != 0:
        log("mprotect: SINGLESTEP failed: %s" % os.strerror(ctypes.get_errno()))
        libc.ptrace(PTRACE_SETREGS, tid, 0, ctypes.byref(saved))
        return False
    rax = None
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            wpid, status = os.waitpid(tid, 0)
        except (ChildProcessError, OSError):
            break
        if wpid == tid:
            out = user_regs_struct()
            if libc.ptrace(PTRACE_GETREGS, tid, 0, ctypes.byref(out)) == 0:
                rax = out.rax
            break
    libc.ptrace(PTRACE_SETREGS, tid, 0, ctypes.byref(saved))
    if rax is None:
        log("mprotect %#x: no stop after SINGLESTEP" % addr)
        return False
    if rax != 0:
        log("mprotect %#x failed inside tracee: rax=%#x" % (addr, rax))
        return False
    return True


def mprotect_above_stacks(fh, pid):
    """Make the page directly above each thread stack writable.

    In this engine the page above the PE thread stacks is the read-only
    apisetschema.dll mapping. The game's protected code runs with rsp at
    the very top of its stack and touches [rsp] one slot ABOVE the recorded
    StackBase; on Windows that memory is writable, here it is apisetschema
    mapped r--p, so the access faults and the game dies in its exception
    path. Flip those pages to rw via a ptrace-injected mprotect so the
    access simply succeeds and no exception happens at all.
    """
    regs = []
    for line in _maps(pid).splitlines():
        parts = line.split(" ", 2)
        rng, perms = parts[0], parts[1]
        lo, hi = (int(x, 16) for x in rng.split("-"))
        regs.append((lo, hi, perms))
    targets = set()
    for lo, hi, perms in regs:
        if "rw" not in perms or not (1 << 20) <= hi - lo <= (64 << 20):
            continue
        for alo, ahi, aperms in regs:
            if alo == hi and "r" in aperms and "w" not in aperms:
                # the game's protected code grows its stack UPWARD past the
                # recorded top, one page at a time (each probe faults on
                # Windows and the exception handler commits the page) --
                # make the whole read-only region above writable at once
                targets.add((hi, ahi - hi))
    if not targets:
        return 0  # nothing yet; caller polls
    sc_addr = _find_syscall_gadget(fh, pid)
    if sc_addr is None:
        log("mprotect: no syscall gadget found in tracee")
        return 0
    done = 0
    for addr, length in sorted(targets):
        if _inject_mprotect(fh, pid, sc_addr, addr, length):
            done += 1
            log("mprotect: %#x (+%#x) above stack -> rw" % (addr, length))
    log("mprotect: %d region(s) flipped" % done)
    return done


def find_cave(text, text_rva, size=11):
    """Find a run of int3 padding in .text to host the gate-call cave.

    Prefer padding near the syscall gadgets: the tamper scanner tolerates
    modifications in that neighbourhood (the gadget sites themselves are
    patched in every passing configuration) but flagged the first padding
    run in .text (+0x5274), which made the whole patch ineffective.
    """
    search_order = []
    # gadget neighbourhood first: 0x80c0000..0x80d8000
    lo, hi = 0x80C0000, 0x80D8000
    seg = text[lo - text_rva:hi - text_rva]
    for pad in (b"\xcc" * size, b"\x90" * size, b"\x00" * size):
        off = seg.find(pad)
        while off != -1:
            search_order.append((lo + off, pad))
            off = seg.find(pad, off + 1)
    # fall back to anywhere in .text
    for pad in (b"\xcc" * size, b"\x90" * size, b"\x00" * size):
        off = text.find(pad)
        while off != -1:
            search_order.append((text_rva + off, pad))
            off = text.find(pad, off + 1)
    if not search_order:
        return None, None
    cave_rva, pad = search_order[0]
    return cave_rva, pad


def verify_and_patch(fh, base, dry_run, tids=None):
    """Verify every pattern, then write. Returns a description list."""
    plans = []  # (addr, expected, replacement, label)

    text = read_mem(fh, base + TEXT_RVA, TEXT_SIZE)

    # v1 replaces whole gadgets with inline gate calls and needs no cave.
    # Keep v1 byte-identical to the original successful run: do NOT write
    # anything into .text padding (a code checksum over .text would flag
    # it and the tamper response wipes our whole patch).
    nostatic = bool(os.environ.get("D2_NOSTATIC"))
    if nostatic:
        log("static gadget/cave patching disabled (D2_NOSTATIC): "
            "the cave stub's `not r15` clobbers the init's zero constant "
            "and breaks the gate init's alloc when it runs post-resume")
    v1 = bool(os.environ.get("D2_V1"))
    vb = bool(os.environ.get("D2_VB"))
    vc = bool(os.environ.get("D2_VC"))
    cave_rva = None
    gate_stub = GATE_STUB  # call [0x7ffe1000]; not r15; ret
    # VB mode: static gadgets keep the original "not [rsp]; xchg" prefix
    # (stack-top call sites fault on the ORIGINAL `not [rsp]` instruction,
    # which the game's handler is far more likely to accept than bytes we
    # injected) and emulate the syscall inline.  No cave needed.
    if not v1 and not vb and not vc:
        cave_rva, pad = find_cave(text, TEXT_RVA)
        if cave_rva is None:
            raise RuntimeError("no code cave found in .text for the gate stub")
        log("gate stub cave at +0x%x (was %s padding)"
            % (cave_rva, pad[:2].hex()))
        assert len(gate_stub) <= len(pad)
    # v2 (default): keep every byte of the obfuscated wrapper and replace
    # only "syscall; not r15" with a call into the cave.  v1 (D2_V1=1):
    # replace the whole gadget with a bare gate call.  VB (D2_VB=1):
    # keep the first two wrapper instructions, then a bare gate call.
    for rva in STATIC_SITES:
        if v1:
            repl = GATE_CALL + b"\x90" * 10
        elif vc:
            repl = VC_STATIC
        elif vb:
            repl = VB_STATIC
        else:
            site = rva + 8  # offset of "0f 05 49 f7 d7" inside OLD_STATIC
            rel = cave_rva - (site + 5)
            repl = (OLD_STATIC[:8] + b"\xe8" + struct.pack("<i", rel)
                    + OLD_STATIC[13:])
        assert len(repl) == len(OLD_STATIC)
        plans.append((base + rva, OLD_STATIC, repl,
                      "static syscall gadget +0x%x" % rva))

    # The dynamic-gadget builder: the movabs immediate IS the gadget code
    # copied to a runtime page; point it at gate code instead.  Default is
    # the tail-call form (jmp [gate]); D2_IMM_CALL=1 restores the original
    # known-good call[gate];ret form (double-ret through the page's last
    # byte) that the successful old runs used.
    imm_repl = GATE_CALL if os.environ.get("D2_IMM_CALL") else GATE_JMP
    new_cmp = NEW_CMP_CALL if os.environ.get("D2_IMM_CALL") else NEW_CMP_JMP
    plans.append((base + IMM_SITE, OLD_IMM, b"\x48\xb9" + imm_repl,
                  "dynamic-gadget immediate +0x%x" % IMM_SITE))

    # The variant gadget (tamper-sink tail): full replacement, as before.
    plans.append((base + VARIANT_SITE, OLD_STATIC_SHORT,
                  GATE_CALL + b"\x90" * 2,
                  "variant syscall gadget +0x%x" % VARIANT_SITE))

    # Integrity constants that verify the dynamic gadget's bytes.
    cmp_sites = [TEXT_RVA + m.start()
                 for m in re.finditer(re.escape(OLD_CMP), text)]
    for rva in cmp_sites:
        plans.append((base + rva, OLD_CMP, new_cmp,
                      "integrity constant +0x%x" % rva))

    # Dispatch trampolines: v2 keeps them (the game's initializer runs and
    # populates the table itself); v1 parks the return address on the stack
    # instead of r15, so the xchg must go.
    tramp_sites = []
    if v1 or vc:
        for m in re.finditer(re.escape(TRAMP_XCHG + TRAMP_JMP), text):
            o = m.start()
            rel = struct.unpack_from("<i", text, o + 6)[0]
            if TEXT_RVA + o + 10 + rel == DYNAMIC_TABLE_RVA:
                tramp_sites.append(TEXT_RVA + o)
        for rva in tramp_sites:
            plans.append((base + rva, TRAMP_XCHG, b"\x90" * 4,
                          "trampoline xchg +0x%x" % rva))

    # verify everything first; abort before any write on any mismatch
    for addr, expected, _, label in plans:
        actual = read_mem(fh, addr, len(expected))
        if actual != expected:
            raise RuntimeError(
                "%s: bytes do not match\n  expected %s\n  found    %s"
                % (label, expected.hex(), actual.hex()))
    log("verified %d patch site(s): %d gadget(s), %d integrity constant(s)"
        % (len(plans), len(STATIC_SITES) + 2, len(cmp_sites)))

    if nostatic:
        # verify-only: write nothing into .text; keep the game's own
        # alloc gadget + trampoline builder intact so the gate init can
        # complete after resume.  Null-deref patching still runs.
        log("D2_NOSTATIC: 0 static site(s) written")
        if dry_run:
            return plans
        if os.environ.get("D2_KEEPGATE"):
            keep_gate(fh, base)
        if os.environ.get("D2_NONULLPATCH"):
            log("null-deref patching disabled (D2_NONULLPATCH)")
        else:
            patch_null_derefs(fh, base)
        if os.environ.get("D2_FIX_TEB") and GAME_PID:
            widen_teb_stacks(fh, GAME_PID)
        return plans

    if dry_run:
        log("dry run: nothing written")
        return plans

    # Cave first: write the gate stub so the gadget calls land on valid
    # code the moment the gadget bytes change.  v1 writes no cave at all.
    if cave_rva is not None:
        plans.append((base + cave_rva, pad,
                      gate_stub + pad[len(gate_stub):],
                      "gate stub cave +0x%x" % cave_rva))
    for addr, _, replacement, label in plans:
        write_mem(fh, addr, replacement)
        check = read_mem(fh, addr, len(replacement))
        if check != replacement:
            raise RuntimeError("%s: write did not stick" % label)
    log("wrote %d patch site(s)" % len(plans))
    if os.environ.get("D2_NONULLPATCH"):
        log("null-deref patching disabled (D2_NONULLPATCH)")
    else:
        patch_null_derefs(fh, base)
    if os.environ.get("D2_FIX_TEB") and GAME_PID:
        widen_teb_stacks(fh, GAME_PID)
    return plans


NULLDERF_PAT = re.compile(
    rb'\x4c\x8b\x15(....)'            # mov r10,[rip+rel32]  (gate_ptr)
    rb'\x4d\x8b\x12'                  # mov r10,[r10]        <- NULL-deref
    rb'\x49\xc1\xea\x30'              # shr r10,0x30
    rb'\x49\x81\xca(....)'            # or r10,<imm32>  (any per-site magic)
    rb'\x49\x81\xfa(....)'            # cmp r10,<imm32> (any per-site magic)
    rb'\x41\x5a'                      # pop r10
    rb'\x74(.)'                       # je rel8 -> pass
, re.S)
NULLDERF_OFF, NULLDERF_LEN = 0x800000, 0x100000


def keep_gate(fh, base):
    """D2_KEEPGATE: NOP the gate init's writes to the dispatch globals so
    the init can never tear the (pre-installed or its own) gate down:
      +0x80AE466  mov [rip+..],rax  (7B) — store alloc result (0 on fail)
      +0x80AE46D  mov [rip+..],rax  (7B) — store alloc result (gate_base)
      +0x80AE55E  add [rip+..],rbx  (7B) — re-bias to its own trampoline
    With all three gone, lpcemu's pre-installed dispatch page survives
    every init pass, and the init's own keystream/trampoline writes go to
    the sacrificial page lpcemu keeps at [0x14ae76fe8].  Must run at
    suspend time: the code pages are EIO to /proc/*/mem while the game
    runs."""
    nops7 = b"\x90" * 7
    sites = (
        (0x80AE466, bytes.fromhex("4889057" "38bdc02"), nops7,
         "init store [gate_ptr],rax"),
        (0x80AE46D, bytes.fromhex("4889057" "48bdc02"), nops7,
         "init store [gate_base],rax"),
        (0x80AE55E, bytes.fromhex("48011d7b8adc02"), nops7,
         "init add [gate_ptr],rbx"),
    )
    for rva, expected, nops, label in sites:
        addr = base + rva
        actual = read_mem(fh, addr, len(expected))
        if actual == nops:
            log("keep-gate +0x%x: already NOPed" % rva)
            continue
        if actual != expected:
            log("keep-gate +0x%x: bytes do not match (%s), skipped"
                % (rva, actual.hex()))
            continue
        write_mem(fh, addr, nops)
        check = read_mem(fh, addr, len(nops))
        if check != nops:
            log("keep-gate +0x%x: write did not stick" % rva)
            continue
        log("keep-gate +0x%x: NOPed (%s)" % (rva, label))


def patch_null_derefs(fh, base):
    """Null-safe the re-dispatch gate checks: a NULL gate_ptr currently
    derefs at mov r10,[r10] and lands in the fatal sink.  Insert
    `test r10,r10; je <pass>` so the NULL case takes the game's own
    pass path (recoverable) instead.  Replacement is 37 bytes vs the
    32-byte match; the 5 overflow bytes are fail-sink-only.

    NOTE: the game's code region exposes at least two different views to
    external readers (plaintext vs a second code view), and which view a
    read sees varies with time and access pattern at patch time; minutes
    after launch the pages go EIO entirely.  Empirically the small reads
    used by the verify step and the 0x60-byte hexdump reliably see the
    plaintext view, so: try the known site directly first, then scan with
    small overlapping reads, retrying a few passes."""
    probe = bytes.fromhex('4c8b1506edd9024d8b12')

    def patch_one(addr_rva, match):
        old_rel8 = int.from_bytes(match.group(4), 'little', signed=True)
        off = 0
        je_off = off + 30
        pass_abs = je_off + 2 + old_rel8
        new = bytearray(match.group(0)[:7])        # mov r10,[gate_ptr]
        new += b'\x4d\x85\xd2'                     # test r10,r10
        rel = pass_abs - (7 + 3 + 2)               # je over the deref on NULL
        new += b'\x74' + (rel & 0xff).to_bytes(1, 'little')
        new += match.group(0)[7:-2]                # deref..pop r10 (orig)
        je2_at = len(new)
        rel2 = pass_abs - (je2_at + 2)
        if not (-128 <= rel <= 127 and -128 <= rel2 <= 127):
            log("null-deref +0x%x: rel out of range (%d/%d), skipped"
                % (addr_rva, rel, rel2))
            return False
        new += b'\x74' + (rel2 & 0xff).to_bytes(1, 'little')
        write_mem(fh, base + addr_rva, bytes(new))
        check = read_mem(fh, base + addr_rva, len(new))
        if check != bytes(new):
            log("null-deref +0x%x: write did not stick" % addr_rva)
            return False
        log("null-deref patch +0x%x (pass rel %+d)" % (addr_rva, old_rel8))
        return True

    # pass 0: the known crash-site page, direct page read (hexdump-style);
    # patch EVERY match in the page (there are at least two: 0x80d8051 and
    # 0x80d82d3)
    n = 0
    try:
        page = read_mem(fh, base + 0x80d8000, 0x1000)
        for m in NULLDERF_PAT.finditer(page):
            if patch_one(0x80d8000 + m.start(), m):
                n += 1
        if not n:
            log("null-deref: known site page: probe@%s no pattern"
                % page.find(probe))
    except OSError as exc:
        log("null-deref: known site read failed: %s" % exc)
    # always: hexdump the second re-dispatch copy (rva 0x80d8a94) — its
    # gate check may use different (or,cmp) magic than the patched sites
    try:
        dump = read_mem(fh, base + 0x80d8a94, 0x80)
        for i in range(0, len(dump), 16):
            log("redispatch 0x%08x  %s" % (0x80d8a94 + i,
                                           dump[i:i+16].hex(' ')))
    except OSError as exc:
        log("null-deref redispatch dump failed: %s" % exc)

    # passes 1..N: small overlapping reads over the scan range (other pages)
    if not n:
        for attempt in range(3):
            found = []
            a = base + NULLDERF_OFF
            end = base + NULLDERF_OFF + NULLDERF_LEN
            win = 0x60
            step = 0x40
            ok_pages = bad_pages = 0
            while a < end:
                try:
                    buf = read_mem(fh, a, win)
                except OSError:
                    buf = b''
                if len(buf) == win:
                    ok_pages += 1
                else:
                    bad_pages += 1
                for m in NULLDERF_PAT.finditer(buf):
                    rva = NULLDERF_OFF + (a - base) + m.start()
                    found.append((rva, m))
                a += step
            log("null-deref small-scan pass %d: ok=%d short=%d found=%d"
                % (attempt, ok_pages, bad_pages, len(found)))
            if not found and ok_pages == 0:
                break
            for rva, m in found:
                # re-read at the exact site to get a fresh match object
                try:
                    site = read_mem(fh, base + rva, 0x40)
                except OSError:
                    continue
                m2 = NULLDERF_PAT.search(site)
                if m2 and m2.start() == 0 and patch_one(rva, m2):
                    n += 1
            if n:
                break
    if not n:
        log("null-deref: 0 sites matched in scan range")
        # diagnostic: hexdump around the known crash site rva 0x80d82d3
        try:
            dump = read_mem(fh, base + 0x80d82b0, 0x60)
            for i in range(0, len(dump), 16):
                log("0x%08x  %s" % (0x80d82b0 + i, dump[i:i+16].hex(' ')))
        except OSError as exc:
            log("null-deref dump failed: %s" % exc)
    return n


def selftest(path):
    """Apply the patches to a copy of the decrypted exe and disassemble."""
    with open(path, "rb") as fh:
        image = bytearray(fh.read())
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    nsec = struct.unpack_from("<H", image, pe + 6)[0]
    opt = struct.unpack_from("<H", image, pe + 20)[0]
    first = pe + 24 + opt
    text = None
    for i in range(nsec):
        o = first + 40 * i
        if image[o:o + 8].rstrip(b"\0") == b".text":
            _vsize, va, rsize, rptr = struct.unpack_from("<IIII", image, o + 8)
            text = (va, rsize, rptr)
    if not text:
        sys.exit("selftest: no .text section")
    va, rsize, rptr = text

    def file_off(rva):
        return rptr + (rva - va)

    patched = 0
    if os.environ.get("D2_VC"):
        st = VC_STATIC
    elif os.environ.get("D2_VB"):
        st = VB_STATIC
    else:
        st = GATE_CALL + b"\x90" * 10
    for rva in STATIC_SITES:
        o = file_off(rva)
        assert bytes(image[o:o + len(OLD_STATIC)]) == OLD_STATIC, hex(rva)
        image[o:o + 18] = st
        patched += 1
    o = file_off(VARIANT_SITE)
    assert bytes(image[o:o + 10]) == OLD_STATIC_SHORT
    image[o:o + 10] = GATE_CALL + b"\x90" * 2
    patched += 1
    o = file_off(IMM_SITE)
    assert bytes(image[o:o + len(OLD_IMM)]) == OLD_IMM
    image[o:o + 10] = b"\x48\xb9" + (
        GATE_CALL if os.environ.get("D2_IMM_CALL") else GATE_JMP)
    patched += 1
    blob = bytes(image[rptr:rptr + rsize])
    n = 0
    for m in re.finditer(re.escape(OLD_CMP), blob):
        s = rptr + m.start()
        image[s:s + 7] = (NEW_CMP_CALL if os.environ.get("D2_IMM_CALL")
                          else NEW_CMP_JMP)
        n += 1
    patched += n
    t = 0
    for m in re.finditer(re.escape(TRAMP_XCHG + TRAMP_JMP), blob):
        o = m.start()
        rel = struct.unpack_from("<i", blob, o + 6)[0]
        if va + o + 10 + rel == DYNAMIC_TABLE_RVA:
            image[rptr + o:rptr + o + 4] = b"\x90" * 4
            t += 1
    patched += t
    log("selftest: %d site(s) patched cleanly (%d trampoline xchgs)"
        % (patched, t))

    for rva, size in [(0x80CA6D8, 0x40), (0x80CA8A0, 0x30),
                      (0x80AE51C, 0x20), (0x80D8270, 0x90)]:
        open("/tmp/d2selftest.bin", "wb").write(
            bytes(image[file_off(rva):file_off(rva) + size]))
        out = subprocess.run(
            ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64", "-M",
             "intel", "--adjust-vma", hex(IMAGE_BASE + rva),
             "/tmp/d2selftest.bin"], capture_output=True, text=True).stdout
        log("--- +%x after patch ---" % rva)
        log("\n".join(out.splitlines()[7:]))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--exe-name", default=EXE_NAME)
    ap.add_argument("--wait", type=float, default=120,
                    help="seconds to wait for the game process")
    ap.add_argument("--image-base", type=lambda s: int(s, 0), default=IMAGE_BASE)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--selftest", metavar="DECRYPTED_EXE")
    args = ap.parse_args()

    if args.selftest:
        selftest(args.selftest)
        return

    if os.geteuid() != 0:
        sys.exit("needs root to ptrace the launcher's game process "
                 "(run with sudo)")

    log("waiting for the game image (start the game now)...")
    pid, base, reason = find_game_pid(args.exe_name, args.wait)
    if pid is None:
        sys.exit("game image not found within %g s" % args.wait)
    GAME_PID = pid
    log("found game process %d (image base %#x, %s)" % (pid, base, reason))

    detached = stop_process(pid)
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            verify_and_patch(fh, base, args.dry_run, detached)
    finally:
        resume(detached)

    if args.dry_run:
        log("dry run verified the live image; nothing written")
    else:
        log("patched; game resumed")
    log("Watching for exit (Ctrl-C to stop watching)...")
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except OSError:
            log("game exited early -- check "
                "~/.local/share/bedrock-on-linux/logs/crash.txt")
            return
        time.sleep(1)
    log("game still running after 90 s -- patch appears to have held.")


if __name__ == "__main__":
    main()
