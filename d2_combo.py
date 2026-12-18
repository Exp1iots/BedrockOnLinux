#!/usr/bin/env python3
"""Combined Dungeons II diagnostic runner.

Spawns `bedrock-on-linux play` as a CHILD process (so Yama ptrace_scope=1
lets this parent patch the game without sudo), waits for the game image,
applies the d2_syscall_gate patch set, then watches for exit.
"""
import ctypes
import errno
import os
import sys
import struct
import threading
import time

import d2_syscall_gate as gate
import d2_watch

WATCHER = None


def proc_state(pid):
    return d2_watch.proc_state(pid)


def patch_pid(pid, base=0x140000000):
    """Apply the full gate patch set to a (new) game process, widen, retry."""
    print("re-patching game process %d" % pid)
    try:
        detached = gate.stop_process(pid)
    except Exception as exc:
        print("re-patch: stop failed: %s" % exc)
        return False
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            gate.verify_and_patch(fh, base, False)
            if os.environ.get("D2_FIX_TEB"):
                deadline = time.time() + 15
                while time.time() < deadline:
                    if gate.widen_teb_stacks(fh, pid):
                        break
                    time.sleep(0.2)
    except Exception as exc:
        print("re-patch failed: %s" % exc)
        return False
    finally:
        gate.resume(detached)
    print("re-patch of %d complete" % pid)
    if os.environ.get("D2_FIX_TEB"):
        widen_retries(pid)
    return True


def widen_once_at(pid, delay):
    """One single freeze, `delay` seconds from now: widen all TEBs."""
    time.sleep(delay)
    try:
        os.kill(pid, 0)
        list(os.listdir("/proc/%d/task" % pid))
    except OSError:
        return 0
    try:
        detached = gate.stop_process(pid)
    except Exception as exc:
        print("widen_once_at: stop failed: %s" % exc)
        return 0
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            n = gate.widen_teb_stacks(fh, pid)
        print("widen_once_at: widened %d TEB stack(s)" % n)
        return n
    finally:
        gate.resume(detached)


def widen_retries(pid, tries=6, delay=2.0):
    widened = 0
    for _ in range(tries):
        if widened:
            break
        time.sleep(delay)
        try:
            os.kill(pid, 0)
            list(os.listdir("/proc/%d/task" % pid))
        except OSError:
            break
        try:
            detached = gate.stop_process(pid)
        except Exception as exc:
            print("widen: stop failed: %s" % exc)
            break
        try:
            with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
                widened = gate.widen_teb_stacks(fh, pid)
        finally:
            gate.resume(detached)
    return widened


def mprotect_pass(pid, delay):
    """One quick mprotect pass: attach the leader thread only, inject,
    detach. Returns pages flipped, or -1 only when the game is really
    gone. Transient ptrace errors (racing with the patcher) are retried."""
    if delay:
        time.sleep(delay)
    for attempt in range(20):
        try:
            os.kill(pid, 0)
        except OSError:
            return -1
        if gate.libc.ptrace(gate.PTRACE_ATTACH, pid, 0, 0) == 0:
            break
        err = ctypes.get_errno()
        if err not in (ctypes.EPERM, ctypes.ESRCH):
            print("mprotect: ATTACH failed: %s"
                  % os.strerror(err), flush=True)
            return -1
        time.sleep(0.05)
    else:
        print("mprotect: ATTACH kept failing", flush=True)
        return -1
    flipped = -1
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            flipped = gate.mprotect_above_stacks(fh, pid)
    except Exception as exc:
        print("mprotect: %s" % exc, flush=True)
    finally:
        gate.libc.ptrace(gate.PTRACE_DETACH, pid, 0, 0)
    return flipped


def mprotect_once_at(pid, delay):
    """Poll tightly and flip the page above each PE thread stack the moment
    it exists: the stack-top access violation follows shortly after the
    stack appears, so sparse passes lose the race. See
    gate.mprotect_above_stacks."""
    print("mprotect thread armed (delay %g s)" % delay, flush=True)
    time.sleep(max(delay, 0.3))  # let the patcher's ptrace session finish
    deadline = time.time() + 20
    total = 0
    while time.time() < deadline:
        n = mprotect_pass(pid, 0)
        if n == -1:
            print("mprotect: game gone after %d page(s)" % total, flush=True)
            return
        if n > 0:
            total += n
            print("mprotect total: %d page(s)" % total, flush=True)
        time.sleep(0.01)


def wait_and_patch(timeout=120):
    pid, base, reason = gate.find_game_pid(gate.EXE_NAME, timeout)
    if pid is None:
        print("game image not found within %g s" % timeout)
        return None
    gate.GAME_PID = pid
    print("found game process %d (base %#x, %s)" % (pid, base, reason))
    delay = float(os.environ.get("D2_DELAY_S", "0"))
    if delay:
        print("delaying patch by %g s (let the protection's early sweep "
              "finish first)" % delay)
        deadline = time.time() + delay
        while time.time() < deadline:
            time.sleep(0.2)
            if proc_state(pid) is None:
                hits = d2_watch.scan_for_game()
                if not hits:
                    print("game process died during the delay and no "
                          "successor appeared")
                    return None
                pid, base, reason = hits[0]
                gate.GAME_PID = pid
                print("game hand-off during delay: now pid %d (%s)"
                      % (pid, reason))
    print("patching process %d" % pid)
    if os.environ.get("D2_LETALONE"):
        # The lpcemu engine preinstalls the whole gate now; the patch
        # flow's PTRACE_ATTACH trips the protection's anti-debug and the
        # game self-destructs within ~2s (runs 80-85 all died exactly
        # here: stop_process times out with "threads never stopped" and
        # the watcher sees a zombie).  Read-only state print only — same
        # wording so the launcher's grep still matches.
        try:
            with open("/proc/%d/mem" % pid, "rb", 0) as fh:
                fh.seek(0x7FFE0308)
                flag = fh.read(1)
                fh.seek(0x7FFE1000)
                ptr = fh.read(8)
            print("gate state at patch: flag=%s ptr=%s"
                  % (flag.hex(), ptr.hex()), flush=True)
        except OSError as exc:
            print("gate state unreadable: %s" % exc, flush=True)
        print("D2_LETALONE: patch flow skipped, game left running")
        return pid
    detached = gate.stop_process(pid)
    plans = None
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            # gate-installation diagnostics: Wine installs the syscall gate
            # (~0.44 s after image map yesterday); if the game's first
            # gadget syscall runs before that, a raw syscall reaches the
            # Linux kernel (sched_yield) and init derails
            try:
                fh.seek(0x7FFE0308)
                flag = fh.read(1)
                fh.seek(0x7FFE1000)
                ptr = fh.read(8)
                print("gate state at patch: flag=%s ptr=%s"
                      % (flag.hex(), ptr.hex()), flush=True)
            except OSError as exc:
                print("gate state unreadable: %s" % exc, flush=True)
            plans = gate.verify_and_patch(fh, base, False)
            if os.environ.get("D2_NT_ACP") or os.environ.get("D2_NT_SIP"):
                import d2_ntstub
                with open("/proc/%d/mem" % pid, "r+b", 0) as nfh:
                    table = d2_ntstub.find_table(nfh, pid)
                    if table is None:
                        print("ntstub: table not found at patch time")
                    else:
                        fn_array = struct.unpack(
                            "<Q", gate.read_mem(nfh, table, 8))[0]
                        print("ntstub: table 0x%x fn_array 0x%x"
                              % (table, fn_array))
                        if os.environ.get("D2_NT_ACP"):
                            d2_ntstub.patch_acp(
                                nfh, fn_array,
                                int(os.environ["D2_NT_ACP"], 16))
                        if os.environ.get("D2_NT_SIP"):
                            d2_ntstub.patch_sip(
                                nfh, fn_array,
                                int(os.environ["D2_NT_SIP"], 16),
                                int(os.environ["D2_NT_SIP8"], 16)
                                if os.environ.get("D2_NT_SIP8") else None)
            if os.environ.get("D2_STUB_SIP"):
                import d2_stub_ok
                d2_stub_ok.apply_sip_stub(
                    fh, pid, base, int(os.environ["D2_STUB_SIP"], 16))
            if os.environ.get("D2_MPROTECT_AT") is not None:
                # flip the pages above the thread stacks while the process
                # is frozen: the stack-top access violation follows within
                # ~0.3 s of resume and the poller may lose that race
                try:
                    if gate.mprotect_above_stacks(fh, pid):
                        print("mprotect during patch freeze")
                except Exception as exc:
                    print("in-freeze mprotect failed: %s" % exc)
            if os.environ.get("D2_FIX_TEB") and \
                    os.environ.get("D2_WIDEN_FREEZE"):
                # Slow path: poll for TEBs while the process stays frozen.
                # NOTE: freezing for ~15+ s may trip the protection's
                # watchdog; D2_WIDEN_FREEZE opts into it.
                deadline = time.time() + 15
                while time.time() < deadline:
                    if gate.widen_teb_stacks(fh, pid):
                        break
                    time.sleep(0.2)
    finally:
        gate.resume(detached)
    print("patched; game resumed")
    global WATCHER
    watcher = None
    if plans and not os.environ.get("D2_NOWATCH"):
        sites = [(label, addr, repl) for addr, _, repl, label in plans]
        watcher = d2_watch.ByteWatcher(
            pid, sites,
            interval=float(os.environ.get("D2_WATCH_MS", "100")) / 1000.0,
            max_seconds=float(os.environ.get("D2_WATCH_S", "240")),
            on_refound=(patch_pid if os.environ.get("D2_FOLLOW") else None),
            rip_sample_every=(float(os.environ.get("D2_RIP_S", "10"))
                              if os.environ.get("D2_RIP") else None))
        watcher.start()
        WATCHER = watcher
    if os.environ.get("D2_SYSPOLL"):
        threading.Thread(target=syscall_poller,
                         args=(pid, float(os.environ.get("D2_SYSPOLL_S",
                                                         "20"))),
                         daemon=True).start()
    if os.environ.get("D2_SPIN_SAMPLE"):
        threading.Thread(target=spin_sampler, args=(pid,),
                         daemon=True).start()
    if os.environ.get("D2_GADGET_BP"):
        threading.Thread(target=gadget_spy, args=(pid,),
                         daemon=True).start()
    if os.environ.get("D2_NTBP"):
        threading.Thread(target=nt_spy, args=(pid,),
                         daemon=True).start()
    if os.environ.get("D2_SCAN"):
        threading.Thread(target=memscan, args=(pid,),
                         daemon=True).start()
    if os.environ.get("D2_DEVBP"):
        threading.Thread(target=devspy, args=(pid,),
                         daemon=True).start()
    if os.environ.get("D2_MPROTECT_AT"):
        at = float(os.environ["D2_MPROTECT_AT"])
        threading.Thread(target=mprotect_once_at, args=(pid, at),
                         daemon=True).start()
    if os.environ.get("D2_RESSN"):
        # diagnostic: dump KUSD version fields + Wine's SSN dispatch table
        def ressn_thread():
            time.sleep(float(os.environ.get("D2_RESSN_AT", "3")))
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as sfh:
                    gate.ressn_snapshot(sfh, pid)
            except Exception as exc:
                print("ressn snapshot failed: %s" % exc, flush=True)
        threading.Thread(target=ressn_thread, daemon=True).start()
    if os.environ.get("D2_FIX_TEB"):
        if os.environ.get("D2_WIDEN_AT"):
            # single delayed widen instead of the retry loop
            at = float(os.environ["D2_WIDEN_AT"])
            threading.Thread(target=widen_once_at, args=(pid, at),
                             daemon=True).start()
        else:
            # Wine spins its threads up gradually; widen until it sticks,
            # then stop freezing the game.
            widen_retries(pid)
    return pid


def proc_syscall_line(tid):
    """Kernel-side syscall state: 'nr arg0..arg5 sp pc' or 'running'."""
    try:
        with open("/proc/%d/task/%d/syscall" % (pid_of(tid), tid)) as fh:
            return fh.read().strip()
    except OSError:
        return "gone"


def pid_of(tid):
    return tid  # /proc/<pid>/task/<tid>/... -- caller passes the pid


def load_maps(pid, anon=False):
    """[(start, end, perms, path)] from /proc/pid/maps. With anon=True,
    include anonymous mappings (path ''). The Dungeons II image is mapped
    by BOL from a deleted /dev/shm file, so its text is anonymous."""
    out = []
    try:
        with open("/proc/%d/maps" % pid) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 2:
                    continue
                a, b = parts[0].split("-")
                perms = parts[1]
                path = parts[5] if len(parts) >= 6 else ""
                if not path and not anon:
                    continue
                out.append((int(a, 16), int(b, 16), perms, path))
    except OSError:
        pass
    return out


def decode_pc(rip, maps, base=0x140000000):
    if base <= rip < base + 0x9000000:
        return "game+0x%x" % (rip - base)
    for lo, hi, _perms, path in maps:
        if lo <= rip < hi:
            return "0x%x %s+0x%x" % (rip, path.rsplit("/", 1)[-1],
                                     rip - lo)
    return "0x%x" % rip


def spin_sampler(pid, base=0x140000000):
    """When the game settles into the single-thread spin (state R, threads
    == 1, dispatch table still 0), ptrace-sample the leader's registers a
    few times. Runs inside this process so yama ptrace_scope=1 permits it
    (the game is our descendant via the launcher). Attach retries handle
    races with the TEB widener's own freeze cycles."""
    import d2_syscall_gate as gate
    time.sleep(float(os.environ.get("D2_SPIN_AT", "6")))
    GETREGS, ATTACH, DETACH = gate.PTRACE_GETREGS, 16, gate.PTRACE_DETACH
    maps = load_maps(pid)
    for n in range(int(os.environ.get("D2_SPIN_N", "6"))):
        try:
            os.kill(pid, 0)
        except OSError:
            print("spin-sample: game gone", flush=True)
            return
        for _ in range(10):
            if gate.libc.ptrace(ATTACH, pid, 0, 0) == 0:
                break
            if ctypes.get_errno() != errno.EPERM:
                break
            time.sleep(0.15)
        else:
            print("spin-sample: attach kept failing (widener race?)",
                  flush=True)
            return
        try:
            os.waitpid(pid, 0)
            regs = gate.user_regs_struct()
            if gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(regs)) != 0:
                print("spin-sample: GETREGS failed", flush=True)
                continue
            print("spin-sample %d: rip=%s rsp=0x%x r15=0x%x rax=0x%x "
                  "r10=0x%x rdx=0x%x r8=0x%x rcx=0x%x r9=0x%x rbx=0x%x "
                  "orig_rax=%d"
                  % (n, decode_pc(regs.rip, maps, base), regs.rsp,
                     regs.r15, regs.rax, regs.r10, regs.rdx, regs.r8,
                     regs.rcx, regs.r9, regs.rbx,
                     regs.orig_rax & 0xffffffffffffffff), flush=True)
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                    mf.seek(regs.rsp)
                    stack = mf.read(0x40)
                    qwords = [int.from_bytes(stack[i:i + 8], "little")
                              for i in range(0, 0x40, 8)]
                    print("spin-sample %d stack: %s"
                          % (n, " ".join(decode_pc(q, maps, base)
                                         for q in qwords)), flush=True)
                    if os.environ.get("D2_SPIN_STACK"):
                        mf.seek(regs.rsp)
                        big = mf.read(0x200)
                        game_addrs = []
                        for i in range(0, len(big) - 7, 8):
                            q = int.from_bytes(big[i:i + 8], "little")
                            if base <= q < base + 0x8224beb:
                                game_addrs.append("+0x%x @rsp+0x%x"
                                                  % (q - base, i))
                        print("spin-sample %d game-returns: %s"
                              % (n, " ".join(game_addrs[:12])), flush=True)
                    if regs.r8:
                        mf.seek(regs.r8)
                        print("spin-sample %d [r8]: %s"
                              % (n, mf.read(0x20).hex()), flush=True)
            except OSError as exc:
                print("spin-sample %d: stack read failed: %s" % (n, exc),
                      flush=True)
            # dispatch table page: is it code, a pointer, or still zero?
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                    mf.seek(base + 0xAE76FE0)
                    print("spin-sample %d table page: %s"
                          % (n, mf.read(0x30).hex()), flush=True)
            except OSError as exc:
                print("spin-sample %d: table page read failed: %s"
                      % (n, exc), flush=True)
            print("spin-sample %d kernel: %s"
                  % (n, proc_syscall_line(pid)), flush=True)
        finally:
            gate.libc.ptrace(DETACH, pid, 0, 0)
        time.sleep(float(os.environ.get("D2_SPIN_DT", "1.5")))


def gadget_spy(pid, base=0x140000000):
    """Exec-breakpoints on the static/variant syscall gadgets: log rax
    (SSN) and the NT argument block at gate entry for each call, then
    restore and continue. Single-steps past the patched gadget before
    re-arming the breakpoint. Sites come from D2_BP_SITES (RVAs)."""
    import d2_syscall_gate as gate
    sites = [base + int(s, 16) for s in os.environ.get(
        "D2_BP_SITES", "80CA6E4,80CA7C2,80CA835,80CA8AB").split(",")]
    orig = {}
    max_hits = int(os.environ.get("D2_BP_N", "40"))
    time.sleep(float(os.environ.get("D2_BP_AT", "8")))
    GETREGS, SETREGS = gate.PTRACE_GETREGS, gate.PTRACE_SETREGS
    ATTACH, DETACH = 16, gate.PTRACE_DETACH
    STEP, CONT = 9, 7
    for _ in range(10):
        if gate.libc.ptrace(ATTACH, pid, 0, 0) == 0:
            break
        if ctypes.get_errno() != errno.EPERM:
            print("gadget-spy: attach failed: %s"
                  % os.strerror(ctypes.get_errno()), flush=True)
            return
        time.sleep(0.2)
    else:
        print("gadget-spy: attach kept failing", flush=True)
        return
    armed = set()
    try:
        os.waitpid(pid, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            for a in sites:
                mf.seek(a)
                orig[a] = mf.read(1)
                mf.seek(a)
                mf.write(b"\xcc")
                armed.add(a)
        print("gadget-spy: armed at %s"
              % ",".join("%x" % (a - base) for a in sites), flush=True)
        gate.libc.ptrace(CONT, pid, 0, 0)  # resume after the ATTACH stop
        maps = load_maps(pid)
        hits = 0
        while hits < max_hits:
            st = os.waitpid(pid, os.WNOHANG)
            if st == (0, 0):
                time.sleep(0.005)
                continue
            if not os.WIFSTOPPED(st[1]):
                break
            sig = os.WSTOPSIG(st[1])
            if sig != 5:  # SIGTRAP: forward anything else
                gate.libc.ptrace(CONT, pid, 0, sig)
                continue
            regs = gate.user_regs_struct()
            if gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(regs)) != 0:
                break
            site = regs.rip - 1
            if site not in armed:
                # stray trap: just continue
                gate.libc.ptrace(CONT, pid, 0, 0)
                continue
            armed.discard(site)
            ssn = regs.rax
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                    mf.seek(regs.rsp + 0x28)
                    args = [int.from_bytes(mf.read(8), "little")
                            for _ in range(5)]
                    inp = b""
                    if args[1] and args[2]:
                        mf.seek(args[1])
                        inp = mf.read(min(args[2], 0x18))
            except OSError as exc:
                args = [0] * 5
                inp = b"<%s>" % str(exc).encode()
            print("gadget-spy hit %d @+%x: ssn=%d r10=0x%x rdx=0x%x "
                  "r8=0x%x r9=0x%x arg5=0x%x arg6=0x%x arg7=0x%x "
                  "arg8=0x%x arg9=0x%x in=%s"
                  % (hits, site - base, ssn, regs.r10, regs.rdx, regs.r8,
                     regs.r9, args[0], args[1], args[2], args[3], args[4],
                     inp.hex()), flush=True)
            hits += 1
            # restore, re-execute the gadget instruction, re-arm
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(site)
                mf.write(orig[site])
            regs.rip = site
            gate.libc.ptrace(SETREGS, pid, 0, ctypes.byref(regs))
            gsize = 18 if site - base != 0x80CA8AB else 10
            while True:
                gate.libc.ptrace(STEP, pid, 0, 0)
                os.waitpid(pid, 0)
                r2 = gate.user_regs_struct()
                gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(r2))
                if not (site <= r2.rip < site + gsize):
                    break
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(site)
                mf.write(b"\xcc")
                armed.add(site)
            gate.libc.ptrace(CONT, pid, 0, 0)
        # done: restore and detach
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            for a in orig:
                mf.seek(a)
                mf.write(orig[a])
        print("gadget-spy: %d hits logged, restored" % hits, flush=True)
    except Exception as exc:
        print("gadget-spy: %s" % exc, flush=True)
        try:
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                for a in orig:
                    mf.seek(a)
                    mf.write(orig[a])
        except Exception:
            pass
    finally:
        gate.libc.ptrace(DETACH, pid, 0, 0)


def nt_spy(pid, base=0x140000000):
    """Exec-breakpoint at the entry of Wine's unix NtQueryInformationProcess
    (ntdll.so RVA from D2_NTBP_RVA): log handle, info class, buffer, length
    and the game-side return address for each call."""
    import d2_syscall_gate as gate
    rva = int(os.environ.get("D2_NTBP_RVA", "34580"), 16)
    max_hits = int(os.environ.get("D2_NTBP_N", "20"))
    time.sleep(float(os.environ.get("D2_NTBP_AT", "6")))
    GETREGS, SETREGS = gate.PTRACE_GETREGS, gate.PTRACE_SETREGS
    ATTACH, DETACH = 16, gate.PTRACE_DETACH
    STEP, CONT = 9, 7
    # find the exec mapping of ntdll.so unix lib; ELF load base = start of
    # the FIRST ntdll.so mapping (PT_LOAD #1 has vaddr 0)
    bp = None
    ntdll_base = None
    for lo, hi, perms, path in load_maps(pid):
        if path.endswith("ntdll.so"):
            if ntdll_base is None:
                ntdll_base = lo
            if "x" in perms and hi - ntdll_base > rva:
                bp = ntdll_base + rva
                break
    if bp is None:
        print("nt-spy: no ntdll.so exec mapping", flush=True)
        return
    for _ in range(10):
        if gate.libc.ptrace(ATTACH, pid, 0, 0) == 0:
            break
        if ctypes.get_errno() != errno.EPERM:
            print("nt-spy: attach failed", flush=True)
            return
        time.sleep(0.2)
    else:
        print("nt-spy: attach kept failing", flush=True)
        return
    try:
        os.waitpid(pid, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(bp)
            orig = mf.read(1)
            mf.seek(bp)
            mf.write(b"\xcc")
        print("nt-spy: armed at ntdll.so+0x%x (orig %s)" % (rva, orig.hex()),
              flush=True)
        gate.libc.ptrace(CONT, pid, 0, 0)
        hits = 0
        while hits < max_hits:
            st = os.waitpid(pid, os.WNOHANG)
            if st == (0, 0):
                time.sleep(0.005)
                continue
            if not os.WIFSTOPPED(st[1]):
                break
            sig = os.WSTOPSIG(st[1])
            if sig != 5:
                gate.libc.ptrace(CONT, pid, 0, sig)
                continue
            regs = gate.user_regs_struct()
            if gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(regs)) != 0:
                break
            if regs.rip != bp + 1:
                gate.libc.ptrace(CONT, pid, 0, 0)
                continue
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                    mf.seek(regs.rsp)
                    ret = int.from_bytes(mf.read(8), "little")
                    mf.seek(regs.rsp + 0x28)
                    retlen_ptr = int.from_bytes(mf.read(8), "little")
                    mf.seek(regs.r8)
                    buf = mf.read(0x10)
            except OSError as exc:
                ret, retlen_ptr = 0, 0
                buf = b"<%s>" % str(exc).encode()
            print("nt-spy hit %d: handle=0x%x class=0x%x buf=0x%x len=0x%x "
                  "retlen_ptr=0x%x ret=%s buf=%s"
                  % (hits, regs.rcx & 0xffffffffffffffff, regs.rdx,
                     regs.r8, regs.r9, retlen_ptr,
                     decode_pc(ret, load_maps(pid), base), buf.hex()),
                  flush=True)
            hits += 1
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(bp)
                mf.write(orig)
            regs.rip = bp
            gate.libc.ptrace(SETREGS, pid, 0, ctypes.byref(regs))
            gate.libc.ptrace(STEP, pid, 0, 0)
            os.waitpid(pid, 0)
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(bp)
                mf.write(b"\xcc")
            gate.libc.ptrace(CONT, pid, 0, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(bp)
            mf.write(orig)
        print("nt-spy: %d hits logged, restored" % hits, flush=True)
    except Exception as exc:
        print("nt-spy: %s" % exc, flush=True)
        try:
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(bp)
                mf.write(orig)
        except Exception:
            pass
    finally:
        gate.libc.ptrace(DETACH, pid, 0, 0)


def syscall_poller(pid, until=20.0, dt=1.0):
    """Log each thread's /proc syscall line every dt s: shows which Linux
    syscall the spin sits in (or 'running') without freezing the game."""
    t0 = time.time()
    while time.time() - t0 < until:
        try:
            tids = os.listdir("/proc/%d/task" % pid)
        except OSError:
            return
        lines = []
        for tid in tids:
            try:
                with open("/proc/%d/task/%s/syscall" % (pid, tid)) as fh:
                    lines.append("t%s: %s" % (tid, fh.read().strip()))
            except OSError:
                pass
        print("syspoll T+%05.1f %s" % (time.time() - t0, " | ".join(lines)),
              flush=True)
        time.sleep(dt)


def memscan(pid, base=0x140000000):
    """Scan executable mappings for syscall-gadget signatures:
    RAW  = 'syscall; not r15' gadget tail (0f 05 49 f7 d7)
    GATE = 'call [0x7ffe1000]' (ff 14 25 00 10 fe 7f)
    Answers: does the spin execute a copy of the gadget we did not patch?"""
    import d2_syscall_gate as gate
    time.sleep(float(os.environ.get("D2_SCAN_AT", "8")))
    RAW = b"\x0f\x05\x49\xf7\xd7"
    GATE = b"\xff\x14\x25\x00\x10\xfe\x7f"
    try:
        maps = load_maps(pid, anon=True)
    except OSError:
        return
    # exec mappings + the image's rw data (the dispatch table lives in it)
    maps = [(lo, hi, perms, path) for lo, hi, perms, path in maps
            if "x" in perms or (lo <= base + 0xAE76FE0 < hi)]
    # raw maps diagnostics: where is the game image in maps?
    try:
        with open("/proc/%d/maps" % pid) as fh:
            raw = fh.read()
        lines = raw.splitlines()
        print("memscan: raw maps lines=%d" % len(lines), flush=True)
        for ln in lines:
            if "Dungeons" in ln or ln.startswith("140000000") \
                    or "ntdll" in ln:
                print("memscan: maps| %s" % ln, flush=True)
    except OSError as exc:
        print("memscan: maps read failed: %s" % exc, flush=True)
    scanned = 0
    with open("/proc/%d/mem" % pid, "rb", 0) as mf:
        # direct reads of known patched sites as a sanity check
        for label, rva in (("gadget1", 0x80CA6E4), ("cave?", 0x80CA6E4)):
            try:
                mf.seek(base + rva)
                print("memscan direct %s: %s" % (label, mf.read(18).hex()),
                      flush=True)
            except OSError as exc:
                print("memscan direct %s failed: %s" % (label, exc),
                      flush=True)
        # locate and probe the game image's exec mapping specifically
        for lo, hi, perms, path in maps:
            if lo <= base + 0x80CA6E4 < hi:
                print("memscan: image mapping %s-0x%x %s %s (%.1f MB)"
                      % (hex(lo), hi, perms, path or "anon",
                         (hi - lo) / 1048576.0), flush=True)
                try:
                    mf.seek(lo)
                    got = mf.read(min(hi - lo, 0x1000000))
                    print("memscan: image probe read %d bytes" % len(got),
                          flush=True)
                except OSError as exc:
                    print("memscan: image probe failed: %s" % exc,
                          flush=True)
                break
        for lo, hi, perms, path in maps:
            if hi - lo > 0x20000000 or lo > 0x7ffffffff000:
                if hi - lo > 0x1000000:
                    print("memscan: CAP-SKIP %s-0x%x %s %s (%.1f MB)"
                          % (hex(lo), hi, perms, path or "anon",
                             (hi - lo) / 1048576.0), flush=True)
                continue
            if hi - lo > 0x400000:
                print("memscan: scanning %s-0x%x %s %s (%.1f MB)"
                      % (hex(lo), hi, perms, path or "anon",
                         (hi - lo) / 1048576.0), flush=True)
            try:
                mf.seek(lo)
                data = mf.read(hi - lo)
            except OSError as exc:
                print("memscan: skip %s-0x%x %s %s: %s"
                      % (hex(lo), hi, perms, path or "anon", exc),
                      flush=True)
                continue
            scanned += hi - lo
            for name, pat in (("RAW", RAW), ("GATE", GATE)):
                off = 0
                n = 0
                while True:
                    i = data.find(pat, off)
                    if i < 0:
                        break
                    if n < 6:
                        print("memscan %s @0x%x (%s) +0x%x  ctx=%s"
                              % (name, lo + i, (path or "anon")
                                 .rsplit("/", 1)[-1], i,
                                 data[max(0, i - 9):i + 14].hex()),
                              flush=True)
                    n += 1
                    off = i + 1
                if n > 6:
                    print("memscan %s @%s: %d total" % (name, path, n),
                          flush=True)
    print("memscan done, scanned %.1f MB" % (scanned / 1048576.0),
          flush=True)


def devspy(pid, base=0x140000000):
    """BP on Wine's PE-ntdll NtDeviceIoControlFile stub (mov r10,rcx;
    mov eax,7) and log the full 10-arg NT block: handle, ioctl code,
    buffers. Identifies the device call the game spins on."""
    import d2_syscall_gate as gate
    max_hits = int(os.environ.get("D2_DEV_N", "16"))
    time.sleep(float(os.environ.get("D2_DEV_AT", "6")))
    GETREGS, SETREGS = gate.PTRACE_GETREGS, gate.PTRACE_SETREGS
    ATTACH, DETACH = 16, gate.PTRACE_DETACH
    STEP, CONT = 9, 7
    STUB = b"\x4c\x8b\xd1\xb8\x07\x00\x00\x00"
    bp = None
    for lo, hi, perms, path in load_maps(pid, anon=True):
        if "x" not in perms or hi - lo > 0x20000000 \
                or lo > 0x7ffffffff000:
            continue
        try:
            with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                mf.seek(lo)
                data = mf.read(hi - lo)
        except OSError:
            continue
        hits = []
        off = 0
        while True:
            i = data.find(STUB, off)
            if i < 0:
                break
            hits.append(lo + i)
            off = i + 1
        if len(hits) > 50:  # the stub table, not a one-off copy
            bp = hits[0]
            print("devspy: stub table at 0x%x (%d SSN-7 stubs, first used)"
                  % (bp, len(hits)), flush=True)
            break
    if bp is None:
        print("devspy: no SSN-7 stub found", flush=True)
        return
    for _ in range(10):
        if gate.libc.ptrace(ATTACH, pid, 0, 0) == 0:
            break
        if ctypes.get_errno() != errno.EPERM:
            print("devspy: attach failed", flush=True)
            return
        time.sleep(0.2)
    else:
        print("devspy: attach kept failing", flush=True)
        return
    orig = None
    try:
        os.waitpid(pid, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(bp)
            orig = mf.read(1)
            mf.seek(bp)
            mf.write(b"\xcc")
        print("devspy: armed at 0x%x (orig %s)" % (bp, orig.hex()),
              flush=True)
        gate.libc.ptrace(CONT, pid, 0, 0)
        n = 0
        while n < max_hits:
            st = os.waitpid(pid, os.WNOHANG)
            if st == (0, 0):
                time.sleep(0.005)
                continue
            if not os.WIFSTOPPED(st[1]):
                break
            sig = os.WSTOPSIG(st[1])
            if sig != 5:
                gate.libc.ptrace(CONT, pid, 0, sig)
                continue
            regs = gate.user_regs_struct()
            if gate.libc.ptrace(GETREGS, pid, 0, ctypes.byref(regs)) != 0:
                break
            if regs.rip != bp + 1:
                gate.libc.ptrace(CONT, pid, 0, 0)
                continue
            try:
                with open("/proc/%d/mem" % pid, "rb", 0) as mf:
                    mf.seek(regs.rsp + 0x20)
                    a = [int.from_bytes(mf.read(8), "little")
                         for _ in range(6)]  # iosb, code, in, inlen, out
                    inp = b""
                    if a[2] and 0 < a[3] < 0x10000:
                        mf.seek(a[2])
                        inp = mf.read(min(a[3], 0x30))
                    outp = b""
                    if a[4] and 0 < a[5] < 0x10000:
                        mf.seek(a[4])
                        outp = mf.read(min(a[5], 0x20))
            except OSError as exc:
                a = [0] * 6
                inp = outp = b"<%s>" % str(exc).encode()
            print("devspy hit %d: handle=0x%x event=0x%x iosb=0x%x "
                  "code=0x%x in=0x%x/%d out=0x%x/%d inbuf=%s outbuf=%s"
                  % (n, regs.rcx & 0xffffffffffffffff, regs.rdx, regs.r8,
                     a[1], a[2], a[3], a[4], a[5], inp.hex(), outp.hex()),
                  flush=True)
            n += 1
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(bp)
                mf.write(orig)
            regs.rip = bp
            gate.libc.ptrace(SETREGS, pid, 0, ctypes.byref(regs))
            gate.libc.ptrace(STEP, pid, 0, 0)
            os.waitpid(pid, 0)
            with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                mf.seek(bp)
                mf.write(b"\xcc")
            gate.libc.ptrace(CONT, pid, 0, 0)
        with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
            mf.seek(bp)
            mf.write(orig)
        print("devspy: %d hits logged, restored" % n, flush=True)
    except Exception as exc:
        print("devspy: %s" % exc, flush=True)
        if orig:
            try:
                with open("/proc/%d/mem" % pid, "r+b", 0) as mf:
                    mf.seek(bp)
                    mf.write(orig)
            except Exception:
                pass
    finally:
        gate.libc.ptrace(DETACH, pid, 0, 0)


def wait_for_exit(launcher_pid, game_pid, watcher):
    deadline = time.time() + float(os.environ.get(
        'D2_EXIT_WAIT', '420'))
    while time.time() < deadline:
        if os.waitpid(launcher_pid, os.WNOHANG)[0] != 0:
            print("launcher exited")
            break
        # the game may hand off to a fresh process; trust the watcher's pid
        target = watcher.pid if watcher else game_pid
        try:
            os.kill(target, 0)
        except OSError:
            print("game process gone (crashed?) -- pulling crash.txt")
            try:
                with open(os.path.expanduser(
                        "~/.local/share/bedrock-on-linux/logs/crash.txt")) \
                        as cf:
                    print("".join(cf.readlines()[:40]))
            except OSError as exc:
                print("no crash.txt: %s" % exc)
            break
        time.sleep(0.5)
    else:
        print("launcher still running -- game may be up!")
    if watcher:
        watcher.stop_flag.set()
        watcher.join(timeout=5)
        evs = watcher.summarize()
        print("watcher events: %d" % len(evs))
        for t, msg in evs[-80:]:
            print("  T+%07.3f %s" % (t, msg))


def main():
    env = dict(os.environ)
    env.pop("WINEDLLOVERRIDES", None)
    if not os.environ.get("D2_NODIAG"):
        env["BOL_DIAG"] = "1"

    pid = os.fork()
    if pid == 0:
        os.execvpe("./bedrock-on-linux", ["./bedrock-on-linux", "play"], env)
        os._exit(127)

    game_pid = wait_and_patch()
    if game_pid is None:
        os.kill(pid, 15)
        sys.exit(1)
    wait_for_exit(pid, game_pid, WATCHER)


if __name__ == "__main__":
    main()
