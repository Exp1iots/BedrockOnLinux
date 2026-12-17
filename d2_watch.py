#!/usr/bin/env python3
"""Byte-watcher for the Dungeons II syscall-gate patch.

Polls every patched site in the live game process and logs any byte change,
plus transitions of the dynamic dispatch-table pointer at RVA 0xAE76FE0
(0 while the game's init has not built the table).

If the watched process's memory becomes unreadable (death, re-exec, or a
fresh copy of the game image elsewhere), it logs that state, rescans /proc
for other processes with the game image, and -- if D2_FOLLOW=1 -- re-applies
the syscall-gate patch set to any newly found copy so a re-spawned game gets
patched too. Answers, with timestamps: does the protection restore its
original bytes, does the game replace its own image, and does the table ever
get built?
"""
import ctypes
import os
import struct
import threading
import time

DYNAMIC_TABLE_RVA = 0xAE76FE0
IMAGE_BASE = 0x140000000
TABLE_ADDR = IMAGE_BASE + DYNAMIC_TABLE_RVA

PTRACE_ATTACH = 16
PTRACE_DETACH = 17
_libc = ctypes.CDLL("libc.so.6", use_errno=True)


def sample_rips(pid):
    """Briefly stop the process and return {tid: pc} for every thread."""
    tids = []
    try:
        tids = [int(t) for t in os.listdir("/proc/%d/task" % pid)]
    except OSError:
        return {}
    attached = []
    rips = {}
    try:
        for tid in tids:
            if _libc.ptrace(PTRACE_ATTACH, tid, 0, 0) == 0:
                attached.append(tid)
        deadline = time.time() + 3
        pending = set(attached)
        while pending and time.time() < deadline:
            for tid in list(pending):
                st = proc_state(tid) if os.path.exists(
                    "/proc/%d/stat" % tid) else None
                if st in ("t", "T"):
                    pending.discard(tid)
            if pending:
                time.sleep(0.005)
        for tid in attached:
            try:
                with open("/proc/%d/syscall" % tid) as fh:
                    parts = fh.read().split()
                # "nr a0..a5 sp pc" or "running"
                if len(parts) >= 9:
                    rips[tid] = int(parts[8], 16)
                else:
                    rips[tid] = None
            except (OSError, ValueError):
                rips[tid] = None
    finally:
        for tid in attached:
            _libc.ptrace(PTRACE_DETACH, tid, 0, 0)
    return rips


def scan_for_game(exe_name="Dungeons-WinGDK-Shipping.exe"):
    """Return [(pid, base, reason)] for every process with the game image."""
    hits = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/maps" % entry) as fh:
                maps = fh.read()
        except OSError:
            continue
        lines = maps.splitlines()
        base = None
        for line in lines:
            parts = line.split(" ", 5)
            if len(parts) < 6:
                continue
            start = int(parts[0].split("-", 1)[0], 16)
            if start == IMAGE_BASE:
                base = start
                hits.append((int(entry), base, parts[5].strip()))
                break
        if base is None:
            for line in lines:
                if exe_name in line:
                    hits.append((int(entry), IMAGE_BASE, "file-backed"))
                    break
    return hits


def proc_state(pid):
    try:
        with open("/proc/%d/stat" % pid) as fh:
            return fh.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return None


def _ppid(pid):
    try:
        with open("/proc/%d/stat" % pid) as fh:
            return fh.read().rsplit(")", 1)[1].split()[1]
    except (OSError, IndexError):
        return "?"


def _proc_status(pid):
    """One-line process summary: state, threads, cpu seconds."""
    try:
        with open("/proc/%d/stat" % pid) as fh:
            f = fh.read().rsplit(")", 1)[1].split()
        state, threads = f[0], f[17]
        utime, stime = int(f[11]), int(f[12])
        return "state=%s threads=%s cpu=%.1fs+%gs" % (
            state, threads, utime / 100.0, stime / 100.0)
    except (OSError, IndexError, ValueError):
        return "gone"


class ByteWatcher(threading.Thread):
    """sites: list of (label, addr, expected_bytes) after the patch."""

    def __init__(self, pid, sites, interval=0.1, max_seconds=240,
                 on_refound=None, rip_sample_every=None):
        super().__init__(daemon=True)
        self.pid = pid
        self.sites = sites
        self.interval = interval
        self.max_seconds = max_seconds
        self.on_refound = on_refound  # callback(pid) -> bool (re-patched)
        self.rip_sample_every = rip_sample_every
        self._last_rip = 0.0
        self.t0 = None
        self.stop_flag = threading.Event()
        self.events = []  # (t_offset, message)
        self.new_pids = []

    def _log(self, msg):
        t = time.time() - self.t0 if self.t0 else 0.0
        line = "watch T+%07.3f %s" % (t, msg)
        print(line, flush=True)
        self.events.append((t, msg))

    def run(self):
        self.t0 = time.time()
        baseline = {}
        last_table = None
        lost_since = None
        followed = set()
        retry_after = {}  # pid -> time of next re-patch attempt
        self._last_status = 0.0
        while not self.stop_flag.is_set():
            now = time.time()
            if now - self.t0 > self.max_seconds:
                self._log("watch window ended")
                break
            try:
                fh = open("/proc/%d/mem" % self.pid, "rb", 0)
            except OSError:
                fh = None
            if fh is None:
                status = "gone"
            else:
                try:
                    status = "ok"
                    empty = False
                    for label, addr, expected in self.sites:
                        fh.seek(addr)
                        got = fh.read(len(expected))
                        if not got:
                            empty = True
                            break
                        prev = baseline.get(label)
                        if prev is None:
                            baseline[label] = got
                            if got != expected:
                                self._log("%s baseline != patched: %s"
                                          % (label, got.hex()))
                        elif got != prev:
                            kind = ("REVERTED to original"
                                    if _is_original(got) else "changed to")
                            self._log("%s %s: %s (was %s)"
                                      % (label, kind, got.hex(), prev.hex()))
                            baseline[label] = got
                    if empty:
                        status = "empty"
                    elif last_table is not None or True:
                        try:
                            fh.seek(TABLE_ADDR)
                            val = struct.unpack("<Q", fh.read(8))[0]
                            if val != last_table:
                                self._log("dispatch table ptr: %#x" % val)
                                last_table = val
                        except struct.error:
                            status = "empty"
                        except OSError:
                            pass
                        try:
                            fh.seek(0x7FFE1000)
                            gptr = struct.unpack("<Q", fh.read(8))[0]
                            if gptr != getattr(self, "_last_gate", None):
                                self._log("syscall gate ptr: %#x" % gptr)
                                self._last_gate = gptr
                        except OSError:
                            pass
                finally:
                    fh.close()

            if status == "ok":
                lost_since = None
                dt = self.interval if now - self.t0 < 40 else 1.0
                if now - self._last_status > 5.0:
                    self._last_status = now
                    self._log("pid %d: %s" % (self.pid, _proc_status(
                        self.pid)))
                if (self.rip_sample_every and
                        now - self._last_rip > self.rip_sample_every):
                    self._last_rip = now
                    rips = sample_rips(self.pid)
                    for tid, pc in sorted(rips.items()):
                        rva = pc - IMAGE_BASE if pc else None
                        where = ("image+0x%x" % rva if rva is not None
                                 and 0 <= rva < 0xbdeb000 else hex(pc or 0))
                        self._log("  tid %d pc=%s" % (tid, where))
                self.stop_flag.wait(dt)
                continue

            # ---- memory lost: diagnose and try to reacquire ----
            if lost_since is None:
                lost_since = now
                st = proc_state(self.pid)
                ppid = _ppid(self.pid)
                self._log("memory unreadable (pid %d): state=%s ppid=%s (%s)"
                          % (self.pid, st, ppid, status))
            for pid, base, reason in scan_for_game():
                if pid == self.pid or pid in followed:
                    continue
                if retry_after.get(pid, 0) > now:
                    continue
                self._log("found game-image process: pid %d (base %#x, %s, "
                          "ppid=%s)" % (pid, base, reason, _ppid(pid)))
                if self.on_refound and self.on_refound(pid):
                    followed.add(pid)
                    self._log("re-patched new process %d; following it"
                              % pid)
                    self.pid = pid
                    baseline = {}
                    last_table = None
                    lost_since = None
                    followed.discard(pid)
                    break
                retry_after[pid] = time.time() + 1.0
            if lost_since and now - lost_since > 20:
                st = proc_state(self.pid)
                if st is None:
                    self._log("pid %d fully gone" % self.pid)
                    break
            self.stop_flag.wait(0.05)

    def summarize(self):
        return list(self.events)


def _is_original(got):
    # The patcher verifies original bytes before writing; if the site now
    # holds the original pattern we call it a revert.  Detect by pattern.
    if b"\x0f\x05" in got and b"\x48\xf7\x14\x24" in got:
        return True
    return got.startswith(b"\x48\xb9\x0f\x05")  # dynamic-gadget immediate
