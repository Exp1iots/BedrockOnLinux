#!/usr/bin/env python3
"""Combined Dungeons II diagnostic runner.

Spawns `bedrock-on-linux play` as a CHILD process (so Yama ptrace_scope=1
lets this parent patch the game without sudo), waits for the game image,
applies the d2_syscall_gate patch set, then watches for exit.
"""
import ctypes
import os
import sys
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
    if os.environ.get("D2_MPROTECT_AT"):
        at = float(os.environ["D2_MPROTECT_AT"])
        threading.Thread(target=mprotect_once_at, args=(pid, at),
                         daemon=True).start()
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
