#!/usr/bin/env python3
"""Combined Dungeons II diagnostic runner.

Spawns `bedrock-on-linux play` as a CHILD process (so Yama ptrace_scope=1
lets this parent patch the game without sudo), waits for the game image,
applies the d2_syscall_gate patch set, then watches for exit.
"""
import os
import sys
import time

import d2_syscall_gate as gate


def wait_and_patch(timeout=120):
    pid, base, reason = gate.find_game_pid(gate.EXE_NAME, timeout)
    if pid is None:
        print("game image not found within %g s" % timeout)
        return None
    gate.GAME_PID = pid
    print("found game process %d (base %#x, %s)" % (pid, base, reason))
    detached = gate.stop_process(pid)
    try:
        with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
            gate.verify_and_patch(fh, base, False)
            if os.environ.get("D2_FIX_TEB"):
                # Wine's main TEB may not be fully initialized the instant
                # the image maps; poll while the process stays frozen.
                deadline = time.time() + 15
                while time.time() < deadline:
                    if gate.widen_teb_stacks(fh, pid):
                        break
                    time.sleep(0.2)
    finally:
        gate.resume(detached)
    print("patched; game resumed")
    if os.environ.get("D2_FIX_TEB"):
        # Wine spins its threads up gradually; widen until it sticks, then
        # stop freezing the game.
        widened = 0
        for _ in range(6):  # a few tries; never freeze a live game forever
            if widened:
                break
            time.sleep(2)
            try:
                os.kill(pid, 0)
                list(os.listdir("/proc/%d/task" % pid))
            except OSError:
                break
            try:
                detached = gate.stop_process(pid)
            except Exception as exc:
                print("stop failed: %s" % exc)
                break
            try:
                with open("/proc/%d/mem" % pid, "r+b", 0) as fh:
                    widened = gate.widen_teb_stacks(fh, pid)
            finally:
                gate.resume(detached)
    return pid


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
    deadline = time.time() + 180
    while time.time() < deadline:
        if os.waitpid(pid, os.WNOHANG)[0] != 0:
            print("launcher exited after %d s" % (time.time() % 60))
            break
        time.sleep(1)
    else:
        print("launcher still running after 180 s -- game may be up!")


if __name__ == "__main__":
    main()
