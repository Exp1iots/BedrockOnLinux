#!/usr/bin/env python3
"""Watch Dungeons II gate-init globals via /proc/<pid>/mem (no ptrace).

Polls the globals that gate init depends on and logs every CHANGE:
  0x14ae76fe0  gate page pointer (the one that stays NULL)
  0x14ae76fe8  gate page base
  0x14b319ad8  syscall tree head (lazy-init by 0x80adeec)
  0x14b319acd  tree-lookup miss flag
  0x14b319aa0  game heap handle
  0x14b319a70  resolved RtlAllocateHeap fn ptr
  0x14b3196e0  captured module base #1 (ntdll?)
  0x14b319ac8  helper pid

Usage: python3 d2_watch2.py <logfile> [interval_s]
Finds the game pid by scanning /proc for wine-preloader processes whose
maps contain a 0x140000000 anon mapping. Exits when the game dies.
"""
import os
import sys
import time

TARGETS = [
    (0x14AE76FE0, "gate_ptr"),
    (0x14AE76FE8, "gate_base"),
    (0x14B319AD8, "tree_head"),
    (0x14B319ACD, "miss_flag"),
    (0x14B319AA0, "heap"),
    (0x14B319A70, "rtlalloc"),
    (0x14B3196E0, "mod1"),
    (0x14B3196E8, "mod2"),
    (0x14B319AC8, "helper_pid"),
]

LOG = sys.argv[1] if len(sys.argv) > 1 else "/tmp/d2_watch2.log"
DT = float(sys.argv[2]) if len(sys.argv) > 2 else 0.1


def log(msg):
    line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    try:
        with open(LOG, "a") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


def find_game(timeout=180):
    t0 = time.time()
    while time.time() - t0 < timeout:
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            try:
                exe = os.readlink("/proc/%s/exe" % p)
            except OSError:
                continue
            if "wine-preloader" not in exe and "wine" not in exe.rsplit("/", 1)[-1]:
                continue
            try:
                with open("/proc/%s/maps" % p) as fh:
                    maps = fh.read()
            except OSError:
                continue
            if "140000000-" in maps:
                return int(p)
        time.sleep(0.2)
    return None


def read_mem(fh, addr, n):
    fh.seek(addr)
    return fh.read(n)


def main():
    t0 = time.time()
    pid = None
    while True:
        if pid is None:
            pid = find_game()
            if pid is None:
                log("watch2: no game process found")
                return
            log("watch2: watching pid %d" % pid)
            prev = {}
        try:
            with open("/proc/%d/mem" % pid, "rb", 0) as fh:
                cur = {}
                for addr, name in TARGETS:
                    try:
                        n = 8 if name != "miss_flag" else 1
                        b = read_mem(fh, addr, n)
                        cur[name] = int.from_bytes(b, "little")
                    except (OSError, ValueError):
                        cur[name] = None
        except (OSError, ValueError):
            # pid gone (handoff or exit): re-find
            log("watch2: pid %d gone, re-scanning" % pid)
            pid = None
            time.sleep(0.2)
            continue
        for _, name in TARGETS:
            if cur[name] != prev.get(name):
                log("T+%07.2f %-10s = %s"
                    % (time.time() - t0, name,
                       "None" if cur[name] is None else hex(cur[name])))
        prev = cur
        time.sleep(DT)


if __name__ == "__main__":
    main()
