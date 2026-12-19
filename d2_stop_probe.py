#!/usr/bin/env python3
"""Stop the live game, probe .pdata + maps + demap state, continue.

usage: python3 d2_stop_probe.py
Polls for the game pid, SIGSTOPs it ASAP (before the ~12s AV), runs the
pdata probe plus map/read checks, SIGCONTs in a finally.
"""
import os
import re
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def find_game(run):
    """Tail the watcher log for its 'watching PID' line (robust finder)."""
    import glob
    logs = glob.glob(f"/tmp/d2_watch{run}.log") or \
        sorted(glob.glob("/tmp/d2_watch*.log"), key=os.path.getmtime)
    if not logs:
        return None
    try:
        with open(logs[-1], "rb") as f:
            data = f.read(1 << 20)
        for ln in reversed(data.splitlines()):
            if b" watching " in ln:
                return int(ln.split(b" watching ")[1].split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return None


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else ""
    deadline = time.time() + 90
    pid = None
    while time.time() < deadline and pid is None:
        pid = find_game(run)
        if pid is None:
            time.sleep(0.05)
    if pid is None:
        print("no game pid found in 40s")
        return 1
    print(f"game pid {pid} -> SIGSTOP")
    os.kill(pid, signal.SIGSTOP)
    try:
        r = subprocess.run([sys.executable, os.path.join(HERE, "d2_pdata_probe.py"),
                            str(pid)], capture_output=True, text=True)
        print(r.stdout, r.stderr)

        maps = open(f"/proc/{pid}/maps").read()
        for tgt, label in (("148072", "fault page"), ("6fffffc5b", "caller"),
                           ("147e8c0", "ud site")):
            lines = [l for l in maps.splitlines()
                     if l.split()[0].split("-")[0] <= tgt <= l.split()[0].split("-")[1]
                     or (int(l.split()[0].split("-")[0], 16) <= int(tgt, 16)
                         < int(l.split()[0].split("-")[1], 16))]
            print(f"[{label}] {tgt}:")
            for l in lines[:3]:
                print(f"  {l}")

        try:
            with open(f"/proc/{pid}/mem", "rb", buffering=0) as f:
                f.seek(0x14807257c & ~0xFFF)
                page = f.read(0x1000)
            print(f"fault page read OK, first 32 bytes: {page[:32].hex()}")
            off = 0x14807257c & 0xFFF
            print(f"@fault 16 bytes: {page[off:off+16].hex()}")
        except OSError as e:
            print(f"fault page read FAILED: {e}")

        self_probe(pid, 0, "vehlist")

    finally:
        os.kill(pid, signal.SIGCONT)
        print("SIGCONT sent")
    return 0


def rd(pid, addr, size):
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as f:
        f.seek(addr)
        return f.read(size)


def self_probe(pid, ntdll, tag):
    """Locate wine PE module bases from maps, then the VEH list."""
    maps = open(f"/proc/{pid}/maps").read().splitlines()
    print(f"[{tag}] maps lines: {len(maps)}")
    for l in maps[:60]:
        print(f"    M {l}")
    if len(maps) > 60:
        for l in maps[60:120]:
            print(f"    m {l}")
    interesting = [0x6FFFFFF40A90, 0x6FFFFFC5BDF5, 0x7FFFFED28110]
    bases = {}
    for tgt in interesting:
        hits = [l for l in maps
                if int(l.split()[0].split("-")[0], 16) <= tgt
                < int(l.split()[0].split("-")[1], 16)]
        print(f"[{tag}] {tgt:#x}:")
        for l in hits[:2]:
            print(f"    {l}")
        if hits:
            bases[tgt] = int(hits[0].split()[0].split("-")[0], 16)
    kb = bases.get(0x6FFFFFF40A90)
    if kb is None:
        print(f"[{tag}] KUED VMA not found; maps near 6ffffff:")
        for l in maps:
            a, b = l.split()[0].split("-")
            if 0x6FFF00000000 <= int(a, 16) < 0x700100000000:
                print(f"    {l}")
        return
    print(f"[{tag}] ntdll PE base {kb:#x}")

    try:
        hdr = rd(pid, kb, 0x1000)
    except OSError as e:
        print(f"[{tag}] ntdll header unreadable: {e}")
        return
    if hdr[:2] != b"MZ":
        print(f"[{tag}] no MZ at {kb:#x}: {hdr[:8].hex()}")
        return
    e = int.from_bytes(hdr[0x3C:0x40], "little")
    coff = e + 4
    nsec = int.from_bytes(hdr[coff + 2:coff + 4], "little")
    optsz = int.from_bytes(hdr[coff + 16:coff + 18], "little")
    opt = coff + 20
    exp_rva, exp_sz = int.from_bytes(hdr[opt + 112:opt + 116], "little"), \
        int.from_bytes(hdr[opt + 116:opt + 120], "little")
    exp = rd(pid, ntdll + exp_rva, exp_sz)
    nnames = int.from_bytes(exp[24:28], "little")
    names_rva = int.from_bytes(exp[32:36], "little")
    funcs_rva = int.from_bytes(exp[28:32], "little")
    names = rd(pid, ntdll + names_rva, 4 * nnames)
    target = None
    for i in range(nnames):
        nrva = int.from_bytes(names[4 * i:4 * i + 4], "little")
        nm = rd(pid, ntdll + nrva, 64).split(b"\0")[0]
        if nm == b"RtlAddVectoredExceptionHandler":
            funcs = rd(pid, ntdll + funcs_rva, 4 * nnames)
            target = int.from_bytes(funcs[4 * i:4 * i + 4], "little")
            break
    if target is None:
        print(f"[{tag}] export not found")
        return
    print(f"[{tag}] RtlAddVectoredExceptionHandler rva={target:#x}")
    code = rd(pid, ntdll + target, 0xA0)
    print(f"[{tag}] code: {code[:0x40].hex()}")
    # scan for 48 8d 0d/05/15 (lea r64, [rip+d32]) - first data lea
    list_va = None
    for i in range(len(code) - 7):
        if code[i] == 0x48 and code[i + 1] == 0x8D and \
                (code[i + 2] & 0xC7) == 0x05:
            disp = int.from_bytes(code[i + 3:i + 7], "little", signed=True)
            rip = ntdll + target + i + 7
            list_va = rip + disp
            print(f"[{tag}] lea at +{i:#x} -> list head {list_va:#x}")
            break
    if list_va is None:
        print(f"[{tag}] no rip-relative lea found")
        return
    try:
        ent = rd(pid, list_va, 32)
    except OSError as ex:
        print(f"[{tag}] list head unreadable: {ex}")
        return
    flink = int.from_bytes(ent[0:8], "little")
    blink = int.from_bytes(ent[8:16], "little")
    print(f"[{tag}] head flink={flink:#x} blink={blink:#x}")
    seen = 0
    node = flink
    while node != list_va and seen < 8:
        try:
            nd = rd(pid, node, 32)
        except OSError as ex:
            print(f"[{tag}] node {node:#x} unreadable: {ex}")
            break
        nxt = int.from_bytes(nd[0:8], "little")
        hnd = int.from_bytes(nd[8:16], "little")
        # wine's VECTORED_EXCEPTION_ENTRY: ListEntry then handler
        print(f"[{tag}] VEH node {node:#x} flink={nxt:#x} handler={hnd:#x}")
        try:
            hb = rd(pid, hnd, 0x200)
            fn = f"/tmp/d2_veh_{seen}.bin"
            with open(fn, "wb") as g:
                g.write(hb)
            print(f"[{tag}] handler bytes -> {fn}: {hb[:48].hex()}")
        except OSError as ex:
            print(f"[{tag}] handler {hnd:#x} unreadable: {ex}")
        node = nxt
        seen += 1
    print(f"[{tag}] walked {seen} VEH node(s)")


if __name__ == "__main__":
    sys.exit(main())
