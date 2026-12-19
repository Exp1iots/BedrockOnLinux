#!/usr/bin/env python3
"""Find the lpcemu-loaded process that owns the wine PE space, stop it,
walk its VEH list, dump handler bytes.

usage: python3 d2_veh_probe.py
"""
import glob
import os
import signal
import sys
import time

KUED = 0x6FFFFFF40A90
ENGINE = 0x70000000


def rd(pid, addr, size):
    with open(f"/proc/{pid}/mem", "rb", buffering=0) as f:
        f.seek(addr)
        return f.read(size)


def maps_of(pid):
    try:
        with open(f"/proc/{pid}/maps") as f:
            return f.read().splitlines()
    except OSError:
        return []


def parse_maps(lines):
    out = []
    for l in lines:
        try:
            rng = l.split()[0]
            a, b = rng.split("-")
            out.append((int(a, 16), int(b, 16), l))
        except (ValueError, IndexError):
            continue
    return out


def find_vma(vmas, addr):
    for a, b, l in vmas:
        if a <= addr < b:
            return l
    return None


def main():
    # wait for the first VEHDEL line in lpcemu.log (after this run's
    # recorded offset), then stop that pid
    run = sys.argv[1] if len(sys.argv) > 1 else "0"
    log = "/tmp/lpcemu.log"
    import re
    pat = re.compile(rb"\[(\d+)\] gate-ill: VEHDEL #0 ")
    off = int(open(f"/tmp/d2_lpcemu_offset_{run}.txt").read().strip())
    deadline = time.time() + 90
    pid = None
    while time.time() < deadline and pid is None:
        try:
            with open(log, "rb") as f:
                f.seek(off)
                data = f.read()
            m = None
            for m in pat.finditer(data):
                pass
            if m:
                pid = int(m.group(1))
                break
        except OSError:
            pass
        time.sleep(0.05)
    if pid is None:
        print("no VEHDEL #0 seen in 90s")
        return 1
    print(f"VEHDEL #0 from pid {pid} -> SIGSTOP")
    try:
        os.kill(pid, signal.SIGSTOP)
    except OSError as e:
        print(f"stop failed: {e}")
        return 1
    try:
        probe_one(pid)
    finally:
        try:
            os.kill(pid, signal.SIGCONT)
            print("SIGCONT sent")
        except OSError:
            pass
    return 0


def find_image_base(pid, vma_start):
    """Scan page-aligned addresses downward from vma_start for MZ."""
    for back in range(0, 0x40000, 0x1000):
        a = vma_start - back
        try:
            hdr = rd(pid, a, 2)
        except OSError:
            continue
        if hdr == b"MZ":
            return a
    return None


def probe_one(pid):
    print(f"== probing pid {pid}")
    lines = maps_of(pid)
    vmas = parse_maps(lines)
    v = find_vma(vmas, KUED)
    print(f"  KUED vma: {v}")
    if v is None:
        return
    vma_start = int(v.split()[0].split("-")[0], 16)
    base = find_image_base(pid, vma_start)
    if base is None:
        print(f"  no MZ found below {vma_start:#x}")
        return
    print(f"  ntdll PE base: {base:#x}")
    try:
        hdr = rd(pid, base, 0x1000)
    except OSError as e:
        print(f"  header unreadable: {e}")
        return
    if hdr[:2] != b"MZ":
        print(f"  no MZ: {hdr[:8].hex()}")
        return
    e = int.from_bytes(hdr[0x3C:0x40], "little")
    coff = e + 4
    nsec = int.from_bytes(hdr[coff + 2:coff + 4], "little")
    optsz = int.from_bytes(hdr[coff + 16:coff + 18], "little")
    opt = coff + 20
    exp_rva = int.from_bytes(hdr[opt + 112:opt + 116], "little")
    exp_sz = int.from_bytes(hdr[opt + 116:opt + 120], "little")
    try:
        exp = rd(pid, base + exp_rva, exp_sz)
    except OSError as ex:
        print(f"  export dir unreadable: {ex}")
        return
    nnames = int.from_bytes(exp[24:28], "little")
    names_rva = int.from_bytes(exp[32:36], "little")
    funcs_rva = int.from_bytes(exp[28:32], "little")
    names = rd(pid, base + names_rva, 4 * nnames)
    funcs = rd(pid, base + funcs_rva, 4 * nnames)
    target = None
    for i in range(nnames):
        nrva = int.from_bytes(names[4 * i:4 * i + 4], "little")
        nm = rd(pid, base + nrva, 48).split(b"\0")[0]
        if nm == b"RtlAddVectoredExceptionHandler":
            target = int.from_bytes(funcs[4 * i:4 * i + 4], "little")
            break
    if target is None:
        print("  export not found")
        return
    code = rd(pid, base + target, 0xA0)
    print(f"  RtlAddVEH rva={target:#x} code: {code[:0x30].hex()}")
    list_va = None
    for i in range(len(code) - 7):
        if code[i] == 0x48 and code[i + 1] == 0x8D and \
                (code[i + 2] & 0xC7) == 0x05:
            disp = int.from_bytes(code[i + 3:i + 7], "little", signed=True)
            list_va = base + target + i + 7 + disp
            print(f"  list head at {list_va:#x}")
            break
    if list_va is None:
        return
    ent = rd(pid, list_va, 16)
    flink = int.from_bytes(ent[0:8], "little")
    print(f"  head flink={flink:#x}")
    node = flink
    seen = 0
    count_addr = None
    while node != list_va and seen < 8:
        nd = rd(pid, node, 0x100)
        vals = [int.from_bytes(nd[i:i + 8], "little") for i in
                range(0, 0x100, 8)]
        print(f"  VEH node {node:#x}:")
        for i, v in enumerate(vals):
            print(f"    [{i*8:#04x}] {v:#018x}")
        count_addr = vals[2]  # +0x10 = count pointer
        fn = f"/tmp/d2_vehnode_{seen}.bin"
        with open(fn, "wb") as g:
            g.write(nd)
        print(f"    raw -> {fn}")
        node = vals[0]
        seen += 1
    print(f"  walked {seen} node(s)")
    if count_addr is None:
        return
    try:
        os.kill(pid, signal.SIGCONT)
    except OSError:
        return
    # poll: re-walk the list EVERY pass (fresh head flink + node + count
    # pointer) AND read the originally cached count_addr.  A DRM-side
    # VEH re-registration moves the node; a poll pinned to a stale node
    # would sit at 1 forever while the live count climbs (the run-240
    # count=1 suspect).  A node change prints loudly.
    print("  poll: SIGCONT sent, watching count (fresh walk + cached addr)")
    last = None
    last_node = None
    last_cached = None
    t0 = time.time()
    n = 0
    poll_s = float(sys.argv[2]) if len(sys.argv) > 2 else 30.0
    while time.time() - t0 < poll_s:
        n += 1
        try:
            head = rd(pid, list_va, 8)
            node = int.from_bytes(head[0:8], "little")
            fresh = None
            if node != list_va and node:
                nd = rd(pid, node, 0x18)
                cnt_ptr = int.from_bytes(nd[0x10:0x18], "little")
                fresh = (node,
                         int.from_bytes(rd(pid, cnt_ptr, 8), "little"))
            cached = int.from_bytes(rd(pid, count_addr, 8), "little")
            if node != last_node:
                print(f"  [{time.time()-t0:6.2f}s] poll {n}: first node "
                      f"-> {node:#x} (was {last_node if last_node is not None else 'none'})")
                last_node = node
            if cached != last_cached:
                print(f"  [{time.time()-t0:6.2f}s] poll {n}: CACHED count "
                      f"-> {cached}")
                last_cached = cached
            if fresh and fresh != last:
                print(f"  [{time.time()-t0:6.2f}s] poll {n}: FRESH "
                      f"node={fresh[0]:#x} count -> {fresh[1]}")
                last = fresh
        except OSError:
            print(f"  [{time.time()-t0:6.2f}s] process gone (poll {n})")
            return
        time.sleep(0.005)


if __name__ == "__main__":
    main()
