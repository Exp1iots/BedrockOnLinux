#!/usr/bin/env python3
"""Heap-stub recon for the Dungeons II protection code (no ptrace).

Three modes:

dump       Dump live memory around addresses (the protection's heap-executed
           stubs) from /proc/PID/mem into .bin files, optionally disassemble
           each with objdump (raw x86-64, intel syntax).

               python3 d2_stubsnap.py PID dump ADDR [ADDR ...]
                      [--span 0x1000] [--out DIR] [--disasm]

scan-stack Scan a stack region for qwords that point into executable
           anonymous/[heap]/shm mappings -- the candidate return addresses
           into heap-executed stubs (stack frame reconstruction without
           ptrace).  Prints unique candidates with hit counts.

               python3 d2_stubsnap.py PID scan-stack ADDR:LEN [--maps PATH]

symbolize  Resolve a runtime VA (or file offset) in a stripped .so to the
           nearest preceding dynamic symbol (nm -D).  This is how a
           rip-inside-ntdll.so becomes a function name.

               python3 d2_stubsnap.py --symbolize PATH.so RUNTIME_VA --bias LOAD_BIAS
               python3 d2_stubsnap.py --symbolize PATH.so FILE_OFFSET --fileoff

Example (run 165/166 mystery fault):
  python3 d2_stubsnap.py --symbolize \
    ~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/wine/x86_64-unix/ntdll.so \
    0x75edf358ac40 --bias 0x75edf3529000

Exit: 0 ok, 1 bad args, 2 process/memory gone.
"""
import argparse
import os
import re
import subprocess
import sys


def parse_u(s):
    s = s.strip()
    return int(s, 16) if not s.lower().startswith("0x") else int(s, 16)


def read_mem(pid, addr, n):
    with open("/proc/%d/mem" % pid, "rb", 0) as f:
        f.seek(addr)
        d = f.read(n)
    if len(d) != n:
        raise OSError("short read at %#x (%d/%d)" % (addr, len(d), n))
    return d


MAP_RE = re.compile(r"^([0-9a-f]+)-([0-9a-f]+) (\S+) \S+ \S+ \S+\s*(.*)$")


def parse_maps(text):
    """[(start, end, perms, path)] with path '' for anonymous."""
    out = []
    for ln in text.splitlines():
        m = MAP_RE.match(ln)
        if not m:
            continue
        start, end, perms, path = int(m.group(1), 16), int(m.group(2), 16), \
            m.group(3), m.group(4).strip()
        out.append((start, end, perms, path))
    return out


def stub_mappings(maps):
    """Executable regions whose code is NOT file-backed system code:
    anonymous, [heap], [stack] excluded, /dev/shm included."""
    out = []
    for (s, e, p, path) in maps:
        if "x" not in p:
            continue
        if path == "" or path == "[heap]" or path.startswith("/dev/shm/"):
            out.append((s, e, p, path))
    return out


def containing_mapping(pid, addr):
    """(map_start, map_end) of the mapping holding addr, else None."""
    try:
        with open("/proc/%d/maps" % pid) as f:
            for ln in f:
                rng = ln.split(" ", 1)[0]
                s, e = [int(x, 16) for x in rng.split("-")]
                if s <= addr < e:
                    return s, e
    except OSError:
        pass
    return None


def mode_dump(pid, addrs, span, outdir, disasm):
    """Dump a window around each address, clamped to the containing
    mapping -- /proc/mem reads that straddle an unmapped hole fail."""
    os.makedirs(outdir, exist_ok=True)
    for a in addrs:
        m = containing_mapping(pid, a)
        if m is None:
            print("addr %#x: not in any mapping -- skipped" % a,
                  file=sys.stderr)
            continue
        ms, me = m
        lo = max(ms, a - span // 2)
        hi = min(me, a + span // 2)
        try:
            buf = read_mem(pid, lo, hi - lo)
        except OSError as e:
            print("addr %#x: READ FAIL %#x-%#x: %s" % (a, lo, hi, e),
                  file=sys.stderr)
            continue
        nz = sum(1 for b in buf if b)
        path = os.path.join(outdir, "d2_stub_%x.bin" % a)
        with open(path, "wb") as f:
            f.write(buf)
        print("%#x -> %s (%d bytes from %#x, map %#x-%#x, %d/%d nonzero)"
              % (a, path, hi - lo, lo, ms, me, nz, hi - lo))
        if disasm:
            dp = path + ".asm"
            rc = subprocess.call(
                ["objdump", "-D", "-b", "binary", "-m", "i386:x86-64",
                 "-M", "intel", "--adjust-vma=%#x" % lo, path],
                stdout=open(dp, "w"), stderr=subprocess.DEVNULL)
            print("  disasm rc=%d -> %s" % (rc, dp))
    return 0


def mode_scan_stack(pid, stack_addr, stack_len, maps_text=None):
    if maps_text is None:
        maps_text = open("/proc/%d/maps" % pid).read()
    maps = parse_maps(maps_text)
    stubs = stub_mappings(maps)
    if not stubs:
        print("no executable anon/[heap]/shm mappings -- nothing to hit")
        return 0
    print("exec stub mappings:")
    for (s, e, p, path) in stubs:
        print("  %#x-%#x %s %s" % (s, e, p, path or "(anon)"))
    try:
        buf = read_mem(pid, stack_addr, stack_len)
    except OSError as e:
        print("stack read failed: %s" % e, file=sys.stderr)
        return 2
    hits = {}
    for off in range(0, len(buf) - 7, 8):
        v = int.from_bytes(buf[off:off + 8], "little")
        for (s, e, _, path) in stubs:
            if s <= v < e:
                key = (v, path)
                hits[key] = hits.get(key, 0) + 1
                break
    print("%d pointer-sized slots scanned, %d unique stub candidates:"
          % (len(buf) // 8, len(hits)))
    for (v, path), n in sorted(hits.items()):
        inside = [("%#x" % (v - s)) for (s, e, _, p2) in stubs
                  if s <= v < e]
        print("  %#x  x%d  %s (+%s)" % (v, n, path or "(anon)",
                                        inside[0] if inside else "?"))
    return 0


def load_symbols(path):
    """[(addr, name)] from nm -D --defined-only, sorted by addr."""
    r = subprocess.run(["nm", "-D", "--defined-only", path],
                       capture_output=True, text=True)
    if r.returncode != 0 and not r.stdout.strip():
        print("nm failed on %s: %s" % (path, r.stderr.strip()),
              file=sys.stderr)
        return None
    syms = []
    for ln in r.stdout.splitlines():
        parts = ln.split(None, 2)
        if len(parts) >= 3 and re.fullmatch(r"[0-9a-fA-F]+", parts[0]):
            syms.append((int(parts[0], 16), parts[2]))
    syms.sort()
    return syms


def mode_symbolize(path, target, bias, fileoff):
    syms = load_symbols(path)
    if not syms:
        return 1
    t = target if fileoff else (target - bias)
    lo, hi = 0, len(syms) - 1
    best = None
    while lo <= hi:
        mid = (lo + hi) // 2
        if syms[mid][0] <= t:
            best = syms[mid]
            lo = mid + 1
        else:
            hi = mid - 1
    if best is None:
        print("no symbol at or before %#x in %s" % (t, path))
        return 1
    nxt = None
    i = syms.index(best)
    if i + 1 < len(syms):
        nxt = syms[i + 1]
    print("%s: target %#x (runtime %#x)" % (path, t, target))
    print("  nearest symbol at/before: %s %#x (+%#x bytes)"
          % (best[1], best[0], t - best[0]))
    if nxt:
        print("  next symbol:              %s %#x (-%#x bytes)"
              % (nxt[1], nxt[0], nxt[0] - t))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("pid", nargs="?", type=int)
    ap.add_argument("mode", nargs="?", choices=["dump", "scan-stack"])
    ap.add_argument("args", nargs="*")
    ap.add_argument("--span", type=lambda s: parse_u(s), default=0x1000)
    ap.add_argument("--out", default="/tmp")
    ap.add_argument("--disasm", action="store_true")
    ap.add_argument("--maps", default=None,
                    help="use this maps file instead of /proc/PID/maps")
    ap.add_argument("--symbolize", default=None, nargs=2,
                    metavar=("SO_PATH", "ADDR"),
                    help="resolve ADDR (runtime VA, or file offset with "
                         "--fileoff) in the given .so via nm -D")
    ap.add_argument("--bias", type=lambda s: parse_u(s), default=0)
    ap.add_argument("--fileoff", action="store_true")
    a = ap.parse_args()

    if a.symbolize:
        so_path, addr_s = a.symbolize
        return mode_symbolize(so_path, parse_u(addr_s), a.bias, a.fileoff)
    if a.pid is None or a.mode is None:
        ap.print_usage(sys.stderr)
        return 1
    if a.mode == "dump":
        if not a.args:
            print("dump needs at least one address", file=sys.stderr)
            return 1
        return mode_dump(a.pid, [parse_u(x) for x in a.args],
                         a.span, a.out, a.disasm)
    if a.mode == "scan-stack":
        if len(a.args) != 1 or ":" not in a.args[0]:
            print("scan-stack needs ADDR:LEN", file=sys.stderr)
            return 1
        s = a.args[0].split(":")
        return mode_scan_stack(a.pid, parse_u(s[0]), parse_u(s[1]), a.maps)
    return 1


if __name__ == "__main__":
    sys.exit(main())
