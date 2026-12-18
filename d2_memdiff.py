#!/usr/bin/env python3
"""Snapshot-diff live memory regions of a process via /proc/pid/mem (no ptrace).

Diffs chosen regions at qword granularity across iterations and prints every
changed address with its old->new value.  This is the instrument for the
"what is the spin polling?" experiment: snapshot-diff a candidate region
(engine page, channel page, /dev/shm backing) across a few seconds; whatever
changes is being touched, and the addresses that change tell you which.

Usage:
  python3 d2_memdiff.py PID SPEC [SPEC ...] [options]
    SPEC is ADDR:LEN or ADDR:LEN:LABEL, all numbers hex (0x prefix optional),
    e.g. 0x70000000:0x10000:engine  0x7fff00000000:0x8000:chan

Options:
  --interval S   seconds between diffs (default 1.0)
  --iters N      number of diffs after the baseline (default 5; 0 = forever)
  --json PATH    append every change as JSON lines to PATH
  --quiet        only print summary, not each change

Exit: 0 ran fine, 1 bad args, 2 process/memory gone.

Importable: parse_spec(), read_mem(), diff_once() are stable.
"""
import argparse
import json
import sys
import time


def parse_u(s):
    return int(s, 16) if not s.lower().startswith("0x") else int(s, 16)


def parse_spec(s):
    parts = s.split(":")
    if len(parts) not in (2, 3):
        raise ValueError("spec must be ADDR:LEN[:LABEL], got %r" % s)
    addr = parse_u(parts[0])
    ln = parse_u(parts[1])
    label = parts[2] if len(parts) == 3 else "%#x" % addr
    if ln <= 0:
        raise ValueError("len must be positive in spec %r" % s)
    return (addr, ln, label)


def read_mem(pid, addr, n):
    with open("/proc/%d/mem" % pid, "rb", 0) as f:
        f.seek(addr)
        d = f.read(n)
    if len(d) != n:
        raise OSError("short read at %#x (%d/%d)" % (addr, len(d), n))
    return d


def qwords(buf, base):
    out = []
    for off in range(0, len(buf) - 7, 8):
        out.append((base + off, int.from_bytes(buf[off:off + 8], "little")))
    return out


def diff_once(pid, base_addrs, base_bufs, specs):
    """One pass.  Returns (changes, new_bases, new_bufs).

    changes = [(addr, old, new, label)].  Re-baselines any region whose
    address range changed identity is NOT handled -- regions are fixed; a
    short read raises OSError (caller decides that means 'gone').
    """
    changes = []
    for (addr, ln, label), old in zip(specs, base_bufs):
        cur = read_mem(pid, addr, ln)
        olds = dict(qwords(old, addr))
        for a, v in qwords(cur, addr):
            o = olds.get(a)
            if o is not None and o != v:
                changes.append((a, o, v, label))
        base_bufs[base_addrs.index((addr, ln, label))] = cur
    return changes


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("pid", type=int)
    ap.add_argument("specs", nargs="+")
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--iters", type=int, default=5)
    ap.add_argument("--json", default=None)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    try:
        specs = [parse_spec(s) for s in args.specs]
    except ValueError as e:
        print("bad spec: %s" % e, file=sys.stderr)
        return 1
    base_addrs = list(specs)
    try:
        base_bufs = [read_mem(args.pid, a, n) for (a, n, _) in specs]
    except OSError as e:
        print("cannot read %d: %s" % (args.pid, e), file=sys.stderr)
        return 2
    print("baseline %d region(s) in pid %d: %s" % (
        len(specs), args.pid,
        ", ".join("%s=%dB" % (lab, ln) for (_, ln, lab) in specs)), flush=True)

    jf = open(args.json, "a", buffering=1) if args.json else None
    total = 0
    i = 0
    try:
        while args.iters == 0 or i < args.iters:
            time.sleep(args.interval)
            i += 1
            try:
                changes = diff_once(args.pid, base_addrs, base_bufs, specs)
            except (OSError, ValueError) as e:
                print("gone after %d iter(s): %s" % (i, e), file=sys.stderr)
                return 2
            if not args.quiet:
                for (a, o, v, lab) in changes:
                    print("[%2d] %s %#x: %#x -> %#x" % (i, lab, a, o, v))
            if jf:
                for (a, o, v, lab) in changes:
                    jf.write(json.dumps({
                        "iter": i, "t": time.time(), "label": lab,
                        "addr": a, "old": o, "new": v}) + "\n")
            total += len(changes)
            hot = {}
            for (_, _, _, lab) in changes:
                hot[lab] = hot.get(lab, 0) + 1
            print("[%2d] %d change(s)%s" % (
                i, len(changes),
                (" {" + ", ".join("%s:%d" % kv for kv in sorted(hot.items()))
                 + "}") if hot else ""), flush=True)
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
    if jf:
        jf.close()
    print("total changes: %d over %d iter(s)" % (total, i))
    return 0


if __name__ == "__main__":
    sys.exit(main())
