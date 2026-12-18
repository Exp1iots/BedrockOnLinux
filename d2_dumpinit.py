#!/usr/bin/env python3
"""Dump game code regions once the process maps 0x140000000, then exit.

Usage: python3 d2_dumpinit.py <outdir>
Dumps: init region 0x1480ade80-0x1480ae700, re-dispatch 0x1480d8200-0x1480d8c00,
       crash-site context 0x1480d82da-0x80
"""
import os
import sys
import time

OUTDIR = sys.argv[1]
os.makedirs(OUTDIR, exist_ok=True)

REGIONS = [
    ('init', 0x1480ade80, 0x900),
    ('redispatch', 0x1480d8200, 0xa00),
    ('veh', 0x148072200, 0x400),
    ('allocwrap', 0x1480b08c4, 0x100),
    ('protwrap', 0x1480b0920, 0x100),
    ('dispatchstub', 0x1480ca69e, 0x250),
    ('rng', 0x1480b0640, 0x60),
    ('treelookup', 0x1480add6c, 0x100),
    ('resolver', 0x1480b1724, 0x300),
    ('namelist', 0x14b319900, 0x900),
]


def find_pid():
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        try:
            with open('/proc/%s/maps' % pid) as f:
                for line in f:
                    if line.startswith('140000000-'):
                        return int(pid)
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            continue
    return None


while True:
    pid = find_pid()
    if pid:
        break
    time.sleep(0.05)

print('pid', pid, flush=True)
for name, addr, size in REGIONS:
    try:
        with open('/proc/%d/mem' % pid, 'rb', 0) as f:
            f.seek(addr)
            data = f.read(size)
        with open(os.path.join(OUTDIR, '%s.bin' % name), 'wb') as f:
            f.write(data)
        print('dumped', name, hex(addr), len(data), flush=True)
    except Exception as e:
        print('FAIL', name, e, flush=True)
