#!/usr/bin/env python3
"""Dump the syscall-gate resolver + syscall-name list once populated.

Waits for a process mapping 0x140000000, then polls the name-list globals
until init has written them, then dumps:
  resolver   0x1480b1724 +0x300  (hash -> SSN resolver, undumped)
  namelist   0x14b319900 +0x900  (list head 0x14b319b44, tree head 0x14b319ad8,
                                  flag 0x14b319acc, seed 0x14b319c00)
Exits after dumping (game keeps running).
"""
import os
import sys
import struct
import time

OUTDIR = sys.argv[1] if len(sys.argv) > 1 else '/tmp/d2_initdump3'
os.makedirs(OUTDIR, exist_ok=True)

REGIONS = [
    ('resolver', 0x1480b1724, 0x300),
    ('namelist', 0x14b319900, 0x900),
]
NL_ADDR = 0x14b319900
NL_LEN = 0x900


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


pid = None
for _ in range(1200):
    pid = find_pid()
    if pid:
        break
    time.sleep(0.05)
if not pid:
    print('no game process found', flush=True)
    sys.exit(1)
print('pid', pid, flush=True)

fh = open('/proc/%d/mem' % pid, 'rb', 0)
# poll until the list head at 0x14b319b44 is populated (init ran)
populated = False
for i in range(600):
    try:
        fh.seek(0x14b319b44)
        v = fh.read(8)
        if v and struct.unpack('<Q', v)[0]:
            populated = True
            print('namelist populated after %.1fs' % (i * 0.05), flush=True)
            break
    except OSError:
        pass
    time.sleep(0.05)
if not populated:
    print('namelist never populated in 30s; dumping anyway', flush=True)

time.sleep(0.5)  # let the whole scan finish
for name, addr, size in REGIONS:
    try:
        fh.seek(addr)
        data = fh.read(size)
        with open(os.path.join(OUTDIR, '%s.bin' % name), 'wb') as f:
            f.write(data)
        print('dumped', name, hex(addr), len(data), flush=True)
    except Exception as e:
        print('FAIL', name, e, flush=True)
fh.close()
print('done', flush=True)
