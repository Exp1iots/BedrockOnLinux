#!/usr/bin/env python3
"""Sample the live game right after the lpcemu fab-gate store fires.

Polls the lpcemu log for 'fab-gate', then immediately SIGSTOPs the game,
dumps diagnostics, SIGCONTs. Dumps:
  - gate_ptr/gate_base/flag globals
  - the gate page contents (first 0x100 bytes)
  - init region 0x1480ade80-0x1480ae700 (raw bytes, for offline disasm)
  - all threads: /proc/pid/task/*/syscall + stat (name, RIP via syscall args)
Repeat sampling every N seconds while alive.

Usage: python3 d2_fabsample.py <lpcemu_log> <outdir> [interval_s]
"""
import os
import struct
import sys
import time

LPCEMU_LOG = sys.argv[1]
OUTDIR = sys.argv[2]
DT = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0

GAME_BASE = 0x140000000
GATE_PTR = 0x14AE76FE0
GATE_BASE = 0x14AE76FE8
FLAG = 0x14B319ACC


def find_game_pid():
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


def rd(pid, addr, size):
    with open('/proc/%d/mem' % pid, 'rb', 0) as f:
        f.seek(addr)
        return f.read(size)


def rq(pid, addr):
    try:
        b = rd(pid, addr, 8)
        return struct.unpack('<Q', b)[0]
    except Exception:
        return None


def log(msg):
    line = '%s %s' % (time.strftime('%H:%M:%S'), msg)
    print(line, flush=True)
    with open(os.path.join(OUTDIR, 'sample.log'), 'a') as f:
        f.write(line + '\n')


def sample(pid, tag):
    d = {}
    d['gate_ptr'] = rq(pid, GATE_PTR)
    d['gate_base'] = rq(pid, GATE_BASE)
    try:
        d['flag'] = rd(pid, FLAG, 1)[0]
    except Exception:
        d['flag'] = None
    log('%s pid=%d gate_ptr=%s gate_base=%s flag=%s' %
        (tag, pid, hex(d['gate_ptr'] or 0), hex(d['gate_base'] or 0), d['flag']))
    if d['gate_ptr']:
        try:
            page = rd(pid, d['gate_ptr'], 0x100)
            with open(os.path.join(OUTDIR, 'gate_page_%s.bin' % tag), 'wb') as f:
                f.write(page)
            nz = [i for i in range(0, 0x40, 8)
                  if struct.unpack('<Q', page[i:i+8])[0]]
            log('%s gate page nonzero qwords[0:0x40]: %s' %
                (tag, ['%x:%016x' % (i, struct.unpack('<Q', page[i:i+8])[0]) for i in nz]))
        except Exception as e:
            log('%s gate page read failed: %s' % (tag, e))
    # init region dump (once)
    p = os.path.join(OUTDIR, 'init_region.bin')
    if not os.path.exists(p):
        try:
            with open(p, 'wb') as f:
                f.write(rd(pid, GAME_BASE + 0x80ade80, 0x900))
            log('%s init region dumped' % tag)
        except Exception as e:
            log('%s init dump failed: %s' % (tag, e))
    # threads
    try:
        tasks = os.listdir('/proc/%d/task' % pid)
    except Exception:
        return
    for t in tasks[:40]:
        try:
            with open('/proc/%d/task/%s/syscall' % (pid, t)) as f:
                sc = f.read().strip()
        except Exception:
            continue
        if sc.startswith('running') or sc == '-1 0x0 0x0 0x0 0x0 0x0 0x0 0x0 0x0':
            # running thread: get rip from stat (fields 30-31 kstkeip not reliable;
            # use /proc/pid/task/t/stat field 30 = kstkeip usually 0; skip)
            log('%s thread %s: running' % (tag, t))
        else:
            parts = sc.split()
            log('%s thread %s: sc=%s ip=%s sp=%s' % (tag, t, parts[0], parts[1], parts[2]))


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    log('fabsample: waiting for fab-gate in %s' % LPCEMU_LOG)
    while True:
        try:
            with open(LPCEMU_LOG) as f:
                data = f.read()
            if 'fab-gate' in data:
                break
        except FileNotFoundError:
            pass
        # die if no game process exists at all
        time.sleep(0.2)
    log('fab-gate detected, sampling')
    pid = None
    n = 0
    giveup = time.time() + 60
    while True:
        if pid is None:
            pid = find_game_pid()
            if pid is None:
                if time.time() > giveup:
                    log('no game pid found after 60s, exit')
                    return
                time.sleep(0.05)
                continue
        try:
            os.kill(pid, 0)
        except Exception:
            log('pid %d gone after %d samples' % (pid, n))
            return
        try:
            sample(pid, 's%d' % n)
        except Exception as e:
            log('sample error: %s' % e)
        n += 1
        time.sleep(DT)


main()
