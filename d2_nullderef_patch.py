#!/usr/bin/env python3
"""Null-safe the game's re-dispatch gate checks (anti-crash).

The game's re-dispatch checks do `mov r10,[gate_ptr]; mov r10,[r10]` and on
integrity failure jump to a crash sink.  When init transiently leaves
gate_ptr NULL (double-init race / alloc bail), the NULL deref reaches the
sink UNHANDLED and kills the process (wine: Unhandled page fault ... at
0x1480D82DA).  Patch every occurrence of the pattern:

  4c 8b 15 <rel32>        mov r10,[rip+X]   ; gate_ptr (0x14ae76fe0)
  4d 8b 12                mov r10,[r10]     ; <-- NULL deref
  49 c1 ea 30             shr r10,0x30
  49 81 ca 25 17 00 00    or r10,0x1725
  49 81 fa e7 97 00 00    cmp r10,0x97e7
  41 5a                   pop r10
  74 <rel8>               je <pass>

into the same length with a leading NULL test that jumps straight to the
pass target when gate_ptr is 0 (the trampoline's own jmp [0] then faults
into the game's VEH, which handles and retries -- recoverable):

  4c 8b 15 <rel32>        mov r10,[gate_ptr]
  4d 85 d2                test r10,r10
  74 <rel8a>              je <pass>          ; NULL -> pass
  4d 8b 12                mov r10,[r10]
  49 c1 ea 30             shr r10,0x30
  49 81 ca 25 17 00 00    or r10,0x1725
  49 81 fa e7 97 00 00    cmp r10,0x97e7
  41 5a                   pop r10
  74 <rel8b>              je <pass>          ; rel8 adjusted for the shift

Runs as a poller: waits for the game process (maps 140000000-), then scans
the game image for the pattern until found (decrypted), patches, exits.
"""
import os
import re
import sys
import time

PAT = re.compile(
    rb'\x4c\x8b\x15(....)'          # mov r10,[rip+rel32]
    rb'\x4d\x8b\x12'                # mov r10,[r10]
    rb'\x49\xc1\xea\x30'            # shr r10,0x30
    rb'\x49\x81\xca\x25\x17\x00\x00'# or r10,0x1725
    rb'\x49\x81\xfa\xe7\x97\x00\x00'# cmp r10,0x97e7
    rb'\x41\x5a'                    # pop r10
    rb'\x74(.)'                     # je rel8 -> pass
, re.S)

GAME_BASE = 0x140000000
SCAN_OFF = 0x800000          # the dispatch blocks live ~0x80xxxx (image rva)
SCAN_LEN = 0x100000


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


def main():
    pid = None
    for _ in range(1200):
        pid = find_pid()
        if pid:
            break
        time.sleep(0.05)
    if not pid:
        print('no game process', flush=True)
        return 1
    print('pid', pid, flush=True)

    path = '/proc/%d/mem' % pid
    patched = set()
    CH = 0x10000
    for attempt in range(1800):
        try:
            fh = open(path, 'r+b', 0)
        except OSError:
            time.sleep(0.05)
            continue
        data = bytearray()
        ok = True
        for a in range(GAME_BASE + SCAN_OFF, GAME_BASE + SCAN_OFF + SCAN_LEN, CH):
            try:
                fh.seek(a)
                data += fh.read(CH)
            except OSError:
                data += b'\x00' * CH   # unmapped hole: keep offsets aligned
        base_rva = SCAN_OFF
        for m in PAT.finditer(bytes(data)):
            off = m.start()
            rva = SCAN_OFF + off
            if rva in patched:
                continue
            rel32 = int.from_bytes(m.group(1), 'little', signed=True)
            old_rel8 = int.from_bytes(m.group(2), 'little', signed=True)
            # pass target = (site of old je + 2) + old_rel8
            je_off = off + 7 + 3 + 4 + 7 + 7 + 2       # offset of the je byte
            pass_target_rel = (je_off + 2 + old_rel8) - (je_off + 2)
            # build replacement, same total length (34 bytes)
            out = bytearray(m.group(0))
            # after the 7-byte mov: insert test/je by rewriting from index 7
            # total orig after mov: 3+4+7+7+2+2 = 25 bytes; we need 30; steal
            # from the sink below by extending (the sink is never on the
            # pass path and const-fail is already patched away by d2_combo).
            new = bytearray()
            new += m.group(0)[:7]          # mov r10,[gate_ptr]
            new += b'\x4d\x85\xd2'         # test r10,r10
            # null -> pass target: rel8 from (7+3+2) to pass
            pass_abs = je_off + 2 + old_rel8
            null_je_at = 7 + 3
            rel = pass_abs - (null_je_at + 2)
            new += b'\x74' + (rel & 0xff).to_bytes(1, 'little')
            new += b'\x4d\x8b\x12'         # mov r10,[r10]  (non-null)
            new += b'\x49\xc1\xea\x30'     # shr
            new += b'\x49\x81\xca\x25\x17\x00\x00'  # or
            new += b'\x49\x81\xfa\xe7\x97\x00\x00'  # cmp
            new += b'\x41\x5a'             # pop r10
            je2_at = len(new)
            rel2 = pass_abs - (je2_at + 2)
            new += b'\x74' + (rel2 & 0xff).to_bytes(1, 'little')
            assert len(new) >= len(out)
            fh.seek(GAME_BASE + rva)
            fh.write(bytes(new))
            patched.add(rva)
            print('patched deref at rva %#x (pass target rel %+d)' % (rva, pass_target_rel), flush=True)
        fh.close()
        if len(patched) >= 3:
            print('all deref sites patched (%d)' % len(patched), flush=True)
            return 0
        time.sleep(0.1)
    print('patched %d sites before timeout' % len(patched), flush=True)
    return 0 if patched else 2


if __name__ == '__main__':
    sys.exit(main())
