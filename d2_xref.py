#!/usr/bin/env python3
"""Find every place in the decrypted exe that references given addresses.

Streams one objdump pass over the whole .text section and prints each
instruction whose rip-relative comment (or direct call/jmp target) points
at one of the target RVAs. Also prints .data bytes around each target.

    python3 d2_xref.py <decrypted-exe> 0xae76fe0 0xae76fe8 0xb319ad8

The whole .text is ~130 MB, so the pass takes a minute or two; nothing is
written to disk. Linear disassembly misses instructions that are not on
the linear byte stream (data blobs, obfuscated regions reached only by
jump), but it does catch everything the compiler laid out normally.
"""

import re
import struct
import subprocess
import sys
import tempfile
import os

INSN_RE = re.compile(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$')


def sections(data):
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    nsec = struct.unpack_from('<H', data, pe + 6)[0]
    opt_size = struct.unpack_from('<H', data, pe + 20)[0]
    out = []
    first = pe + 24 + opt_size
    for i in range(nsec):
        o = first + 40 * i
        name = data[o:o + 8].rstrip(b'\0').decode('latin1')
        vsize, va, rsize, rptr = struct.unpack_from('<IIII', data, o + 8)
        out.append((name, va, vsize, rsize, rptr))
    return out


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    path = sys.argv[1]
    targets = {}
    for arg in sys.argv[2:]:
        rva = int(arg, 0)
        targets[rva] = arg
    with open(path, 'rb') as fh:
        data = fh.read()
    secs = sections(data)
    imagebase = 0x140000000

    def section_of(rva):
        for name, va, vsize, rsize, rptr in secs:
            if va <= rva < va + max(vsize, rsize):
                return name, va, vsize, rsize, rptr
        return None

    print('=== .data around each target (file defaults) ===')
    for rva in sorted(targets):
        s = section_of(rva)
        if not s:
            print('+%08x  not inside any section' % rva)
            continue
        name, va, vsize, rsize, rptr = s
        off = rptr + (rva - va)
        lo = max(off - 32, rptr)
        blob = data[lo:off + 40]
        print('+%08x  in %s;  bytes -32..+40 around it:' % (rva, name))
        for i in range(0, len(blob), 16):
            chunk = blob[i:i + 16]
            print('  +%08x  %s  %s'
                  % (rva - 32 + i, chunk.hex(' '),
                     ''.join(chr(b) if 32 <= b < 127 else '.'
                             for b in chunk)))

    text = next((s for s in secs if s[0] == '.text'), None)
    if not text:
        sys.exit('no .text section')
    name, va, vsize, rsize, rptr = text
    blob = data[rptr:rptr + rsize]

    print('\n=== references to targets in .text (one objdump pass, '
          'be patient) ===')
    fd, tmp = tempfile.mkstemp(prefix='d2text-', suffix='.bin')
    try:
        with os.fdopen(fd, 'wb') as fh:
            fh.write(blob)
        proc = subprocess.Popen(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64',
             '-M', 'intel', '--adjust-vma', hex(imagebase + va), tmp],
            stdout=subprocess.PIPE, text=True, bufsize=1 << 20)
        seen = {}
        for line in proc.stdout:
            m = INSN_RE.match(line)
            if not m:
                continue
            text_i = m.group(3)
            for tok in re.findall(r'0x([0-9a-f]{9,})', text_i):
                target = int(tok, 16) - imagebase
                if target in targets:
                    rva = int(m.group(1), 16) - imagebase
                    seen.setdefault(target, []).append((rva, text_i))
        proc.stdout.close()
        proc.wait()

    finally:
        os.unlink(tmp)

    for target in sorted(targets):
        refs = seen.get(target, [])
        print('\n--- %d reference(s) to +%08x (%s) ---'
              % (len(refs), target, targets[target]))
        for rva, text_i in refs:
            print('  +%08x  %s' % (rva, text_i))
    if not any(seen.values()):
        print('\n(no linear-stream references found -- the writers may live '
              'in obfuscated, jump-only regions)')


if __name__ == '__main__':
    main()
