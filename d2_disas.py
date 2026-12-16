#!/usr/bin/env python3
"""Map Dungeons II crash frames to functions and disassemble the crash site.

Input is the DECRYPTED Dungeons-WinGDK-Shipping.exe (the copy
BOL_DUMP_DECRYPTED kept in logs/decrypted/). Output goes to stdout;
redirect it to a file.

    python3 d2_disas.py <decrypted-exe> [--frames 0x80d82da,...]
                        [--fault 0x80d82da] [--full-fault] > d2-disas.txt

It prints:
  1. every crash frame RVA mapped to its containing function, using the
     .pdata unwind table (function start, end, size)
  2. every imported Windows API the faulting function calls (imports and
     delay imports, resolved through the IAT)
  3. annotated disassembly around the faulting instruction -- rip-relative
     references are annotated with the API they call or the string they
     point at, direct calls with the function they enter
  4. the same annotated windows around every other stack frame (each frame
     is a return address; the call that made it is just above it)
  5. a count of the "syscall; xchg r15,(rsp); ret; nop" stub bytes in
     .text (the pattern the code around frames +0x80ae590/+0x80aef70
     writes into its table)

Rerun with --fault <other frame RVA> to give any other frame in the stack
the same full treatment. Requires objdump (binutils); nothing beyond the
Python standard library.
"""

import argparse
import bisect
import os
import re
import struct
import subprocess
import sys
import tempfile

# From crash.txt: the faulting instruction first, then the return addresses.
DEFAULT_FRAMES = [0x80d82da, 0x80d82a2, 0x80caf59, 0x80ca6cc, 0x80cb630,
                  0x80ae590, 0x80b173e, 0x80d8416, 0x080aef70]
DEFAULT_FAULT = 0x80d82da

# syscall; xchg r15,(rsp); ret; nop -- the 8 bytes the code around the
# +0x80ae5xx frames writes into its table.
STUB_BYTES = bytes.fromhex('0f054c873c24c390')

INSN_RE = re.compile(r'^\s*([0-9a-f]+):\s+(.*)$')
TARGET_RE = re.compile(r'#\s*(?:0x)?([0-9a-f]+)')
CALL_RE = re.compile(r'^(call|jmp)\s+(?:0x)?([0-9a-f]+)')


class PE:
    """Just enough PE32+ to walk sections, .pdata and the import tables."""

    def __init__(self, path):
        self.path = path
        with open(path, 'rb') as stream:
            self.data = stream.read()
        d = self.data
        if d[:2] != b'MZ':
            sys.exit('error: not an MZ file -- still encrypted?')
        pe = struct.unpack_from('<I', d, 0x3c)[0]
        if d[pe:pe + 4] != b'PE\0\0':
            sys.exit('error: no PE signature')
        machine, nsec = struct.unpack_from('<HH', d, pe + 4)
        if machine != 0x8664:
            sys.exit('error: not an x64 image (machine=0x%x)' % machine)
        opt_size = struct.unpack_from('<H', d, pe + 20)[0]
        opt = pe + 24
        if struct.unpack_from('<H', d, opt)[0] != 0x20b:
            sys.exit('error: not PE32+')
        self.imagebase = struct.unpack_from('<Q', d, opt + 24)[0]
        self.sizeofimage = struct.unpack_from('<I', d, opt + 56)[0]
        self.datadirs = [struct.unpack_from('<II', d, opt + 112 + 8 * i)
                         for i in range(16)]
        sections = []
        first = opt + opt_size
        for i in range(nsec):
            o = first + 40 * i
            name = d[o:o + 8].rstrip(b'\0').decode('latin1')
            vsize, va, rsize, rptr = struct.unpack_from('<IIII', d, o + 8)
            sections.append({'name': name, 'va': va, 'vsize': vsize,
                             'rsize': rsize, 'rptr': rptr})
        self.sections = sections

    def section_of_rva(self, rva):
        for s in self.sections:
            if s['va'] <= rva < s['va'] + max(s['vsize'], s['rsize']):
                return s
        return None

    def rva2off(self, rva):
        s = self.section_of_rva(rva)
        if s is None:
            return None
        delta = rva - s['va']
        if delta >= s['rsize']:
            return None            # in the uninitialized tail of a section
        return s['rptr'] + delta

    def read(self, rva, n):
        off = self.rva2off(rva)
        if off is None:
            return None
        return self.data[off:off + n]

    def cstr(self, rva):
        off = self.rva2off(rva)
        if off is None:
            return None
        end = self.data.find(b'\0', off, off + 4096)
        if end < 0:
            return None
        try:
            return self.data[off:end].decode('ascii')
        except UnicodeDecodeError:
            return None

    def load_functions(self):
        """Sorted [(begin_rva, end_rva)] from the .pdata unwind table."""
        s = next((x for x in self.sections if x['name'] == '.pdata'), None)
        if s is None:
            return []
        out = []
        off, end = s['rptr'], s['rptr'] + s['rsize']
        while off + 12 <= end:
            begin, stop, _unwind = struct.unpack_from('<III', self.data, off)
            if begin == 0:
                break
            if begin < stop:
                out.append((begin, stop))
            off += 12
        out.sort()
        return out

    def load_iat(self):
        """{IAT slot RVA: 'dll!Function'} for imports and delay imports."""
        iat = {}

        def thunks(dll, int_rva, iat_rva):
            off = self.rva2off(int_rva)
            if off is None:
                return
            slot = iat_rva
            while True:
                value = struct.unpack_from('<Q', self.data, off)[0]
                if value == 0:
                    break
                if value & (1 << 63):
                    name = 'ordinal#%d' % (value & 0xffff)
                else:
                    name = self.cstr(value + 2) or ('hint+%x' % value)
                iat[slot] = '%s!%s' % (dll, name)
                slot += 8
                off += 8

        rva = self.datadirs[1][0]                      # imports
        off = self.rva2off(rva) if rva else None
        while off is not None:
            oft, _ts, _fwd, name_rva, thunk = struct.unpack_from(
                '<IIIII', self.data, off)
            if oft == 0 and name_rva == 0 and thunk == 0:
                break
            thunks(self.cstr(name_rva) or '?', oft or thunk, thunk)
            off += 20

        rva = self.datadirs[13][0]                     # delay imports
        off = self.rva2off(rva) if rva else None
        while off is not None:
            attrs, name_rva, _phmod, piat, pint = struct.unpack_from(
                '<IIIII', self.data, off)
            if attrs == 0 and name_rva == 0 and piat == 0:
                break
            if pint:
                thunks(self.cstr(name_rva) or '?', pint, piat)
            off += 32
        return iat


def func_of(funcs, begins, rva):
    i = bisect.bisect_right(begins, rva) - 1
    if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
        return funcs[i]
    return None


def string_at(pe, rva):
    """A printable ASCII or UTF-16 string at rva, or None."""
    blob = pe.read(rva, 128)
    if not blob:
        return None
    m = re.match(rb'[\x20-\x7e]{6,}', blob)
    if m:
        return '"%s"' % m.group(0).decode('latin1')[:72]
    try:
        wide = blob.decode('utf-16-le', 'ignore')
    except UnicodeDecodeError:
        return None
    m = re.match(r'[\x20-\x7e]{6,}', wide)
    if m:
        return 'L"%s"' % m.group(0)[:56]
    return None


def disas(pe, start_rva, end_rva):
    """[(vma, instruction text)] for the RVA range, as raw x86-64 code.

    The bytes are disassembled out of the file so that no objdump PE
    support is needed; --adjust-vma puts real VMAs on every line.
    """
    sec = pe.section_of_rva(start_rva)
    if sec is not None:
        start_rva = max(start_rva, sec['va'])
        end_rva = min(end_rva, sec['va'] + sec['rsize'])
    blob = pe.read(start_rva, end_rva - start_rva)
    if not blob:
        return []
    fd, tmp = tempfile.mkstemp(prefix='d2dis-', suffix='.bin')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(blob)
        proc = subprocess.run(
            ['objdump', '-D', '-b', 'binary', '-m', 'i386:x86-64',
             '-M', 'intel', '--adjust-vma', hex(pe.imagebase + start_rva),
             tmp], capture_output=True, text=True)
    finally:
        os.unlink(tmp)
    if proc.returncode != 0:
        sys.exit('objdump failed: ' + proc.stderr.strip()[:400])
    out = []
    for line in proc.stdout.splitlines():
        m = INSN_RE.match(line)
        if not m:
            continue
        rest = m.group(2)
        if '\t' in rest:
            text = rest.split('\t')[-1].strip()
        else:
            text = ''                     # bytes only, no instruction text
        out.append((int(m.group(1), 16), text))
    return out


def rva_of_comment_target(pe, text):
    """The RVA a rip-relative comment points at, or None."""
    m = TARGET_RE.search(text)
    if not m:
        return None
    va = int(m.group(1), 16)
    return va - pe.imagebase if va >= pe.imagebase else va


def notes_for(pe, funcs, begins, iat, text):
    notes = []
    target = rva_of_comment_target(pe, text)
    if target is not None:
        if target in iat:
            notes.append('API ' + iat[target])
        else:
            s = string_at(pe, target)
            if s:
                notes.append(s)
    m = CALL_RE.match(text)
    if m and m.group(1) == 'call':
        va = int(m.group(2), 16)
        rva = va - pe.imagebase if va >= pe.imagebase else va
        f = func_of(funcs, begins, rva)
        if f:
            notes.append('-> func +%08x (size %#x)' % (f[0], f[1] - f[0]))
    return notes


def aligned_start(pe, target_rva, back=0x100):
    """The RVA <= target-back whose linear disassembly decodes cleanly.

    Code in .pdata gaps (hand-written or runtime-patched) has no function
    boundary to start from, and starting at an arbitrary byte misaligns
    every instruction after it. Try each of the 16 byte offsets and keep
    the one where the target address lands exactly on an instruction
    boundary -- the real alignment, unless the region is only entered by
    jump, in which case all 16 are shown equally wrongly and the reader
    re-aligns by eye anyway.
    """
    start = target_rva - back
    for shift in range(16):
        try:
            insns = disas(pe, start + shift, target_rva + 0x10)
        except SystemExit:
            continue
        if any(vma - pe.imagebase == target_rva for vma, _ in insns):
            return start + shift, True
    return start, False


def show(pe, funcs, begins, iat, title, disasm_from, print_from, print_to,
         mark=None):
    print('\n=== %s ===' % title)
    for vma, text in disas(pe, disasm_from, print_to):
        if vma < pe.imagebase + print_from:
            continue
        rva = vma - pe.imagebase
        notes = notes_for(pe, funcs, begins, iat, text) if text else []
        note = ('    ; ' + '  '.join(notes)) if notes else ''
        flag = '   <<< FAULT' if mark is not None and vma == pe.imagebase \
            + mark else ''
        print('+%08x  %s%s%s' % (rva, text, note, flag))


def main():
    ap = argparse.ArgumentParser(
        description='Map Dungeons II crash frames to functions and '
                    'disassemble the crash site in the decrypted exe.')
    ap.add_argument('exe', help='decrypted Dungeons-WinGDK-Shipping.exe')
    ap.add_argument('--frames', default=','.join(
        '%#x' % r for r in DEFAULT_FRAMES),
        help='comma-separated frame RVAs (return addresses), '
             'innermost first')
    ap.add_argument('--fault', type=lambda s: int(s, 0), default=DEFAULT_FAULT,
                    help='RVA of the faulting instruction (default '
                         '%#x)' % DEFAULT_FAULT)
    ap.add_argument('--full-fault', action='store_true',
                    help='dump the whole faulting function, however large')
    args = ap.parse_args()

    frames = []
    for item in args.frames.split(','):
        item = item.strip()
        if item:
            frames.append(int(item, 0))
    fault = args.fault

    pe = PE(args.exe)
    funcs = pe.load_functions()
    begins = [f[0] for f in funcs]
    iat = pe.load_iat()

    print('image      : %s' % args.exe)
    print('imagebase  : %#x   SizeOfImage: %#x'
          % (pe.imagebase, pe.sizeofimage))
    print('functions  : %d (.pdata entries)   IAT slots: %d '
          '(imports + delay imports)' % (len(funcs), len(iat)))

    print('\n=== 1. crash frames -> containing functions ===')
    for rva in frames:
        f = func_of(funcs, begins, rva)
        if f:
            flag = '   <-- FAULT' if rva == fault else ''
            print('+%08x  in +%08x .. +%08x  (size %#x)%s'
                  % (rva, f[0], f[1], f[1] - f[0], flag))
        else:
            i = bisect.bisect_right(begins, rva) - 1
            if i >= 0:
                prev_end = funcs[i][1]
                nxt = funcs[i + 1][0] if i + 1 < len(funcs) else None
                print('+%08x  in .pdata gap: +%08x bytes past the end of '
                      '+%08x..+%08x, %s'
                      % (rva, rva - prev_end, funcs[i][0], prev_end,
                         ('+%08x before the next one' % (nxt - rva))
                         if nxt else 'last entry'))
            else:
                print('+%08x  no .pdata entry covers this address' % rva)

    ffn = func_of(funcs, begins, fault)

    if ffn:
        print('\n=== 2. every imported API the faulting function calls ===')
        print('    (function +%08x .. +%08x, size %#x)'
              % (ffn[0], ffn[1], ffn[1] - ffn[0]))
        by_name = {}
        for vma, text in disas(pe, ffn[0], ffn[1]):
            if not text:
                continue
            target = rva_of_comment_target(pe, text)
            if target is not None and target in iat:
                by_name.setdefault(iat[target], []).append(vma - pe.imagebase)
        if by_name:
            for name in sorted(by_name):
                at = by_name[name]
                print('  %-52s x%-3d first +%08x'
                      % (name, len(at), min(at)))
        else:
            print('  (no direct IAT calls; the function may use')
            print('   GetProcAddress, or only internal calls)')

    if ffn:
        size = ffn[1] - ffn[0]
        if args.full_fault or size <= 0x800:
            show(pe, funcs, begins, iat,
                 '3. faulting function, complete',
                 ffn[0], ffn[0], ffn[1], mark=fault)
        else:
            show(pe, funcs, begins, iat,
                 '3. fault site (function is %#x bytes; --full-fault for '
                 'all of it)' % size,
                 ffn[0], fault - 0x80, fault + 0x40, mark=fault)
    else:
        start, ok = aligned_start(pe, fault, back=0x180)
        show(pe, funcs, begins, iat,
             '3. fault site (no .pdata function; raw window, %s)'
             % ('instruction-aligned' if ok
                else 'UNALIGNED -- read with care'),
             start, start, fault + 0x60, mark=fault)

    print('\n=== 4. call sites of the other stack frames ===')
    for rva in frames:
        if rva == fault:
            continue
        f = func_of(funcs, begins, rva)
        if f:
            show(pe, funcs, begins, iat,
                 'frame +%08x (in +%08x..+%08x); the call that made this '
                 'frame is just above the return address'
                 % (rva, f[0], f[1]),
                 f[0], rva - 0x30, rva + 0x10)
        else:
            start, ok = aligned_start(pe, rva, back=0x80)
            show(pe, funcs, begins, iat,
                 'frame +%08x (no .pdata entry; %s)'
                 % (rva, 'instruction-aligned' if ok
                    else 'UNALIGNED -- read with care'),
                 start, start, rva + 0x18)

    print('\n=== 5. "syscall; xchg r15,(rsp); ret; nop" stub bytes '
          'in .text ===')
    ts = next((s for s in pe.sections if s['name'] == '.text'), None)
    hits = []
    if ts:
        blob = pe.data[ts['rptr']:ts['rptr'] + ts['rsize']]
        pos = 0
        while True:
            i = blob.find(STUB_BYTES, pos)
            if i < 0:
                break
            hits.append(ts['va'] + i)
            pos = i + 1
    print('occurrences: %d' % len(hits))
    for rva in hits[:24]:
        print('  +%08x' % rva)


if __name__ == '__main__':
    main()
