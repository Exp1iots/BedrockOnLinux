#!/usr/bin/env python3
"""analyze_crash.py -- map crash offsets from a BedrockOnLinux crash report
onto the decrypted game image they came from.

The launcher's crash.txt gives offsets from the image base, such as
"Dungeons-WinGDK-Shipping.exe+0x80d82da". With the decrypted image dumped by
the launcher's BOL_DUMP_DECRYPTED=1 wrapper hook, those offsets can be turned
into instructions: this prints the PE's layout, a zero-content audit of every
section (a botched or partial decryption leaves whole regions zeroed), and an
objdump disassembly around each crash offset.

Usage:
    python3 analyze_crash.py <decrypted-image.exe> [offset [offset ...]]

Offsets are hex RVAs (offset from the image base, exactly what crash.txt
prints after the '+'). With none given, the Dungeons II crash of issue #501
is used: the fault at 0x80d82da and the return addresses on its stack.
"""
import shutil
import struct
import subprocess
import sys
import tempfile

# Dungeons-WinGDK-Shipping.exe 1.2.2.0, exception 0xc0000005 reading 0x0
# (issue #501): the faulting instruction, then the game's own return
# addresses from the faulting thread's stack, nearest first.
FAULT_RVA = 0x80d82da
STACK_RVAS = [
    0x80d82a2, 0x80caf59, 0x80ca6cc, 0x80cb630,
    0x80ae590, 0x80b173e, 0x80d8416, 0x80aef70,
]

MACHINES = {0x8664: "x64", 0xAA64: "ARM64", 0x14C: "i386"}
CHUNK = 1 << 16  # zero-audit granularity


def read_u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def read_u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def read_u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


class Section:
    def __init__(self, data, off):
        self.name = data[off:off + 8].rstrip(b"\0").decode("latin-1")
        self.vsize = read_u32(data, off + 8)
        self.vaddr = read_u32(data, off + 12)
        self.raw_size = read_u32(data, off + 16)
        self.raw_ptr = read_u32(data, off + 20)
        self.chars = read_u32(data, off + 36)
        self.executable = bool(self.chars & 0x20000000)
        self.writable = bool(self.chars & 0x80000000)

    def contains(self, rva):
        return self.vaddr <= rva < self.vaddr + max(self.vsize,
                                                    self.raw_size)

    def file_offset(self, rva):
        return self.raw_ptr + (rva - self.vaddr)

    def __repr__(self):
        flags = ("x" if self.executable else "-") + \
                ("w" if self.writable else "-")
        return "%-8s rva %#010x vsize %#010x raw %#010x+%#010x %s" % (
            self.name, self.vaddr, self.vsize, self.raw_ptr,
            self.raw_size, flags)


def parse_pe(data):
    if data[:2] != b"MZ":
        sys.exit("not a PE: the image starts %r -- the dump is corrupt or "
                 "the decryption incomplete" % data[:8])
    pe = read_u32(data, 0x3C)
    if data[pe:pe + 4] != b"PE\0\0":
        sys.exit("bad PE signature at %#x" % pe)
    machine = read_u16(data, pe + 4)
    num_sections = read_u16(data, pe + 6)
    timestamp = read_u32(data, pe + 8)
    opt_size = read_u16(data, pe + 20)
    opt = pe + 24
    magic = read_u16(data, opt)
    if magic != 0x20B:
        sys.exit("not a PE32+ image (optional header magic %#x)" % magic)
    entry = read_u32(data, opt + 16)
    image_base = read_u64(data, opt + 24)
    sec_align = read_u32(data, opt + 32)
    file_align = read_u32(data, opt + 36)
    size_of_image = read_u32(data, opt + 56)
    subsystem = read_u16(data, opt + 68)
    sections = [Section(data, opt + opt_size + 40 * i)
                for i in range(num_sections)]
    return {
        "machine": machine, "timestamp": timestamp, "entry": entry,
        "image_base": image_base, "sec_align": sec_align,
        "file_align": file_align, "size_of_image": size_of_image,
        "subsystem": subsystem, "sections": sections,
    }


def image_layout(pe):
    """True when the file holds the image memory-layout (offset == RVA)
    rather than the on-disk layout the linker wrote."""
    if not pe["sections"]:
        return False
    matches = sum(1 for s in pe["sections"]
                  if s.raw_ptr == s.vaddr and s.raw_size % 0x1000 == 0)
    return matches == len(pe["sections"]) and pe["file_align"] >= 0x1000


def zero_audit(data, sections):
    print("\nSection contents (a partial or failed decryption shows up as "
          "large all-zero runs):")
    for s in sections:
        start, size = s.raw_ptr, s.raw_size
        if not size:
            print("  %-8s no raw data" % s.name)
            continue
        end = min(start + size, len(data))
        truncated = start + size > len(data)
        zeros = data.count(0, start, end)
        span = end - start
        chunks = [(c, min(CHUNK, end - c))
                  for c in range(start, end, CHUNK)]
        empty = sum(1 for c, n in chunks
                    if data.count(0, c, c + n) == n)
        note = ""
        if truncated:
            note += " TRUNCATED: file ends %#x short" % (
                start + size - len(data))
        if empty == len(chunks) and chunks:
            note += " ALL ZERO"
        elif empty:
            note += " (%d of %d 64KiB chunks all zero)" % (empty,
                                                           len(chunks))
        print("  %-8s %6.1f%% zeros, raw %#010x-%#010x%s"
              % (s.name, 100.0 * zeros / max(span, 1), start, end, note))


def section_for(sections, rva):
    for s in sections:
        if s.contains(rva):
            return s
    return None


def disassemble(data, pe, rvas, layout):
    """objdump windows around the crash offsets, grouped into clusters."""
    objdump = shutil.which("objdump")
    if not objdump:
        print("\nobjdump not found (install binutils); printing hexdumps "
              "only")
    offsets = {}
    for rva in rvas:
        s = section_for(pe["sections"], rva)
        if s is None:
            print("\n%#010x: outside every section" % rva)
            continue
        if layout:
            offsets[rva] = rva
        else:
            offsets[rva] = s.file_offset(rva)
        print("%#010x -> file %#010x (%s)" % (rva, offsets[rva], s.name))

    clusters = []
    for rva in sorted(offsets):
        if clusters and rva - clusters[-1][1] < 0x400:
            clusters[-1][1] = rva
        else:
            clusters.append([rva, rva])

    for lo, hi in clusters:
        start = max(0, offsets[lo] - 0x80)
        end = min(len(data), offsets[hi] + 0x40)
        vstart = lo - 0x80 if layout else None
        print("\n=== %#010x .. %#010x (RVAs %#x-%#x) ==="
              % (start, end, lo - 0x80, hi + 0x40))
        if layout:
            disasm_window(objdump, data, start, end, lo - 0x80)
        else:
            # file layout: recover the RVA the window starts at
            s = section_for(pe["sections"], lo)
            vstart = lo - (offsets[lo] - start)
            disasm_window(objdump, data, start, end, vstart)
        if not objdump:
            print(" ".join("%02x" % b for b in data[start:end]))


def disasm_window(objdump, data, start, end, vma):
    with tempfile.NamedTemporaryFile(suffix=".bin") as tmp:
        tmp.write(data[start:end])
        tmp.flush()
        out = subprocess.run(
            [objdump, "-D", "-b", "binary", "-m", "i386:x86-64",
             "--adjust-vma=" + hex(vma), tmp.name],
            capture_output=True, text=True)
        lines = out.stdout.splitlines()
        print("\n".join(lines[6:]))  # drop objdump's file header


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    path = sys.argv[1]
    if len(sys.argv) > 2:
        rvas = [int(a, 16) for a in sys.argv[2:]]
        fault = rvas[0]
    else:
        fault, rvas = FAULT_RVA, [FAULT_RVA] + STACK_RVAS

    with open(path, "rb") as f:
        data = f.read()
    pe = parse_pe(data)

    print("image    : %s" % path)
    print("size     : %d bytes (%.1f MiB)" % (len(data), len(data) / 2**20))
    print("machine  : %s, subsystem %d, link timestamp %d"
          % (MACHINES.get(pe["machine"], hex(pe["machine"])),
             pe["subsystem"], pe["timestamp"]))
    print("imagebase: %#x, SizeOfImage %#x (%d MiB) -- crash.txt said "
          "0xbdeb000 for Dungeons-WinGDK-Shipping.exe"
          % (pe["image_base"], pe["size_of_image"],
             pe["size_of_image"] // 2**20))
    print("entry    : rva %#x" % pe["entry"])
    layout = image_layout(pe)
    print("layout   : %s" % ("image/memory (offset == rva)" if layout
                             else "file (linker, sections by raw pointer)"))
    print("sections :")
    for s in pe["sections"]:
        print("  %r" % s)
    zero_audit(data, pe["sections"])

    print("\ncrash offsets (fault first, marked **):")
    marked = ["%s%#010x" % ("** " if r == fault else "   ", r)
              for r in rvas]
    print("\n".join(marked))
    disassemble(data, pe, rvas, layout)

    print("\nNotes:")
    print("- The faulting instruction is the one AT rva %#x: an exception" \
          % fault)
    print("  names the instruction, and x86 faults report its first byte.")
    print("- A 'call QWORD PTR [reg]' or 'mov reg,[reg]' faulting on a read")
    print("  of 0x0 is a call through / dereference of a null pointer --")
    print("  typically an API that failed or was not implemented returned")
    print("  null, and the game used the result without checking.")
    print("- Garbage or nonsensical disassembly around the fault means the")
    print("  dump does not match the running image (wrong layout, partial")
    print("  decryption) -- check the zero audit above.")


if __name__ == "__main__":
    main()
