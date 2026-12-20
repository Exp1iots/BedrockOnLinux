#!/usr/bin/env python3
"""Run 339: maps-driven arena hunt — every sweep, parse /proc/pid/maps for
nameless rwx/r-x/rw mappings below 0x7f00000000 (DRM arenas), pread their
pages, save all new content."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_339.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "339", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_339.out", errors="replace").read())
        if m:
            pid = int(m.group(1))
    except Exception:
        pass
    time.sleep(0.5)
print("game pid", pid, flush=True)

fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
chunks = {}
seen_maps = set()
armed = False
n = 0
mf = open("/tmp/d2_maps_339.txt", "w")
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            for line in open("/tmp/lpcemu.log", errors="replace"):
                if f"[{pid}]" in line and "armed STG2" in line:
                    armed = True
                    print("armed", flush=True)
                    break
        except Exception:
            pass
        continue
    n += 1
    try:
        maps = open(f"/proc/{pid}/maps").read()
    except Exception:
        continue
    for line in maps.splitlines():
        rng = line.split()[0]
        perms = line.split()[1]
        path = line.split()[5] if len(line.split()) > 5 else ""
        if path:
            continue
        if not any(c in perms for c in ("x", "w")):
            continue
        lo, hi = (int(x, 16) for x in rng.split("-"))
        if hi > 0x7f0000000000 or lo < 0x100000:
            continue
        if (lo, hi) not in seen_maps:
            seen_maps.add((lo, hi))
            mf.write(f"t={time.time()-t0:.2f} {line}\n")
        # read up to first 64 pages of each mapping
        for a in range(lo, min(hi, lo + 0x40000), 0x1000):
            if a in chunks:
                continue
            try:
                b = os.pread(fd, 4096, a)
                if b:
                    chunks[a] = b
            except OSError:
                pass
    if n % 50 == 0:
        print(f"sweep {n} chunks {len(chunks)} maps {len(seen_maps)}",
              flush=True)
    time.sleep(0.01)
print("loop end sweeps", n, "chunks", len(chunks), flush=True)
mf.close()
ks = sorted(chunks)
with open("/tmp/d2_arena_339.bin", "wb") as f:
    f.write(struct.pack("<I", len(ks)))
    for a in ks:
        f.write(struct.pack("<QI", a, len(chunks[a])))
        f.write(chunks[a])
print("saved", len(ks), "chunks", flush=True)
