#!/usr/bin/env python3
"""Run 337: catch the DRM dispatch arena materialized: 10ms chunked scan of
0x190c00000..0x190e60000, persist every chunk that ever reads."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_337.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "337", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_337.out", errors="replace").read())
        if m:
            pid = int(m.group(1))
    except Exception:
        pass
    time.sleep(0.5)
print("game pid", pid, flush=True)

LO, HI = 0x190c00000, 0x190e60000
CH = 0x1000
chunks = {}
scanned = False
armed = False
nscan = 0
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
    try:
        with open(f"/proc/{pid}/mem", "rb", 0) as f:
            for a in range(LO, HI, CH):
                if a in chunks:
                    continue
                try:
                    f.seek(a)
                    chunks[a] = f.read(CH)
                except Exception:
                    pass
        nscan += 1
        if not scanned and chunks:
            scanned = True
            print(f"first chunks at t={time.time()-t0:.2f}: "
                  f"{len(chunks)}", flush=True)
    except Exception:
        pass
    if len(chunks) >= (HI - LO) // CH:
        break
    time.sleep(0.01)
print("loop end: scans", nscan, "chunks", len(chunks), flush=True)
ks = sorted(chunks)
print("range:", hex(ks[0]) if ks else "-", hex(ks[-1]) if ks else "-", flush=True)
with open("/tmp/d2_arena_337.bin", "wb") as f:
    f.write(struct.pack("<I", len(chunks)))
    for a in ks:
        f.write(struct.pack("<QI", a, len(chunks[a])))
        f.write(chunks[a])
