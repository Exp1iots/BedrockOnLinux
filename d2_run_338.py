#!/usr/bin/env python3
"""Run 338: fast os.pread sweep of the arena target pages; catch the
materialization window during the dat-open dispatch."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_338.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "338", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_338.out", errors="replace").read())
        if m:
            pid = int(m.group(1))
    except Exception:
        pass
    time.sleep(0.5)
print("game pid", pid, flush=True)

PAGES = [0x190cdc000, 0x190ddd000, 0x190d07000, 0x190d08000,
         0x190e54000, 0x190cf2000, 0x190c9e000, 0x193f47000]
chunks = {}
fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
armed = False
n = 0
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
    for pg in PAGES:
        if pg in chunks:
            continue
        try:
            b = os.pread(fd, 4096, pg)
            if b:
                chunks[pg] = b
                print(f"captured {pg:#x} at t={time.time()-t0:.3f} "
                      f"(sweep {n})", flush=True)
        except OSError:
            pass
    if len(chunks) == len(PAGES):
        break
    time.sleep(0.002)
print("loop end sweeps", n, "captured", sorted(hex(k) for k in chunks), flush=True)
with open("/tmp/d2_arena_338.bin", "wb") as f:
    f.write(struct.pack("<I", len(chunks)))
    for pg in PAGES:
        if pg in chunks:
            f.write(struct.pack("<QI", pg, 4096))
            f.write(chunks[pg])
