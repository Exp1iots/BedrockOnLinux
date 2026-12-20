#!/usr/bin/env python3
"""Run 335: identify the tail-arena mapping (maps dump), read the blob's
original thunk region, retry arena reads continuously."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_335.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "335", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_335.out", errors="replace").read())
        if m:
            pid = int(m.group(1))
    except Exception:
        pass
    time.sleep(0.5)
print("game pid", pid, flush=True)

def rd(a, n):
    with open(f"/proc/{pid}/mem", "rb", 0) as f:
        f.seek(a)
        return f.read(n)

mf = open("/tmp/d2_maps_335.txt", "w")
D = {}
def put(k, a, n):
    try:
        D[k] = rd(a, n)
        print(f"  got {k} @{a:#x}", flush=True)
        return True
    except Exception as e:
        if k not in D or not D[k]:
            print(f"  {k} fail: {e}", flush=True)
        return False

armed = False
maps_n = 0
last_maps = 0.0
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
    if armed:
        # maps every 2s, note any mapping covering the arena
        now = time.time() - t0
        if now - last_maps > 2.0:
            last_maps = now
            try:
                maps = open(f"/proc/{pid}/maps").read()
                mf.write(f"=== t={now:.1f}s ===\n{maps}")
                for line in maps.splitlines():
                    lo, hi = line.split()[0].split("-")
                    if int(lo, 16) <= 0x190cdcdad < int(hi, 16):
                        print(f"ARENA MAP: {line}", flush=True)
            except Exception:
                pass
        put("blobthunk", 0x148103f60, 0x200)
        put("tailstub", 0x190cdca60, 0x700)
        put("stage130f", 0x130f77900, 0x300)
        time.sleep(0.1)
print("loop end", flush=True)
mf.close()
with open("/tmp/d2_dump_335.bin", "wb") as f:
    f.write(struct.pack("<I", len(D)))
    for k, v in D.items():
        f.write(struct.pack("<II", len(k), len(v)))
        f.write(k.encode())
        f.write(v)
print("written", sorted(k for k in D.keys() if D[k]), flush=True)
