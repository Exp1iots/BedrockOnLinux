#!/usr/bin/env python3
"""Run 328: launch harness, wait for 'regi: armed STG2', dump static DRM
code + engine page + TDT_ORIG target immediately, repeat until death."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
env = dict(os.environ, DISPLAY=":0",
    D2_NOIDENT2="1", D2_NOSTATIC="1", D2_REGINT3="1",
    D2_REMAP2="85=NtCreateFile,6=NtReadFile,15=NtClose")
with open("/tmp/d2_h_328.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "328", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, env=env, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        out = open("/tmp/d2_h_328.out", errors="replace").read()
        m = re.search(r"game pid (\d+)", out)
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

armed = False
samples = []
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            if "armed STG2" in open("/tmp/lpcemu.log", errors="replace").read():
                armed = True
                print("armed at", time.time() - t0, flush=True)
        except Exception:
            pass
    if armed:
        s = {"t": time.time() - t0}
        for label, lo, n in [("stg2", 0x1480d9800, 0x600),
                             ("af394", 0x1480af300, 0x600),
                             ("tramp", 0x1480caf300, 0x500)]:
            try:
                s[label] = rd(lo, n)
            except Exception:
                s[label] = b""
        try:
            pg = 0x70000000
            s["pg600"] = rd(pg + 0x600, 0x100)
            s["pg200"] = rd(pg + 0x200, 0x100)
            s["pga00"] = rd(pg + 0xa00, 0x100)
            tdt = struct.unpack_from("<Q", s["pg600"], 0xa0)[0]
            s["tdt"] = tdt
            if 0x10000 < tdt < 0x800000000000:
                s["tdtcode"] = rd(tdt, 0x400)
        except Exception:
            pass
        samples.append(s)
        time.sleep(0.05)
print("loop end, samples:", len(samples), flush=True)

keep = samples[-4:]
with open("/tmp/d2_s2dump_328.bin", "wb") as f:
    f.write(struct.pack("<I", len(keep)))
    for s in keep:
        f.write(struct.pack("<dQ", s["t"], s.get("tdt", 0)))
        for label in ("stg2", "af394", "tramp", "pg600", "pg200", "pga00", "tdtcode"):
            b = s.get(label, b"")
            f.write(struct.pack("<I", len(b)))
            f.write(b)
print("written", len(keep), flush=True)
