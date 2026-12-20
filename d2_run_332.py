#!/usr/bin/env python3
"""Run 332: dump the NtCreateFile dispatch thunk at 0x190d072a0 (arena layout
deterministic across 328/329), the pointer cell 0x190e541a0 + target, and the
live TEB table state from /tmp/d2_tebtab.bin."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_332.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "332", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_332.out", errors="replace").read())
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

D = {}
def put(k, a, n, tries=6):
    for _ in range(tries):
        try:
            D[k] = rd(a, n)
            print(f"  got {k} @{a:#x}", flush=True)
            return True
        except Exception:
            time.sleep(0.3)
    D[k] = b""
    print(f"  {k} fail", flush=True)
    return False

armed = False
tbl_done = False
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            if "armed STG2" in open("/tmp/lpcemu.log", errors="replace").read():
                armed = True
                print("armed", flush=True)
        except Exception:
            pass
    if armed:
        put("thunk", 0x190d07240, 0x200, tries=1)
        put("ptcell", 0x190e54190, 0x20, tries=1)
        if not tbl_done:
            try:
                tb = open("/tmp/d2_tebtab.bin", "rb").read(4096)
                cnt = struct.unpack_from("<I", tb, 0)[0]
                if cnt:
                    D["tebtab"] = tb
                    seen = set()
                    for i in range(min(cnt, 32)):
                        r = struct.unpack_from("<8Q", tb, 8 + i * 64)
                        key = (r[2], r[3])
                        if key in seen:
                            continue
                        seen.add(key)
                        print(f"tebtab[{i}]: ssn={r[0]:#x} gs={r[2]:#x} "
                              f"tbl={r[3]:#x} svc={r[4]:#x} "
                              f"limit={r[5]:#x} argt={r[6]:#x} hook={r[7]:#x}",
                              flush=True)
                        if r[3]:
                            put(f"tbl@{r[3]:#x}".replace("0x", ""), r[3] - 0x20, 0x60, tries=2)
                    tbl_done = True
            except Exception:
                pass
        # ptr cell target
        if D.get("ptcell"):
            v = struct.unpack_from("<Q", D["ptcell"], 0xa)[0]
            if v:
                put("pttgt", v, 0x100, tries=1)
        time.sleep(0.05)
    else:
        time.sleep(0.2)

print("loop end", flush=True)
with open("/tmp/d2_dump_332.bin", "wb") as f:
    f.write(struct.pack("<I", len(D)))
    for k, v in D.items():
        f.write(struct.pack("<II", len(k), len(v)))
        f.write(k.encode())
        f.write(v)
print("written", sorted(k for k in D.keys() if D[k]), flush=True)
