#!/usr/bin/env python3
"""Run 333: fixed log trigger (per-pid), derive tail target from live stage-2,
dump the NtCreateFile dispatch thunk + pointer cell + service table region."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_333.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "333", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_333.out", errors="replace").read())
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
def put(k, a, n, tries=8):
    for i in range(tries):
        try:
            D[k] = rd(a, n)
            print(f"  got {k} @{a:#x}", flush=True)
            return True
        except Exception:
            if i < tries - 1:
                time.sleep(0.25)
    D[k] = b""
    print(f"  {k} fail", flush=True)
    return False

armed = False
tail_done = False
tbl_done = False
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            for line in open("/tmp/lpcemu.log", errors="replace"):
                if f"[{pid}]" in line and "armed STG2" in line:
                    armed = True
                    print("armed (this pid)", flush=True)
                    break
        except Exception:
            pass
    if armed and not tail_done:
        stg = None
        for _ in range(8):
            try:
                stg = rd(0x1480d99c0, 0xb0)
                break
            except Exception:
                time.sleep(0.25)
        if stg:
            # find the jmp rel32 in the block after 0x1480d9a05
            for m2 in re.finditer(b"\xe9", stg):
                i = m2.start()
                a = 0x1480d99c0 + i
                if a < 0x1480d9a05 or a > 0x1480d9a60:
                    continue
                rel = struct.unpack_from("<i", stg, i + 1)[0]
                tgt = a + 5 + rel
                if tgt > 0x180000000:
                    print(f"tail jmp @{a:#x} -> {tgt:#x}", flush=True)
                    D["tailtgt"] = struct.pack("<Q", tgt)
                    if put("tailstub", tgt - 0x40, 0x700):
                        ts = D["tailstub"]
                        tb2 = tgt - 0x40
                        # find the direct call AFTER target (the NtCreateFile
                        # dispatch ~+0x250 in) — largest cluster of rel32 calls
                        calls = []
                        for m3 in re.finditer(b"\xe8", ts):
                            j = m3.start()
                            if tb2 + j < tgt:
                                continue
                            if j + 5 <= len(ts):
                                rel3 = struct.unpack_from("<i", ts, j + 1)[0]
                                t3 = tb2 + j + 5 + rel3
                                calls.append((tb2 + j, t3))
                        # the dispatch thunk is called once with args in
                        # rcx/rdx/r8/r9 — it is the LAST call before the
                        # `call *rip-rel` pointer cell; from 329 layout the
                        # thunk delta was +0x2a5f3 from target.  Also dump
                        # every call target's first bytes to identify.
                        for (src, t3) in calls:
                            try:
                                head = rd(t3, 16)
                            except Exception:
                                continue
                            print(f"  call @{src:#x} -> {t3:#x} "
                                  f"head={head.hex()}", flush=True)
                        # dump the known-delta thunk and its neighbours
                        put("thunkA", tgt + 0x2a5f3 - 0x20, 0x100)
                        put("ptcell", tgt + 0x2a5f3 + 0x1e00, 0x60)
                    tail_done = True
                    break
    if armed and not tbl_done:
        try:
            tb = open("/tmp/d2_tebtab.bin", "rb").read(4096)
            cnt = struct.unpack_from("<I", tb, 0)[0]
            if cnt:
                D["tebtab"] = tb[:8 + 32 * 64]
                for i in range(min(cnt, 32)):
                    r = struct.unpack_from("<8Q", tb, 8 + i * 64)
                    print(f"tebtab[{i}]: ssn={r[0]:#x} gs={r[2]:#x} "
                          f"tbl={r[3]:#x} svc={r[4]:#x} limit={r[5]:#x} "
                          f"argt={r[6]:#x} hook={r[7]:#x}", flush=True)
                    if r[4] and ("svctbl" not in D):
                        put("svctbl", r[4], 0x400)
                tbl_done = True
        except Exception:
            pass
    if armed:
        time.sleep(0.05)
    else:
        time.sleep(0.2)

print("loop end", flush=True)
with open("/tmp/d2_dump_333.bin", "wb") as f:
    f.write(struct.pack("<I", len(D)))
    for k, v in D.items():
        f.write(struct.pack("<II", len(k), len(v)))
        f.write(k.encode())
        f.write(v)
print("written", sorted(k for k in D.keys() if D[k]), flush=True)
