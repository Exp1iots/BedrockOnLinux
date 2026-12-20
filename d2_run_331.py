#!/usr/bin/env python3
"""Run 331: launch harness; when dyni P0 arms, read /tmp/d2_tebtab.bin live;
also dump the stage-2 tail region resolved from the LIVE jmp target, the
syscall thunk, the pointer table, and wine's ntdll.so table global."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_331.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "331", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_331.out", errors="replace").read())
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
def put(k, a, n):
    if k in D and D[k]:
        return
    try:
        D[k] = rd(a, n)
        print(f"  got {k} @{a:#x}", flush=True)
    except Exception as e:
        if k not in D:
            D[k] = b""
        print(f"  {k} fail: {e}", flush=True)

armed = False
tbl_done = False
tail_done = False
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            if "armed STG2" in open("/tmp/lpcemu.log", errors="replace").read():
                armed = True
                print("armed", flush=True)
        except Exception:
            pass
    if armed:
        # TEB table samples
        if not tbl_done:
            try:
                tb = open("/tmp/d2_tebtab.bin", "rb").read(4096)
                cnt = struct.unpack_from("<I", tb, 0)[0]
                if cnt:
                    D["tebtab"] = tb
                    for i in range(min(cnt, 8)):
                        r = struct.unpack_from("<8Q", tb, 8 + i * 64)
                        print(f"tebtab[{i}]: ssn={r[0]:#x} gs={r[2]:#x} "
                              f"tbl={r[3]:#x} svc={r[4]:#x} "
                              f"limit={r[5]:#x} argt={r[6]:#x} hook={r[7]:#x}",
                              flush=True)
                        if r[3] and r[4]:
                            put("fntab", r[4], 0x400)
                    tbl_done = True
            except Exception:
                pass
        # ntdll.so global table + dispatcher
        if "nttbl" not in D:
            try:
                for line in open(f"/proc/{pid}/maps"):
                    if "ntdll.so" in line and "r-xp" in line:
                        lo = int(line.split("-")[0], 16)
                        off = int(line.split()[2], 16)
                        # dispatcher at file off 0x40e1c -> map: lo - off + 0x40e1c
                        disp = lo - off + 0x40e1c
                        print(f"ntdll r-x map {line.split()[0]} "
                              f"dispatcher@{disp:#x}", flush=True)
                        put("ntdisp", disp, 0x400)
                        # global 0x9c280 is in a data mapping; find r/wp map
                        for line2 in open(f"/proc/{pid}/maps"):
                            if "ntdll.so" in line2 and ("rw" in line2 or line2.split()[1].startswith("rw")):
                                lo2 = int(line2.split("-")[0], 16)
                                off2 = int(line2.split()[2], 16)
                                g = lo2 - off2 + 0x9c280
                                put("nttbl", g, 0x40)
                                print(f"  table global @{g:#x}", flush=True)
                                break
                        break
            except Exception:
                pass
        # stage-2 live tail target
        if not tail_done:
            try:
                stg = rd(0x1480d99c0, 0xb0)
                # find the jmp rel32 after 0x1480d9a05
                import re as _re
                for m2 in _re.finditer(b"\xe9", stg):
                    i = m2.start()
                    a = 0x1480d99c0 + i
                    if a <= 0x1480d9a60:
                        rel = struct.unpack_from("<i", stg, i + 1)[0]
                        tgt = a + 5 + rel
                        if tgt > 0x180000000:
                            print(f"tail jmp @{a:#x} -> {tgt:#x}", flush=True)
                            put("tailstub", tgt - 0x60, 0x700)
                            D["tailtgt"] = struct.pack("<Q", tgt)
                            # the call after OA build ~+0x250..; find rel32 calls
                            ts = D["tailstub"]
                            tb2 = tgt - 0x60
                            for m3 in _re.finditer(b"\xe8", ts):
                                j = m3.start()
                                if j + 5 <= len(ts):
                                    rel3 = struct.unpack_from("<i", ts, j + 1)[0]
                                    t3 = tb2 + j + 5 + rel3
                                    if t3 > 0x180000000:
                                        print(f"  tail call @{tb2+j:#x} -> {t3:#x}", flush=True)
                            tail_done = True
                            break
            except Exception as e:
                print("tail fail:", e, flush=True)
                tail_done = True
        time.sleep(0.05)
    else:
        time.sleep(0.2)

print("loop end", flush=True)
with open("/tmp/d2_dump_331.bin", "wb") as f:
    f.write(struct.pack("<I", len(D)))
    for k, v in D.items():
        f.write(struct.pack("<II", len(k), len(v)))
        f.write(k.encode())
        f.write(v)
print("written", sorted(k for k in D.keys() if D[k]), flush=True)
