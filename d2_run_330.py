#!/usr/bin/env python3
"""Run 330: launch harness, then dump the dat-open dispatch internals live:
- stage-2 + tail stub region (0x190cdcc00..)
- syscall thunk 0x190d072a0.., pointer table 0x190e541a0..
- once a P0 dyni record appears (rcx = gs:[0x378]), dump [rcx+0x300..0x600],
  the [rcx+0x370] descriptor and its functions/limit table."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_330.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "330", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        out = open("/tmp/d2_h_330.out", errors="replace").read()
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

D = {}   # final dump dict
def put(k, a, n):
    if k in D:
        return
    try:
        D[k] = rd(a, n)
        print(f"  got {k} @{a:#x}", flush=True)
    except Exception as e:
        print(f"  {k} fail: {e}", flush=True)
        D[k] = b""

armed = False
got_p0 = False
got_thunk = False
got_tbl = False
while os.path.isdir(f"/proc/{pid}") and time.time() - t0 < 280:
    if not armed:
        try:
            if "armed STG2" in open("/tmp/lpcemu.log", errors="replace").read():
                armed = True
                print("armed", flush=True)
        except Exception:
            pass
    if armed:
        put("tailstub", 0x190cdcc00, 0x700)
        if not got_thunk:
            put("thunk", 0x190d07200, 0x300)
            put("ptable", 0x190e54180, 0x80)
            got_thunk = "thunk" in D and D["thunk"]
        # poll dyni ring for a P0 record
        if not got_p0:
            try:
                rb = open("/tmp/d2_dyni_ring.bin", "rb").read(256 + 128 * 40)
                seq = struct.unpack_from("<I", rb, 128)[0]
                if seq:
                    for i in range(min(seq, 128)):
                        off = 256 + i * 40
                        tag, s_, rax, ret, rsp, rcx = struct.unpack_from("<IIQQQQ", rb, off)
                        if tag == ord('P') + (ord('0') << 8):
                            print(f"P0 rec: rax={rax:#x} rcx={rcx:#x}", flush=True)
                            D["p0_rcx"] = struct.pack("<Q", rcx)
                            put("teb_win", rcx + 0x300, 0x300)
                            got_p0 = True
                            break
            except Exception as e:
                pass
        if got_p0 and not got_tbl:
            try:
                rcx = struct.unpack("<Q", D["p0_rcx"])[0]
                tb = struct.unpack_from("<Q", D["teb_win"], 0x370 - 0x300)[0]
                print(f"[rcx+0x370] = {tb:#x}", flush=True)
                if 0x10000 < tb < 0x800000000000:
                    D["desc_ptr"] = struct.pack("<Q", tb)
                    put("desc", tb, 0x40)
                    ft = struct.unpack_from("<Q", D["desc"], 0)[0]
                    print(f"desc+0 (fn table) = {ft:#x}", flush=True)
                    if 0x10000 < ft < 0x800000000000:
                        put("fntab", ft, 0x800)
                    lim = struct.unpack_from("<Q", D["desc"], 0x10)[0]
                    print(f"desc+0x10 (limit) = {lim:#x}", flush=True)
                got_tbl = True
            except Exception as e:
                print("tbl walk fail:", e, flush=True)
                got_tbl = True
        # maps line for TDT_ORIG
        if "tdtmaps" not in D:
            try:
                tdt = None
                if "pg600" in D:
                    tdt = struct.unpack_from("<Q", D["pg600"], 0xa0)[0]
                else:
                    tdt = struct.unpack_from("<Q", rd(0x70000000 + 0x6a0, 8), 0)[0]
                for line in open(f"/proc/{pid}/maps"):
                    lo, hi = line.split()[0].split("-")
                    if int(lo, 16) <= tdt < int(hi, 16):
                        D["tdtmaps"] = line.encode()
                        print("TDT_ORIG map:", line.strip(), flush=True)
                        break
            except Exception:
                pass
        time.sleep(0.05)
    else:
        time.sleep(0.2)

print("loop end", flush=True)
with open("/tmp/d2_dump_330.bin", "wb") as f:
    f.write(struct.pack("<I", len(D)))
    for k, v in D.items():
        f.write(struct.pack("<II", len(k), len(v)))
        f.write(k.encode())
        f.write(v)
print("written", sorted(D.keys()), flush=True)
