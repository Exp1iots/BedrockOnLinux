#!/usr/bin/env python3
"""Run 336: find the blob originals of the arena tail code (FNV hash pattern),
dump wide stage-2 region, keep retrying arena reads."""
import re, os, time, struct, subprocess

os.chdir("/home/marley/Projects/BedrockOnLinux")
with open("/tmp/d2_h_336.out", "w") as hf:
    subprocess.Popen(["python3", "d2_harness.py", "336", "--skip-preflight",
        "--env", "D2_NOIDENT2=1", "--env", "D2_NOSTATIC=1",
        "--env", "D2_REGINT3=1",
        "--env", "D2_REMAP2=85=NtCreateFile,6=NtReadFile,15=NtClose"],
        stdout=hf, stderr=hf, start_new_session=True)

pid = None
t0 = time.time()
while pid is None and time.time() - t0 < 120:
    try:
        m = re.search(r"game pid (\d+)",
                      open("/tmp/d2_h_336.out", errors="replace").read())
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
scanned = False
out = open("/tmp/d2_blobfnv_336.bin", "wb")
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
    if not scanned:
        # blob: 0x140000000..0x148100000 — scan in 1MB chunks
        pats = [bytes.fromhex("41bec59d1c81"),      # mov $0x811c9dc5,%r14d
                bytes.fromhex("bec59d1c81"),         # 32-bit variant
                bytes.fromhex("41bd c59d1c81".replace(" ", ""))]
        found = []
        base = 0x140000000
        try:
            blob = rd(base, 0x8100000)
        except Exception as e:
            print("blob read fail:", e, flush=True)
            # fall back to smaller
            try:
                blob = rd(0x140000000, 0x800000)
                base = 0x140000000
            except Exception:
                blob = b""
        if blob:
            print(f"blob read {len(blob):#x} bytes", flush=True)
            for pi, pat in enumerate(pats):
                for m in re.finditer(re.escape(pat), blob):
                    a = base + m.start()
                    found.append((a, pi))
            print("FNV sites:", [(hex(a), pi) for a, pi in found[:50]],
                  flush=True)
            # dump 0x200 around each unique site
            blobs = {}
            for a, pi in found:
                k = f"fnv_{a:#x}"
                try:
                    blobs[k] = rd(a - 0x100, 0x300)
                except Exception:
                    pass
            # wide stage-2 region
            try:
                blobs["stage2wide"] = rd(0x1480d9000, 0x9000)
            except Exception:
                pass
            with out as f:
                f.write(struct.pack("<I", len(blobs)))
                for k, v in blobs.items():
                    f.write(struct.pack("<II", len(k), len(v)))
                    f.write(k.encode())
                    f.write(v)
            print("written", len(blobs), "regions", flush=True)
        scanned = True
    # arena retry
    try:
        with open(f"/proc/{pid}/mem", "rb", 0) as f:
            f.seek(0x190cdca60)
            b = f.read(0x700)
        open("/tmp/d2_arena_336.bin", "wb").write(b)
        print("ARENA READ OK", flush=True)
        break
    except Exception:
        pass
    time.sleep(0.05)
print("loop end", flush=True)
