#!/usr/bin/env python3
"""Watch lpcemu.log for 'regi: armed STG2', then dump live DRM/engine bytes
via /proc/pid/mem until the game dies. Run 327 stage-2 dispatch-path probe."""
import re, sys, time, struct, os

LOG = "/tmp/lpcemu.log"
OUT = "/tmp/d2_s2dump_327.bin"
HDR = "/tmp/d2_s2dump_327.txt"

# (label, start, end) static ranges in the DRM blob / engine page
RANGES = [
    ("stg2_chain",  0x1480d9800, 0x1480d9e00),   # 99a0 thunk + 9a05 stage2 + dispatch
    ("af394_wrap",  0x1480af300, 0x1480af900),   # af394 wrapper, DPN/PRETK/AFSTAT
    ("cafb_tramp",  0x1480caf300, 0x1480caf800), # raw-0x23 caller / trampoline
    ("pg_glogtail", None, None),                  # pg+0x200..0x300
    ("pg_tdt",      None, None),                  # pg+0x600..0x700
    ("pg_gate",     None, None),                  # pg+0xa00..0xb00
]

def find_game_pid():
    for l in open("/tmp/d2_h_327.out", errors="replace"):
        m = re.search(r"game pid (\d+)", l)
        if m:
            return int(m.group(1))
    return None

def engine_base(pid):
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            if "-" in line:
                lo = line.split("-")[0]
                if int(lo, 16) < 0x70000000:
                    # first r--p mapping = lpcemu.so base; engine page is fixed 0x70000000
                    pass
    return 0x70000000

def read_mem(pid, addr, n):
    with open(f"/proc/{pid}/mem", "rb", 0) as f:
        f.seek(addr)
        return f.read(n)

def main():
    pid = None
    armed = False
    # wait for arm
    while pid is None:
        pid = find_game_pid()
        if pid is None:
            time.sleep(0.5)
    print(f"game pid {pid}", flush=True)
    pg = 0x70000000
    samples = []
    armed_at = None
    while True:
        if os.path.isdir(f"/proc/{pid}"):
            try:
                # trigger: STG2 armed line
                if not armed:
                    with open(LOG, errors="replace") as f:
                        data = f.read()
                    if "armed STG2" in data:
                        armed = True
                        armed_at = time.time()
                        print("STG2 armed - dumping", flush=True)
                if armed:
                    s = {}
                    s["t"] = time.time()
                    for label, lo, hi in RANGES:
                        if lo is None:
                            continue
                        try:
                            s[label] = read_mem(pid, lo, hi - lo)
                        except Exception as e:
                            s[label] = b""
                    # engine page regions
                    for label, off, n in [("pg_glogtail", 0x200, 0x100),
                                          ("pg_tdt", 0x600, 0x100),
                                          ("pg_gate", 0xa00, 0x100)]:
                        try:
                            s[label] = read_mem(pid, pg + off, n)
                        except Exception:
                            s[label] = b""
                    # TDT_ORIG target
                    try:
                        tdt = struct.unpack_from("<Q", s["pg_tdt"], (0x6a0 - 0x600))[0]
                        s["tdt_orig_val"] = tdt
                        if 0x1000 < tdt < 0x800000000000:
                            s["tdt_orig_code"] = read_mem(pid, tdt, 0x400)
                    except Exception:
                        pass
                    samples.append(s)
            except Exception as e:
                print("read fail:", e, flush=True)
                break
        else:
            break
        time.sleep(0.25 if not armed else 0.05)
    # persist last sample + a few earlier
    keep = samples[-5:]
    with open(OUT, "wb") as f:
        f.write(struct.pack("<I", len(keep)))
        for s in keep:
            f.write(struct.pack("<dQ", s["t"], s.get("tdt_orig_val", 0)))
            for label, lo, hi in RANGES:
                if lo is None:
                    continue
                blob = s.get(label, b"")
                f.write(struct.pack("<II", len(blob), lo))
                f.write(blob)
            for label in ("pg_glogtail", "pg_tdt", "pg_gate", "tdt_orig_code"):
                blob = s.get(label, b"")
                f.write(struct.pack("<II", len(blob), 0))
                f.write(blob)
    with open(HDR, "w") as f:
        f.write(f"samples={len(samples)} kept={len(keep)}\n")
        for i, s in enumerate(keep):
            f.write(f"sample{i} t={s['t']:.3f} tdt_orig={s.get('tdt_orig_val',0):#x} "
                    f"code_len={len(s.get('tdt_orig_code', b''))}\n")
    print("done", len(samples), "samples", flush=True)

main()
