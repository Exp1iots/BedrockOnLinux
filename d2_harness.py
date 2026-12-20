#!/usr/bin/env python3
"""One-command run harness for the Dungeons II sessions (no ptrace).

Automates the session-33 runbook loop that was previously hand-driven:

  preflight   verify deployed lpcemu.so == repo lpcemu.so (md5), record the
              /tmp/lpcemu.log byte offset to /tmp/d2_lpcemu_offset_TAG.txt,
              warn about live wine trees.
  launch      start the watcher (repo d2_gp_watch.py) and the launcher
              (bash d2_retry_launch.sh) with the exact runbook env line.
  monitor     find the game pid (wine-preloader + Shipping.exe cmdline), poll
              the engine page + game globals until a terminal state:
              PARKED (STUCKPARK, parkrip != 0), DEAD, STALLED (dlseq+TAILN
              frozen for --freeze-stable s), or TIMEBOXED (--max-wait).
  snapshot    dump the engine page (0x70000000..+0x10000), maps, globals,
              arena/section analysis to /tmp/d2_snap_TAG_* and a summary to
              /tmp/d2_harness_TAG.{json,txt}; optional --memdiff region diffs
              and --stubsnap stack scan afterwards.
  end         DEFAULT: leave the (possibly frozen) game alive as a lab and
              print poke/kill instructions.  --kill runs the proven python
              /proc kill loop + /dev/shm cleanup + rescan.

  python3 d2_harness.py TAG [options]
  python3 d2_harness.py --cleanup-only          # kill everything d2 owns
  python3 d2_harness.py --preflight-only TAG    # verify, print plan, no launch

Hard rules honored: never ptrace the game; /proc/pid/mem reads only; kill
loop matches cmdline in python (a bash case loop matches its own cmdline and
SIGKILLs itself); logs are grep/tail-only, never cat.
"""
import argparse
import errno
import glob
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

REPO = os.path.dirname(os.path.abspath(__file__))
DEPLOYED_SO = os.path.expanduser(
    "~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/"
    "lpcemu.so")
NTDLL_SO = os.path.expanduser(
    "~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/"
    "wine/x86_64-unix/ntdll.so")
MINECRAFT_LOG = os.path.expanduser(
    "~/.local/share/bedrock-on-linux/logs/minecraft.log")

ENGINE = 0x70000000
ENGINE_LEN = 0x10000
IMAGE = 0x140000000

ENG_U64 = {
    "TAILENTRY": 0x1F8, "ORIG": 0x6A0, "NLO": 0x6A8, "NHI": 0x6B0,
    "WLO": 0x6B8, "WHI": 0x6C0, "OKCNT": 0x6C8, "FWDCNT": 0x730,
    "DLSEQ": 0xBF8, "TDT_CONS": 0xF00, "TDT_CONS_ORIG": 0xF88,
}
ENG_U32 = {
    "TAILDENY": 0x1DC, "TAILCNT": 0x1E0, "TAILN": 0x1E4,
    "LASTSSN": 0x6D8, "DENYCNT": 0x738, "BADSSN": 0x740,
    "SSNCNT": 0x8F0,
}
GAME_U64 = {
    "gate_ptr": 0xAE76FE0, "state_var": 0xB3187C8, "tree_root": 0xB319AD8,
    "fastfail_flag": 0xB318DA0, "init4_ctr": 0xAF76428,
    "init4_fn": 0xAF76430, "arena_g1": 0xB3128F0, "arena_g2": 0xB3128F8,
    "arena_res": 0xB312898, "arena_g4": 0xB312890,
    "ssn_miss_flag": 0xB319ACD,
}
RUNBOOK_ENV = {
    "D2_LPCEMU": "1", "D2_NOWATCH": "1", "D2_NOSTATIC": "1",
    "D2_LPCEMU_LOG": "/tmp/lpcemu.log", "D2_VC": "1", "D2_FIX_TEB": "1",
    "D2_NOTERM": "1", "D2_ATTEMPTS": "1", "D2_WINEDEBUG": "+seh,+server",
    "D2_NODIAG": "1",
    "D2_LPCH_ONLY": "2,b,c,1f,22,2b,33,54,55,57,73,74,81,a0,2c,53",
    "D2_LETALONE": "1", "D2_ACCEPT_ANY": "1", "D2_IMM_CALL": "1",
    "D2_NONULLPATCH": "1",
}
KILL_PATTERNS = [
    "shipping.exe", "gp_watch", "wineserver", "umu-run", "d2_retry_launch",
    "d2_combo", "start.exe", "services.exe", "plugplay", "winedevice",
    "explorer.exe", "rpcss", "svchost", "conhost", "lsass.exe", "ping.exe",
    "bedrock-on-linux play",
]


def log(msg):
    print("[%7.1fs] %s" % (time.time() - T0, msg), flush=True)


T0 = time.time()


def md5(path):
    h = hashlib.md5()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_stat(pid):
    try:
        st = open("/proc/%d/stat" % pid).read()
        parts = st.split(") ", 1)[1].split()
        return parts[0], int(parts[11])  # (state, utime)
    except (OSError, IndexError):
        return None, None


def alive(pid):
    s, _ = read_stat(pid)
    return s is not None and s != "Z"


def find_game():
    """Game pid = wine-preloader exe + Shipping.exe cmdline (runbook rule)."""
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            if "wine-preloader" not in os.readlink("/proc/%s/exe" % p):
                continue
            cmd = open("/proc/%s/cmdline" % p, "rb").read().decode(
                "latin1").lower()
            if "shipping.exe" in cmd:
                if alive(int(p)):
                    return int(p)
        except OSError:
            continue
    return None


def read_mem(pid, addr, n):
    with open("/proc/%d/mem" % pid, "rb", 0) as f:
        f.seek(addr)
        d = f.read(n)
    if len(d) != n:
        raise OSError("short read at %#x (%d/%d)" % (addr, len(d), n))
    return d


def u64(buf, off):
    return int.from_bytes(buf[off:off + 8], "little")


def u32(buf, off):
    return int.from_bytes(buf[off:off + 4], "little")


def preflight(tag, skip_md5=False):
    ok = True
    repo_so = os.path.join(REPO, "lpcemu.so")
    if not skip_md5:
        if not os.path.exists(repo_so) or not os.path.exists(DEPLOYED_SO):
            print("PREFLIGHT FAIL: missing %s or %s" % (repo_so, DEPLOYED_SO))
            return False
        a, b = md5(repo_so), md5(DEPLOYED_SO)
        if a != b:
            print("PREFLIGHT FAIL: lpcemu.so md5 mismatch repo=%s deployed=%s"
                  % (a, b))
            print("  rebuild+deploy: gcc -shared -fPIC -O2 -pthread -o "
                  "lpcemu.so lpcemu.c -ldl  (never pipe gcc into head)")
            print("  then copy to %s" % DEPLOYED_SO)
            ok = False
        else:
            print("preflight: lpcemu.so md5 match %s" % a)
    for f in ("d2_retry_launch.sh", "d2_gp_watch.py"):
        if not os.path.exists(os.path.join(REPO, f)):
            print("PREFLIGHT FAIL: %s missing from repo" % f)
            ok = False
    lpc = "/tmp/lpcemu.log"
    off = os.path.getsize(lpc) if os.path.exists(lpc) else 0
    with open("/tmp/d2_lpcemu_offset_%s.txt" % tag, "w") as f:
        f.write(str(off))
    print("preflight: lpcemu.log offset %d -> /tmp/d2_lpcemu_offset_%s.txt"
          % (off, tag))
    live = []
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        try:
            cmd = open("/proc/%s/cmdline" % p, "rb").read().decode(
                "latin1").lower()
            if "shipping.exe" in cmd or "wineserver" in cmd or \
                    "d2_retry_launch" in cmd or "d2_combo" in cmd:
                live.append((int(p), cmd[:80]))
        except OSError:
            continue
    if live:
        print("preflight: WARNING live d2/wine processes (run --cleanup-only "
              "or expect the launcher to kill them):")
        for pid, c in live:
            print("  %d %s" % (pid, c))
    return ok


def start_run(tag, winedebug, extra_env):
    watch_log = "/tmp/d2_watch%s.log" % tag
    run_out = "/tmp/d2_run%s.out" % tag
    wenv = dict(os.environ)
    wenv["D2_WRUN"] = tag
    wf = open(watch_log, "w")
    watcher = subprocess.Popen(
        [sys.executable, "-u", os.path.join(REPO, "d2_gp_watch.py")],
        env=wenv, stdout=wf, stderr=subprocess.STDOUT, cwd=REPO)
    lenv = dict(os.environ)
    lenv.update(RUNBOOK_ENV)
    lenv["D2_WINEDEBUG"] = winedebug
    for kv in extra_env or []:
        k, _, v = kv.partition("=")
        lenv[k] = v
    lf = open(run_out, "w")
    launcher = subprocess.Popen(
        ["bash", os.path.join(REPO, "d2_retry_launch.sh"), "/tmp/d2_run" + tag],
        env=lenv, stdout=lf, stderr=subprocess.STDOUT, cwd=REPO)
    log("launched watcher pid=%d -> %s" % (watcher.pid, watch_log))
    log("launched launcher pid=%d -> %s" % (launcher.pid, run_out))
    return watcher, launcher, watch_log, run_out


def sample(pid, eng):
    """All counters as a dict; raises OSError if the game is gone."""
    s = {}
    for name, off in ENG_U64.items():
        s[name] = u64(eng, off)
    for name, off in ENG_U32.items():
        s[name] = u32(eng, off)
    park = [u64(eng, 0x200 + 8 * i) for i in range(7)]
    s["PARKRIP"], s["PARKREG"] = park[0], park
    flag = read_mem(pid, IMAGE + 0xB319ACC, 1)
    s["gate_flag"] = flag[0]
    for name, rva in GAME_U64.items():
        s[name] = u64(read_mem(pid, IMAGE + rva, 8), 0)
    return s


def monitor(pid, freeze_stable, max_wait):
    """Returns (reason, samples).  Dark-mode tolerant like the watcher."""
    samples = []
    last_key = None
    stable_since = None
    dark = False
    while True:
        t = time.time() - T0
        st, utime = read_stat(pid)
        if st is None or st == "Z":
            return "DEAD", samples
        try:
            eng = read_mem(pid, ENGINE, ENGINE_LEN)
            s = sample(pid, eng)
            s["t"], s["state"], s["utime"], s["dark"] = t, st, utime, False
            dark = False
        except PermissionError:
            s = {"t": t, "state": st, "utime": utime, "dark": True}
            if not dark:
                log("dark (dumpable flip?) -- stat-only until it clears")
                dark = True
            samples.append(s)
            time.sleep(1.0)
            continue
        except OSError as e:
            # EIO: engine page not mapped yet (gate page appears seconds
            # into boot -- run 167 false-DEAD here).  Stat-only until it
            # maps.  Anything else (ESRCH etc.) is a real death.
            if e.errno == errno.EIO:
                s = {"t": t, "state": st, "utime": utime, "dark": True,
                     "eio": True}
                if not dark:
                    log("engine page unmapped (EIO) -- stat-only until "
                        "gate page appears")
                    dark = True
                samples.append(s)
                time.sleep(1.0)
                continue
            return "DEAD", samples
        samples.append(s)
        if s["PARKRIP"]:
            log("PARKED: parkrip=%#x addr=%#x rax=%#x rsp=%#x"
                % (s["PARKRIP"], s["PARKREG"][1], s["PARKREG"][2],
                   s["PARKREG"][6]))
            return "PARKED", samples
        key = (s["DLSEQ"], s["TAILN"])
        if key == last_key:
            if stable_since is None:
                stable_since = t
            elif t - stable_since >= freeze_stable:
                return "STALLED", samples
        else:
            stable_since = None
            last_key = key
        if s["t"] % 10 < 1.1:
            log("dlseq=%d tailn=%d taildeny=%d ok=%d fwd=%d deny=%d "
                "ssn=%d missflag=%d "
                "state=%s utime=%d gate=%#x root=%#x"
                % (s["DLSEQ"], s["TAILN"], s["TAILDENY"], s["OKCNT"],
                   s["FWDCNT"], s["DENYCNT"], s.get("SSNCNT", -1),
                   s.get("ssn_miss_flag", -1) & 0xFF, s["state"],
                   s["utime"], s["gate_ptr"], s["tree_root"]))
        if t > max_wait:
            return "TIMEBOXED", samples
        time.sleep(1.0)


def analyze_maps(pid):
    """(text, >4MB anon reservations, exec anon/shm regions)."""
    text = open("/proc/%d/maps" % pid).read()
    big, execs = [], []
    for ln in text.splitlines():
        rng, perms = ln.split(" ", 2)[0], ln.split(" ", 2)[1]
        path = ln.split(None, 5)[5].strip() if len(ln.split(None, 5)) > 5 \
            else ""
        s, e = [int(x, 16) for x in rng.split("-")]
        if "x" in perms and (path == "" or path == "[heap]" or
                             path.startswith("/dev/shm/")):
            execs.append((s, e, path))
        if path == "" and (e - s) > 4 << 20:
            big.append((s, e, e - s))
    return text, big, execs


def snapshot(tag, pid, reason, samples, watcher):
    art = {}
    try:
        eng = read_mem(pid, ENGINE, ENGINE_LEN)
        p = "/tmp/d2_snap_%s_engine.bin" % tag
        open(p, "wb").write(eng)
        art["engine_page"] = p
    except OSError as e:
        log("engine page dump failed: %s" % e)
    try:
        maps, big, execs = analyze_maps(pid)
        p = "/tmp/d2_snap_%s_maps.txt" % tag
        open(p, "w").write(maps)
        art["maps"] = p
    except OSError as e:
        big, execs = [], []
        log("maps read failed: %s" % e)
    js = {"tag": tag, "pid": pid, "reason": reason, "t": time.time(),
          "samples": samples, "artifacts": art,
          "anon_gt4MB": [{"start": hex(s), "end": hex(e), "size": n}
                         for (s, e, n) in big],
          "exec_anon": [{"start": hex(s), "end": hex(e), "path": p}
                        for (s, e, p) in execs]}
    final = samples[-1] if samples else {}
    lines = ["harness %s: pid=%d reason=%s" % (tag, pid, reason)]
    if final:
        lines.append("final: dlseq=%d tailn=%d ok=%d fwd=%d deny=%d "
                     "gate=%#x root=%#x state=%#x" % (
                         final.get("DLSEQ", -1), final.get("TAILN", -1),
                         final.get("OKCNT", -1), final.get("FWDCNT", -1),
                         final.get("DENYCNT", -1), final.get("gate_ptr", 0),
                         final.get("tree_root", 0),
                         final.get("state_var", 0)))
        if final.get("PARKRIP"):
            pr = final["PARKREG"]
            lines.append("PARKREG rip=%#x addr=%#x rax=%#x rbx=%#x rcx=%#x "
                         "rdx=%#x rsp=%#x" % (pr[0], pr[1], pr[2], pr[3],
                                              pr[4], pr[5], pr[6]))
        arena = final.get("arena_res") or final.get("arena_g1")
        if arena:
            lines.append("arena: res=%#x g1=%#x g2=%#x  "
                         "view candidate (arena+0xfc8)=%#x" % (
                             final.get("arena_res", 0),
                             final.get("arena_g1", 0),
                             final.get("arena_g2", 0), arena + 0xFC8))
    if big:
        lines.append("anon reservations >4MB:")
        for (s, e, n) in big:
            lines.append("  %#x-%#x (%dMB)" % (s, e, n >> 20))
    else:
        lines.append("no >4MB anon reservation in maps (the session-33 "
                     "healthy-allocator absence signature)")
    if execs:
        lines.append("exec anon/[heap]/shm regions (heap stubs live here):")
        for (s, e, p) in execs:
            lines.append("  %#x-%#x %s" % (s, e, p or "(anon)"))
    txt = "\n".join(lines) + "\n"
    open("/tmp/d2_harness_%s.txt" % tag, "w").write(txt)
    if os.path.exists(MINECRAFT_LOG) and \
            os.path.getsize(MINECRAFT_LOG) < 200 << 20:
        subprocess.call(["cp", MINECRAFT_LOG, "/tmp/d2_server_%s.log" % tag])
        art["server_log_copy"] = "/tmp/d2_server_%s.log" % tag
    json.dump(js, open("/tmp/d2_harness_%s.json" % tag, "w"), indent=1,
              default=str)
    print(txt, flush=True)
    return art


def run_memdiff(pid, specs, iters, interval):
    sys.path.insert(0, REPO)
    import d2_memdiff
    try:
        parsed = [d2_memdiff.parse_spec(s) for s in specs]
        base = [d2_memdiff.read_mem(pid, a, n) for (a, n, _) in parsed]
    except OSError as e:
        print("memdiff: cannot read: %s" % e)
        return
    total = 0
    for i in range(iters):
        time.sleep(interval)
        try:
            ch = d2_memdiff.diff_once(pid, list(parsed), base, parsed)
        except OSError:
            print("memdiff: gone at iter %d" % i)
            return
        total += len(ch)
        hot = {}
        for (a, o, v, lab) in ch:
            hot[lab] = hot.get(lab, 0) + 1
        print("memdiff[%d]: %d change(s) %s" % (i, len(ch), sorted(
            hot.items())))
        for (a, o, v, lab) in ch[:20]:
            print("  %s %#x: %#x -> %#x" % (lab, a, o, v))
    print("memdiff total: %d" % total)


def ancestors_of(pid):
    out = set()
    while pid and pid > 1:
        out.add(pid)
        try:
            st = open("/proc/%d/stat" % pid).read()
            pid = int(st.rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
    return out


def cleanup():
    me = os.getpid()
    keep = ancestors_of(me) | {me}
    killed = []
    for _ in range(3):
        victims = []
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            pid = int(p)
            if pid in keep:
                continue
            try:
                exe = os.readlink("/proc/%s/exe" % p)
                cmd = open("/proc/%s/cmdline" % p, "rb").read().decode(
                    "latin1").lower()
            except OSError:
                continue
            base = os.path.basename(exe)
            if base.startswith("wine") or \
                    any(pat in cmd for pat in KILL_PATTERNS):
                victims.append(pid)
        for pid in victims:
            try:
                os.kill(pid, signal.SIGKILL)
                killed.append(pid)
            except OSError:
                pass
        time.sleep(1.0)
        if not victims:
            break
    for pat in ("/dev/shm/wine-*-fsync", "/dev/shm/wine-*-esync",
                "/dev/shm/bol-*"):
        for f in glob.glob(pat):
            try:
                os.unlink(f)
            except OSError:
                pass
    left = []
    for p in os.listdir("/proc"):
        if not p.isdigit():
            continue
        pid = int(p)
        if pid in keep:
            continue
        try:
            cmd = open("/proc/%s/cmdline" % p, "rb").read().decode(
                "latin1").lower()
            if any(pat in cmd for pat in KILL_PATTERNS):
                left.append(pid)
        except OSError:
            continue
    print("cleanup: killed %d process(es) this pass: %s"
          % (len(killed), killed))
    print("cleanup: %d d2-pattern process(es) remain %s"
          % (len(left), left))
    print("cleanup: /dev/shm wine-*/bol-* removed; minecraft.log left in "
          "place (next launch truncates it)")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("tag", nargs="?", default=None)
    ap.add_argument("--preflight-only", action="store_true")
    ap.add_argument("--cleanup-only", action="store_true")
    ap.add_argument("--kill", action="store_true",
                    help="kill the game+tree after the snapshot")
    ap.add_argument("--skip-preflight", action="store_true")
    ap.add_argument("--freeze-stable", type=float, default=15.0)
    ap.add_argument("--max-wait", type=float, default=300.0)
    ap.add_argument("--boot-timeout", type=float, default=180.0)
    ap.add_argument("--winedebug", default="+seh,+server")
    ap.add_argument("--env", action="append", default=[],
                    help="extra K=V for the launcher (repeatable)")
    ap.add_argument("--memdiff", action="append", default=[],
                    help="ADDR:LEN[:LABEL] region to diff post-snapshot "
                         "(repeatable)")
    ap.add_argument("--md-iters", type=int, default=3)
    ap.add_argument("--md-interval", type=float, default=1.0)
    a = ap.parse_args()

    if a.cleanup_only:
        cleanup()
        return 0
    if not a.tag:
        ap.print_usage(sys.stderr)
        return 1
    tag = a.tag
    if not a.skip_preflight and not preflight(tag):
        return 1
    if a.preflight_only:
        print("plan: watcher -> /tmp/d2_watch%s.log ; launcher -> "
              "/tmp/d2_run%s.out" % (tag, tag))
        return 0

    watcher, launcher, watch_log, run_out = start_run(
        tag, a.winedebug, a.env)
    pid = None
    dl = time.time() + a.boot_timeout
    while time.time() < dl:
        pid = find_game()
        if pid:
            break
        if launcher.poll() is not None and not alive(launcher.pid):
            log("launcher exited before game appeared")
            break
        if not alive(watcher.pid):
            log("watcher died early -- see %s" % watch_log)
            break
        time.sleep(1.0)
    if not pid:
        log("NO GAME PID within %.0fs; tail of %s:" % (a.boot_timeout,
                                                       run_out))
        try:
            tail = open(run_out).read().splitlines()[-15:]
            print("\n".join(tail))
        except OSError:
            pass
        cleanup()  # nothing to leave behind; clean the partial tree
        return 2
    log("game pid %d -- monitoring (freeze_stable=%.0fs max_wait=%.0fs)"
        % (pid, a.freeze_stable, a.max_wait))
    reason = "MONITOR-ERROR"
    try:
        reason, samples = monitor(pid, a.freeze_stable, a.max_wait)
    except KeyboardInterrupt:
        reason, samples = "INTERRUPTED", []
    art = snapshot(tag, pid, reason, samples, watcher)
    if a.memdiff:
        log("memdiff on %d region(s) x%d" % (len(a.memdiff), a.md_iters))
        run_memdiff(pid, a.memdiff, a.md_iters, a.md_interval)
    if a.kill:
        cleanup()
        return 0
    print("\nLEAVE-ALIVE: game pid %d (%s) kept as a lab; watcher pid %d "
          "still logging to %s" % (pid, reason, watcher.pid, watch_log))
    print("  poke:  python3 - <<'EOF'  (see handoff for slot_write pattern)")
    print("  diff:  python3 d2_memdiff.py %d 0x70000000:0x10000:engine "
          "--iters 5" % pid)
    print("  stubs: python3 d2_stubsnap.py %d scan-stack "
          "0x7fff8ebac000:0x8000" % pid)
    print("  kill:  python3 d2_harness.py --cleanup-only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
