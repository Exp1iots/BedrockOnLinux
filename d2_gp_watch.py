import time, re, subprocess, os, struct, sys

# Run 85 watcher: dark-mode aware.  On EACCES (dumpable flip) it stays on
# the pid, polls /proc/pid/stat (state+utime stay readable), logs the
# exact flip->death gap, and retries mem every 3s in case dumpable comes
# back.  Death is logged with the elapsed time since the flip.

T0 = time.time()
MON0 = time.monotonic()  # boot-relative; matches lpcemu.log [+...ms] stamps


def log(msg):
    t = time.time() - T0
    bootms = time.monotonic() * 1000.0
    print(f'[{t:7.1f}s][boot+{bootms:.0f}ms] {msg}', flush=True)


RUN = os.environ.get('D2_WRUN', '85')
print(f'[  0.0s] watcher up (run {RUN}), searching for game pid',
      flush=True)

pid = None
patched = False
last_cell = None
last_sc_n = None
last_flag = None
last_beat = 0.0
thunk_dumped = False
dark = False
dark_since = 0.0
last_stat = None
dark_probe = 0.0


def alive_pid(p_):
    try:
        st = open(f'/proc/{p_}/stat').read()
        return st.split(') ', 1)[1].split()[0] != 'Z'
    except Exception:
        return False


def find_game():
    # Runbook rule (matches d2_harness.find_game): wine-preloader exe +
    # Shipping.exe cmdline.  The old comm/mmaps rule silently never
    # matched in run 167 (0-byte log, no diagnostics).
    try:
        for p in os.listdir('/proc'):
            if not p.isdigit():
                continue
            try:
                if 'wine-preloader' not in os.readlink(f'/proc/{p}/exe'):
                    continue
                cmd = open(f'/proc/{p}/cmdline', 'rb').read().decode(
                    'latin1').lower()
                if 'shipping.exe' in cmd and alive_pid(int(p)):
                    return int(p)
            except OSError:
                continue
    except Exception:
        pass
    try:
        p = subprocess.run(['grep', '-a', 'peb found', '/tmp/lpcemu.log'],
                           capture_output=True, text=True, timeout=5).stdout
        pids = re.findall(r'\[(\d+)\][^]]*\] peb found', p)
        for p_ in reversed(pids):
            if os.path.exists(f'/proc/{p_}/stat') and alive_pid(p_):
                return int(p_)
    except Exception:
        pass
    return None


def rd(addr, n):
    with open(f'/proc/{pid}/mem', 'rb', 0) as f:
        f.seek(addr)
        d = f.read(n)
    if len(d) != n:
        raise OSError('short read')
    return d


def wr(addr, data):
    with open(f'/proc/{pid}/mem', 'wb', 0) as f:
        f.seek(addr)
        f.write(data)


def ntdll_base():
    try:
        with open(f'/proc/{pid}/maps') as f:
            for line in f:
                if line.rstrip().endswith('/ntdll.dll'):
                    return int(line.split('-')[0], 16)
    except Exception:
        pass
    return None


def export_rva(name_want):
    base = ntdll_base()
    if not base:
        return None, None
    e_lfanew = struct.unpack('<I', rd(base + 0x3c, 4))[0]
    opt = base + e_lfanew + 0x18
    magic = struct.unpack('<H', rd(opt, 2))[0]
    ddoff = 0x70 if magic == 0x20b else 0x60
    exp_rva, exp_size = struct.unpack('<II', rd(opt + ddoff, 8))
    if not exp_rva:
        return base, None
    exp = base + exp_rva
    nnames = struct.unpack('<I', rd(exp + 0x18, 4))[0]
    names_rva = struct.unpack('<I', rd(exp + 0x20, 4))[0]
    funcs_rva = struct.unpack('<I', rd(exp + 0x1c, 4))[0]
    ords_rva = struct.unpack('<I', rd(exp + 0x24, 4))[0]
    lo, hi = 0, nnames - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        nrva = struct.unpack('<I', rd(base + names_rva + mid * 4, 4))[0]
        raw = rd(base + nrva, 96)
        nm = raw.split(b'\0', 1)[0].decode('latin1')
        if nm == name_want:
            ordn = struct.unpack('<H', rd(base + ords_rva + mid * 2, 2))[0]
            frva = struct.unpack('<I', rd(base + funcs_rva + ordn * 4, 4))[0]
            return base, frva
        if nm < name_want:
            lo = mid + 1
        else:
            hi = mid - 1
    return base, None


def read_stat():
    st = open(f'/proc/{pid}/stat').read()
    parts = st.split(') ', 1)[1].split()
    return parts[0], int(parts[11])   # (state, utime)


def seccomp_state():
    """(mode, nfilters) from /proc/pid/status; mode 2 = filter, 0 = off."""
    for ln in open(f'/proc/{pid}/status'):
        if ln.startswith('Seccomp:'):
            mode = ln.split()[1].strip()
        elif ln.startswith('Seccomp_filters:'):
            return mode, int(ln.split()[1].strip())
    return '?', -1


def enter_dark(err):
    global dark, dark_since, last_stat
    if not dark:
        dark = True
        dark_since = time.time()
        try:
            last_stat = read_stat()
        except Exception:
            last_stat = None
        log(f'DARK: {type(err).__name__}: {err} -- dumpable flip? '
            f'stat still readable: {last_stat}')


def leave_dark():
    global dark, last_stat
    if dark:
        log(f'LIT: mem readable again (dark for {time.time()-dark_since:.1f}s)')
        dark = False
        last_stat = None


while True:
    try:
        if pid is None:
            pid = find_game()
            if pid:
                log(f'watching {pid}')
                try:
                    log(f'seccomp at find: mode,nfilt={seccomp_state()}')
                except Exception as e:
                    log(f'seccomp read fail: {type(e).__name__}')
            time.sleep(0.4)
            continue

        # dark mode: stat-only heartbeat + periodic mem retry
        if dark:
            try:
                state, utime = read_stat()
                if time.time() - last_beat > 2.0:
                    log(f'darkbeat state={state} utime={utime} '
                        f'(dark {time.time()-dark_since:.1f}s)')
                    last_beat = time.time()
                if state == 'Z':
                    log(f'DEAD: zombie after dark for '
                        f'{time.time()-dark_since:.1f}s')
                    pid = None
                    time.sleep(0.5)
                    continue
            except Exception as e:
                log(f'DEAD: stat gone after dark for '
                    f'{time.time()-dark_since:.1f}s ({type(e).__name__})')
                pid = None
                time.sleep(0.5)
                continue
            if time.time() - dark_probe > 3.0:
                dark_probe = time.time()
                try:
                    rd(0x14AE76FE0, 8)
                    leave_dark()
                except PermissionError:
                    pass
                except Exception:
                    pass
            time.sleep(0.2)
            continue

        # 1. nopbreak (only in lit mode) — D2_NONOPBREAK disables: the
        # 5-byte write into the game's ntdll is almost certainly what the
        # protection's integrity check catches ~1.5s later (runs 85-87:
        # find -> nopbreak write -> death; run 78, pre-nopbreak,
        # survived 125s+)
        if not patched and not os.environ.get('D2_NONOPBREAK'):
            site = None
            nb = ntdll_base()
            if nb:
                cand = nb + 0x10ddf
                try:
                    if rd(cand, 5) == b'\xe8\x0c\x00\x00\x00':
                        site = cand
                        log(f'nopbreak: static site {cand:#x} matches')
                except Exception:
                    pass
            if site is None:
                base, rva = export_rva('DbgUiRemoteBreakin')
                if base and rva:
                    va = base + rva
                    code = rd(va, 96)
                    log(f'nopbreak: DbgUiRemoteBreakin at {va:#x}: '
                        f'{code[:48].hex()}')
                    # je +5 followed by 5 nops means wine already NOPed the
                    # DbgBreakPoint call — nothing to patch
                    if b'\x74\x05\x90\x90\x90\x90\x90' in code[:40]:
                        log('nopbreak: breakin already has nops after '
                            'je (no int3 gadget) -- skipping')
                        patched = True
                    else:
                        for k in range(64):
                            if code[k] == 0xe8:
                                site = va + k
                                break
            if site is not None:
                try:
                    cur = rd(site, 5)
                    wr(site, b'\x90' * 5)
                    back = rd(site, 5)
                    patched = (back == b'\x90' * 5)
                    log(f'nopbreak: site={site:#x} was={cur.hex()} '
                        f'wrote={patched}')
                except Exception as e:
                    log(f'nopbreak: write failed {type(e).__name__}')
            elif nb:
                log('nopbreak: no site found (static miss, export miss)')
                patched = True

        # 2. gate state (lit mode only)
        try:
            cell = struct.unpack('<Q', rd(0x14AE76FE0, 8))[0]
            flag = rd(0x14B319ACC, 1)[0]
        except PermissionError as e:
            enter_dark(e)
            continue
        ok = fwd = last = deny = diagcf = -1
        try:
            ok, fwd = struct.unpack('<QQ', rd(0x700006C8, 16))
            last = struct.unpack('<I', rd(0x700006D8, 4))[0]
            deny = struct.unpack('<I', rd(0x70000738, 4))[0]
            diagcf = struct.unpack('<I', rd(0x70001000 + 0xcf * 4, 4))[0]
        except Exception:
            pass
        state, utime = read_stat()
        try:
            nthr = len(os.listdir(f'/proc/{pid}/task'))
        except Exception:
            nthr = -1

        if cell != last_cell or flag != last_flag:
            log(f'TRANSITION cell={cell:#x} flag={flag:#x} ok={ok} fwd={fwd} '
                f'deny={deny} dcf={diagcf} last={last:#x} state={state} '
                f'utime={utime} thr={nthr}')
            last_cell, last_flag = cell, flag

        # seccomp filter-count change = a second filter was installed
        try:
            sc_mode, sc_n = seccomp_state()
            if sc_n != last_sc_n:
                log(f'SECCOMP CHANGE: mode={sc_mode} nfilt={sc_n} '
                    f'(was {last_sc_n}) utime={utime}')
                last_sc_n = sc_n
        except Exception:
            pass

        if not thunk_dumped and (ok > 0 or time.time() - T0 > 25):
            try:
                code = rd(0x70000500, 0xe5)
                open(f'/tmp/d2_thunk_live{RUN}.bin', 'wb').write(code)
                rcx = struct.unpack('<Q', rd(0x70002000 + 0xcf * 8, 8))[0]
                rdx = struct.unpack('<Q', rd(0x70003000 + 0xcf * 8, 8))[0]
                orig = struct.unpack('<Q', rd(0x700006a0, 8))[0]
                log(f'THUNKDUMP len={len(code)} orig={orig:#x} '
                    f'diagrcx_cf={rcx:#x} diagrdx_cf={rdx:#x}')
                thunk_dumped = True
            except Exception as e:
                log(f'thunkdump fail: {type(e).__name__}')

        if time.time() - last_beat > 10.0:
            log(f'beat cell={cell:#x} flag={flag:#x} ok={ok} fwd={fwd} '
                f'deny={deny} dcf={diagcf} last={last:#x} state={state} '
                f'utime={utime} thr={nthr}')
            last_beat = time.time()
    except PermissionError as e:
        enter_dark(e)
        continue
    except Exception as e:
        log(f'gone: {type(e).__name__}: {e}')
        pid = None
        time.sleep(0.5)
        continue
    time.sleep(0.5)
