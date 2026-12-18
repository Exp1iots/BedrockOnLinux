# Dungeons II session 30 handoff — SSN NAME TABLE BUILDS (primary goal achieved), trampoline polarity bug fixed, console state machine RE'd + fail-gate patched; NEW BLOCKER: main-thread spin

Supersedes the session-29 lead ("driver-channel handshake") — that handshake
WORKS (see below). Background reading: `dungeons2-session29-handoff.md` (gate
machinery, driver channel) and `dungeons2-session23-handoff.md` (unit layer) —
superseded where this doc conflicts.

## Header
- Branch `fix/dungeons2-shipping-exe`, working tree CLEAN. All session-30 work
  committed as `d403fd6` ("dungeons2: console trampoline polarity fix,
  hook-thread fire, fail-gate patch") — `lpcemu.c` + `lpcemu.so` +
  `d2_retry_launch.sh` (launcher log now teed to stdout so it lands in the run
  .out file). Not pushed.
- Deployed artifact: repo `lpcemu.so` == GDK-Proton `files/lib/lpcemu.so`,
  md5 `41fb527ea34b3995c6fed3f74d3df4fc` (CHANGED from session 29's
  b85da4...).
- Build/deploy unchanged: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so
  lpcemu.c -ldl` (never pipe gcc to head; verify rc=0 + md5 change), copy to
  `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
  verify md5 both sides.

## Current state in one paragraph
THE PRIMARY GOAL OF THE DRIVER-CHANNEL CAMPAIGN IS DONE: the SSN name table
BUILDS. In runs 149-152, root `[0x14b319ad8]` = `0x7fffffae1020` → node
`{next=0x7fffffae15a0, count=0x103=259, "NtAcceptConnectP..."}` = the game's
syscall name table — was 0 forever through run 145. The fake-driver handshake
works (lpcemu log: "spawned fake lsass.exe"; the game accepts our emulated
channel replies). The rip=0 SIGSEGV storm is fully explained AND fixed: run
148's phantom storm was the console trampoline firing with INVERTED polarity
(details below), not a table-killer. The game now reaches dlseq 2186-2224
(deterministic per run) and FREEZES THERE in the console task's CRT-init
failure path; the fail-gate patch + state reset are deployed and verified
applied, but the main thread never re-enters the state machine — it spins
register-only in the protection's heap-executed code (the new blocker).
DIAG[123]=0 now means allocations take the PASS path (not shift-path) — the
session-28 "DIAG nonzero" success criterion is OBSOLETE.

## What session 30 achieved

### 1. Trampoline polarity bug found + fixed (decisive)
The console-trampoline blob's flag check was `cmp byte [flag],0; jne skip;
call` — INVERTED: the call ran when flag==0 (not armed). With a
kernelbase-origin caller (kernelbase DLL_PROCESS_ATTACH console-table init,
dispatches seq 1-5) it fired premature AllocConsole → fault → heal mangled it
→ run 148's phantom rip=0 storm + rip=-1 derail, fully explained. The blob's
displacements are CORRECT (verified: cmp@0xf26→0x6a8 TDT_NLO,
cmp@0xf2f→0x6b0 TDT_NHI, cmpb@0xf38→0xf80 flag, final jmp→0xf88 ORIG; an
earlier "all off by 2" decode was misaligned — do not trust it). Fix:
`jne`(0x75)→`je`(0x74) at blob offset 0x3f. Run 149 (game 1685646): game
survives, arm fires "gate-preinstall: console trampoline ARMED (state=1
dlseq=2224)", no storm.

### 2. Tree-builder runs (the driver-channel handshake works)
root [0x14b319ad8] nonzero from run 149 on. The game's tree-builder consumes
our emulated channel replies and builds the 259-name SSN table at
0x7fffffae1020. No further driver-channel work is needed for now.

### 3. Console task state machine fully RE'd (static, /tmp/d2_dump.bin, VA=rva+0x140000000)
- Entry `0x14807211c` (computed/indirect — no static callers; obfuscated).
  Flow: init checks → `mov 0x14b3187c8,%ecx` (the state var) →
  state==0: store 1 → `_initterm_e` (thunk 0x14807df7f → IAT 0x148227d68 →
  0x7bdfbdc0; table 0x14828c730..0x14828c758 = [0, 0x148072038, 0x1480720f0,
  0x14807d030, 0x1413211a0]) → `test eax,eax; je +0xa` (the JE at
  0x148072179) → on fail: `mov $0xff; ret` **WITHOUT resetting state →
  state stuck at 1**. On success: `_initterm` (thunk 0x14807df79; rcx=
  0x148228328 rdx=0x14828c688) → store 2 at 0x148072198.
- state==1 path: `mov $7; call 0x14807238c` = CRT fail-fast report
  (IsProcessorFeaturePresent(23), RtlCaptureContext, RtlLookupFunctionEntry,
  RtlVirtualUnwind, SetUnhandledExceptionFilter, UnhandledExceptionFilter
  with 0x40000015 STATUS_FATAL_APP_EXIT) — all user-mode in headless wine —
  then terminate thunks 0x14807ddff/0x14807dee3. The game survives anyway
  (its own SEH/heal swallows it).
- Initializers: init1 0x148072038 (passes; returns 0x1443cce10()=0), init2
  0x1480720f0 (always 0), init3 0x14807d030 (always 0), **init4 0x1413211a0 =
  THE FAILING ONE**: CRT conio/stdio init; calls api-ms-win-crt-conio!... via
  IAT 0x1482279c8 → the game's ucrtbase; runtime markers prove it ran
  ([0x14af76428]=1, [0x14af76430]=0x141325c70) and returned nonzero because
  NO CONSOLE exists.
- ucrtbase at 0x7bdd1000: **backing file DELETED — /proc/mem reads give EIO**
  (resident pages execute fine; paged-out pages would SIGBUS). Who deletes it
  is an open lead.

### 4. Deployed fixes (all in lpcemu.c, verified in runs 149-152)
- Blob polarity 0x75→0x74 (the decisive fix).
- Hook-thread stub-fire after arming: calls
  pe_export("ntdll.dll","NtDelayExecution")(0,&z) from the gate-preinstall
  thread → the trampoline fires on ntdll-origin. Guarded by TEB self-test
  (ARCH_GET_GS=0x1004, syscall 158; TEB self at gs+0x30 via /proc/self/mem
  pread, EFAULT-safe). **Result: lpcemu threads are TEB-less (gs=0) in this
  wine — fire correctly SKIPPED ("hook-thread fire skipped: rc=0 gs=0
  teb_ok=0").** Kept for future TEB'd threads.
- Fail-gate patch at arm time: qword read at 0x148072178, verify byte1==0x74
  (byte0 = `c0` of `test eax,eax`; run 151 learned the byte0-check was
  wrong), patch to 0xEB (je→jmp) via slot_write, then
  slot_write(0x14b3187c8, 0) state reset. Run 152 (game 1704552): "fail-gate
  patch @148072179 74->EB rv=0 back=ffb80aebc0" + "state var reset to 0
  rv=0" — APPLIED.

## The new blocker, precisely (run 152, game 1704552)
State=0 after reset, gate patched, but **dlseq frozen at 2186 — the main
thread NEVER re-enters the state machine**. Main thread (R, burning CPU):
register-only tight spin, stack FROZEN (0 changed qwords in 8KB over 5s at
0x7fff8ebac000-0x7fff8ebae000). Frozen frames (main stack
0x7fff8eb91000-0x7fff8ebb5000): deepest ld-linux (0x7941a39c4c3a,
0x7941a39ba9a0, 0x7941a39c893e), wine ntdll.so cluster (0x7941a38bf422 =
`test eax,eax` after read@plt — read() wrapper; 0x3db81/0x3dd0b near
wine_server_call; ntdll.so loaded at 0x7941a3882000), plus **return
addresses INTO [heap] 0x55557743c320/0x555577443660/0x555577443a10 = the
protection's heap-executed stubs**. All 4 threads: main (spin), hook thread
1704557 (pause), gate-preinstall 1704558 (5ms nanosleep), probe_alloc
1704682 (20ms). No lock holder; wineserver alive (1704568); wine tree
complete (services/plugplay/rpcss/conhost/lsass helper).
- fsync active: /dev/shm/wine-c6417b-fsync 64KB at 0x7941a3820000; 16-byte
  objects {0xdeadbeef0000000X|seq, 1}; 254 unsignaled. Signaling the last 5
  unsignaled objects via /proc/mem writes had NO effect — the spin is not
  (only) an fsync event wait. (Run 152 received 5 spurious signals — fresh
  runs start clean.)
- Game image backed by /dev/shm/bol-osrxyvfq (deleted) — the BoL loader's
  shm.

## Concrete next steps
1. **The main-thread spin** (the blocker): it never re-enters the state
   machine even with state=0 + gate patched. Leads, in order:
   a. Dump + RE the protection's heap-executed code at [heap]
      0x55557743c320/0x555577443660 (the frozen return addresses — the spin
      is in their anon/heap code). The game image is /dev/shm/bol-osrxyvfq
      (deleted) but the HEAP stubs live in anonymous memory — dump via
      /proc/pid/mem around those addresses and disassemble.
   b. Check whether the spin polls the engine page (0x70000000), the channel
      page (0x7fff00000000 — empty this run, the game never got that far),
      or /dev/shm/bol-osrxyvfq — snapshot-diff those regions across 2s to
      find a polled address; lpcemu could satisfy the poll.
   c. Consider whether the spin predates the arm and is a separate
      wine-internal wait (read() wrapper frame suggests a server-call read
      loop gone CPU-bound): compare dlseq at freeze vs. wineserver message
      traffic (wineserver logs via WINEDEBUG=+server in the .out).
2. When the main thread unblocks: state=0 + patched gate → create path
   re-runs → init4 fails again but gate bypassed → state=2 → dlseq climbs →
   armed trampoline fires try_early_console (needs a dispatch from a REAL
   wine thread — the game's own threads now flow again) → AllocConsole →
   "console: early kernel32!AllocConsole=%p -> 1" → CONOUT$/lsass/frame
   milestones.
3. Alternative console vehicle if the trampoline keeps starving: make lpcemu
   write the console handle the CRT's stdio init needs, or find why the
   CRT-init-time dispatches stopped (they flowed to dlseq 2186 then froze).
4. The ucrtbase EIO mystery: the game's ucrtbase backing file is deleted
   post-load (EIO on /proc/mem reads). Identify who deletes it (launcher
   cleanup? the protection?) — a paged-out ucrtbase page = SIGBUS.
5. TEB problem for the hook-thread fire: wine gives lpcemu's pthreads no
   TEB (gs=0). If a TEB-less thread can't fire the trampoline, options:
   get the fire from a thread created BY wine (NtCreateThreadEx — callable
   only from a TEB'd thread — chicken-egg), or rely on the game's own
   threads once the spin exits.

## Runbook (verified this session)
- Launch ONLY via two background procs: watcher
  `python3 -u /tmp/d2_gp_watch.py > /tmp/d2_watchNNN.log 2>&1` + the full env
  launcher line (D2_LETALONE=1, D2_NOSTATIC=1 MUST stay set — 0x90c3 magic
  passes the unpatched 0x97e7 check; the long D2_LPCH_ONLY list is
  protective; NO D2_NOCONSOLE):
  `D2_LPCEMU=1 D2_NOWATCH=1 D2_NOSTATIC=1 D2_LPCEMU_LOG=/tmp/lpcemu.log
  D2_VC=1 D2_FIX_TEB=1 D2_NOTERM=1 D2_ATTEMPTS=1 D2_WINEDEBUG=+seh,+server
  D2_NODIAG=1 D2_LPCH_ONLY=2,b,c,1f,22,2b,33,54,55,57,73,74,81,a0,2c,53
  D2_LETALONE=1 D2_ACCEPT_ANY=1 D2_IMM_CALL=1 D2_NONULLPATCH=1
  bash d2_retry_launch.sh /tmp/d2_runNNN > /tmp/d2_runNNN.out 2>&1`,
  cwd=repo root. Boot 60-90s; trust the game pid from /proc/*/exe readlink
  (wine-preloader + cmdline containing Shipping.exe), not the launcher.
- NEVER ptrace the game; /proc/pid/mem reads on a running game are safe and
  are the main instrument; WRITES via /proc/pid/mem with "wb",0 handle work
  (fsync objects, game globals, gate patch).
- Logs are GB-scale: record `stat -c %s /tmp/lpcemu.log` before each run,
  grep via `tail -c +OFFSET`, never cat.
- Cleanup with a /proc cmdline loop using [x] bracket patterns (*d2_gp_watc[h]*,
  *wine-preloade[r]*, *lsass.ex[e]*, *ping.ex[e]*, *conhost.ex[e]*,
  *services.ex[e]*, *wineboo[t]*, *explorer.ex[e]*, *rpcss.ex[e]*,
  *svchost.ex[e]*, *plugplay.ex[e]*, *winedevice.ex[e]*, *start.ex[e]*,
  *wineserve[r]*, *umu-ru[n]*, *umu-shi[m]*); NEVER a blanket pkill (it
  kills its own shell).
- Live-verification offsets (engine page 0x70000000): DLSEQ 0xbf8, DLRING
  0xc00 (8x32B {seq,tret,caller,ssn}), OKCNT 0x6c8, FWDCNT 0x730, BADSSN
  0x740, LASTSSN 0x6d8, WLO 0x6b8/WHI 0x6c0, ORIG 0x6a0, NLO 0x6a8/NHI
  0x6b0, TDT_CODE 0x500, TDT_CONS 0xf00, TDT_CONS_FLAG 0xf80, TDT_CONS_ORIG
  0xf88, TDT_DIAGCNT u32[2048] 0x1000, TDT_DIAGFAIL 0x3000, DIAGRCX 0x5000,
  DIAGRDX 0x9000, remap u16[0x800] 0xd000; V3: pg+0 = xchg r15,[rsp]; jmp
  +0x16 → SSN remap lookup → guard 0x480 → jmp [ORIG]; refusal 0x48 = mov
  eax,0xC000001C; ret. Game globals: gate_ptr [0x14ae76fe0], state
  [0x14b3187c8], root [0x14b319ad8], fastfail-clear flag [0x14b318da0],
  init4 counter [0x14af76428], init4 fnptr [0x14af76430].
- Run history: 145 = baseline (old .so, dlseq 2194, root=0, channel page
  written, CONOUT$ spin, rip=0 storm healed); 146/147 = premature
  AllocConsole deaths; 148 = polarity bug storm (game 1677622, five
  kernelbase dispatches seq 1-5, rip=-1 derail); 149 = polarity fixed, arm
  fires at dlseq=2224, root NONZERO (game 1685646); 150 = hook-fire added,
  TEB-less skip (game 1693386, arm at dlseq=2205); 151 = patch byte0 bug
  (game 1699869, arm at 2224, "byte not 0x74"); 152 = patch APPLIED (game
  1704552, arm at 2186, state reset, then main-thread spin discovered).
- Scratch disassembly inputs in /tmp: d2_eng_head.bin, d2_statereg.bin,
  d2_wait.bin, d2_waitfn.bin, d2_waitfn2.bin, d2_retry.bin, d2_helper.bin,
  d2_init1-4b.bin, d2_tail.bin; lpcemu.log offsets per run:
  /tmp/d2_lpcemu_offset_148.txt=1941593, _149=2528564, _150=2613148,
  _151=2613148+; run out files /tmp/d2_run149-152.out; watch logs
  /tmp/d2_watch149-152.log.
- Instruments that DON'T work: /proc/tid/syscall returns "running" for any
  TASK_RUNNING thread (even descheduled); perf locked (paranoid=4, no sudo);
  kstkeip always 0; stack DIFFS (frozen = register-only spin) and stack
  frame reconstruction DO work and were decisive.
