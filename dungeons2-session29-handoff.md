# Dungeons II session 29 handoff — heal storm fixed, game stable 180s+ with the 657x400 window, NEW ROOT LEAD: driver-channel handshake

Supersedes the session-28 state (which lived only in the conversation/compaction,
never a repo doc). Background reading: `dungeons2-session23-handoff.md` (unit
layer, fail-path module) and `dungeons2-session22-handoff.md` (derailment chain,
syscall architecture) — superseded where this doc conflicts.

## Header
- Branch `fix/dungeons2-shipping-exe`, working tree CLEAN. All session 24-29
  work committed as `008b2fe` ("dungeons2: sessions 24-29 - true SSN remap, GP
  NOPs, V3+0 park fix, rip=0 heal walk"), includes `lpcemu.c` + `lpcemu.so` +
  handoff-doc updates. Not pushed.
- Commit discipline (changed in session 29): the old "do not commit/push
  without asking" rule was REMOVED by the user from all handoff docs. Commit as
  work completes; official upstream is fully merged (verified session 29,
  `merge-base --is-ancestor upstream/main HEAD` holds); push when syncing.
- Deployed artifact: repo `lpcemu.so` == GDK-Proton `files/lib/lpcemu.so`,
  md5 `b85da46554743e5dc0ffaf20fcbfae2a`.
- Build/deploy: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`,
  copy to `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
  verify md5 both sides.

## Current state in one paragraph
The game runs. With the run-141 build it survives 180s+ with the main thread
state=R, and `wmctrl` on DISPLAY=:0 shows the real 657x400 window at (14,72)
(screenshot `/tmp/d2_win141.png`: black + scrollbar — the game has not drawn
anything because it is stuck waiting on its anti-cheat "driver" handshake).
The whole gate machinery is built, deployed and verified correct by live
disassembly: the true SSN remap table (alphabetical index -> live wine SSN,
canary NtAllocateVirtualMemory idx 123 -> 0x18 exact every run), the builder's
gate_ptr stores NOPed, gate_ptr pre-aimed at V3+0 so the unit tails' park
protocol (`xchg [rsp],r15`) is honored on both ok and error paths. The
rip=0 derailment's SIGSEGV storm is fixed: segv forwards dropped from 7.4M
(run 139, death at 130s) to 740 total over 180s (run 141). What still does not
work: the SSN tree is never built (root [0x14b319ad8]=0), so every unit call
refuses cleanly with garbage eax (BADSSN=41, BRET=0x7ba1a08d00 = a return INTO
the game's heap-resident stubs), OKCNT=FAILCNT=DIAG=0 — the units never
dispatch a single syscall. The game is NOT frozen; it is spinning.

## The blocker, precisely
**The game blocks on the driver-channel handshake before ever running the
tree-builder.** Evidence: our lpcemu maps the driver channel zero-filled
(`0x7fff00000000-0x6000` + `0x7fff00003000-0x2000`, hook_all). In run 141 the
game wrote four qwords there and then never touched it again (static over 4s
while the main thread burned CPU):
- `0x7fff00000000: 0x0000000000007400`
- `0x7fff00000008: 0x0000000000007800`
- `0x7fff00000010: 0x0000000000002c01`
- `0x7fff00000018: 0x0000300100000000`

Hypothesis (ranked): (1) the game announces its gate-struct offsets
(0x7400/0x7800) and versions (0x2c01/0x3001) to the "driver" and spins until
the driver replies; the tree-builder (0x1480adeec) never runs its alloc
(DIAG[123]=0), so the game is stuck BEFORE gate init. (2) The handshake reply
is what fills the special table [0x14b319ae0..] (also 0) that the builder
needs for its own allocations. Ruled out this session: the remap table
corrupting wine traffic (DIAG all zero — the remap path never fired), the
V3/guard/error paths (verified correct byte-by-byte in live memory; an earlier
"pg+0x2a0 = 0" scare was a mislabeled dump — the guard forwards via pg+0x6a0
= ORIG), and our wrap_NtCreateFile/hook_orig_by_ssn (returns the saved real
impl; no recursion).
- The rip=0 fault (every run, ~100ms in): a wine NtCreateFile dispatch whose
  unix-dispatcher stack save area is ZEROED -> context restore jumps to 0.
  Registers every run: R10=8 R11=0x11b RDI=0x200000 RSI=0x10300000000
  RBP=0x1000 RBX=0x412010 R13=0x80 RCX=0x6fffffc820a0 (kernelbase rw),
  RSP=0x7ffffe0ffab0, [rsp]=0; "Dungeons" UTF-16 at rsp-1024,
  "rotorx-nu/res/1" path at rsp-432, our channel-page address 0x7fff00000000
  on the stack at +96. DHEALW heals it without a storm now, but the healed
  thread still walks divergently (DHEALW #0 lands on the PE-stub return
  0x6ffffff3eb84, then rets through SSN-shaped stack slots 0x33/283/0x2b).
  The process survives; root-causing this is second priority to the handshake.

## Concrete next steps
1. **Find the channel-page reader loop.** Disassemble the game's references to
   0x7fff00000000 (search `/tmp/d2_dump.bin`, VA = rva + 0x140000000, for the
   immediate / rip-relative refs) and identify what reply bytes the spin waits
   for. Decision rule: if the spin's loop code reads a fixed offset (e.g.
   +0x20..) and branches on zero, the reply region is that offset.
2. **Emulate the driver reply in lpcemu** (populate the reply region at
   mapping time, or hook the polling read). Decision rule: if DLSEQ starts
   rising past ~2200 and DIAG[123] becomes nonzero, the handshake unblocked
   the tree-builder — root [0x14b319ad8] should go nonzero shortly after.
3. **If the handshake lead dies**: RE the tree-builder's caller chain (init
   0x1480ae3ce derails before the alloc stores at 0x1480ae466; builder
   0x1480adeec-0x1480ae6a8) and check whether the builder is simply never
   scheduled because the handshake spin holds the init thread.
4. **Only then**: session-22 #3 (REPLAY suppression) and #5 (screenshot the
   window — code path exists, `/tmp/d2_win141.png` is the tool chain), then
   CONOUT$/AllocConsole, lsass.exe helper handshake, iterate to a game frame.

Dead ends (one line each, do not retry): identity remap (wrong syscalls on
every unit call — superseded by build_remap_table); d2_combo IMM_CALL patching
under D2_LETALONE (skipped by design; D2_NOSTATIC must stay =1 because the
0x90c3 magic passes the UNPATCHED 0x97e7 check — one code comment claims the
reverse, fix it on sight); healing rip=0 by first-match stack scan (lands in
the dispatcher's saved callee-entry data slot and diverges); mem_peek returns
1 on SUCCESS (two bugs came from inverting it).

## Runbook
- Launch ONLY via background procs (two `tools.process.start` calls):
  1. watcher: `python3 -u /tmp/d2_gp_watch.py > /tmp/d2_watchNNN.log 2>&1`
  2. launcher, cwd = repo root:
     `D2_LPCEMU=1 D2_NOCONSOLE=1 D2_NOWATCH=1 D2_NOSTATIC=1 D2_LPCEMU_LOG=/tmp/lpcemu.log D2_VC=1 D2_FIX_TEB=1 D2_NOTERM=1 D2_ATTEMPTS=1 D2_WINEDEBUG=+seh,+server D2_NODIAG=1 D2_LPCH_ONLY=2,b,c,1f,22,2b,54,55,57,73,74,81,a0,2c,53 D2_LETALONE=1 D2_ACCEPT_ANY=1 D2_IMM_CALL=1 D2_NONULLPATCH=1 bash d2_retry_launch.sh /tmp/d2_runNNN > /tmp/d2_runNNN.out 2>&1`
  Trust the game pid from `/proc/*/exe` readlink or the run out file's
  "game pid=" line — NOT the launcher pid. Boot takes ~60-90s.
- Record `/tmp/lpcemu.log` size before each run (`stat -c %s`) and grep with
  `tail -c +OFFSET`. Run-141 start offset: 1162689. The log is APPEND and hits
  GB scale — grep/head, never cat.
- NEVER ptrace the game (anti-debug kills it). /proc/pid/mem READS on a
  running game are safe and are the main instrument (engine counters at
  0x70000000+offset, gate state at 0x14ae76fe0 / 0x14b319a60-b38). SIGSTOP
  only for consistent multi-reads.
- Engine page map: TDT 0x500 (ORIG slot 0x6a0 = wine dispatcher
  0x74fd22f5de1c), NLO/NHI 0x6a8/0x6b0, WLO/WHI 0x6b8/0x6c0, OKCNT 0x6c8,
  FAILCNT 0x6d0, LASTSSN 0x6d8, DENYCNT 0x738, BADSSNCNT 0x740, DLSEQ 0xbf8,
  DLRING 0xc00 (8x32B {seq,tret,caller,ssn}), DIAGCNT 0x1000 / DIAGFAIL
  0x3000 / DIAGRCX 0x5000 / DIAGRDX 0x9000 (u32/u64 per-SSN), TDT_REMAP 0xd000
  (u16[2048], 516 mapped), TDT_ZERO 0xe000, guard pg+0x480, V3 pg+0.
- Cleanup at session end: /proc cmdline loop with [x] bracket patterns
  (`*d2_gp_watc[h]*`, `*wine-preloade[r]*`, `*lsass.ex[e]*`, `*umu-ru[n]*`,
  `*Dungeons-WinGD[K]*`); never `pkill -9 -f "Dungeons-WinGDK"` (kills its own
  pgrep shell) and never a blanket pkill. Stop stale harness process entries
  via tools.process.stop({processId}).
- /tmp artifacts: `d2_dump.bin` (256MB, VA = rva + 0x140000000), `d2_units.txt`
  (49 magics + fail targets), `d2_unit5.bin`, `d2_copy1.bin`, `d2_win141.png`
  (window screenshot), `d2_rip0_maps.txt`, `d2_v3_138.bin`/`d2_tdt_138.bin`
  (engine page dumps). /tmp survives until reboot only.
