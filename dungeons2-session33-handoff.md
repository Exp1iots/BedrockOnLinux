# Dungeons II session 33 handoff — tails FLOW to wine (3 shipped fixes + 2 verified nets); blocker is now the arena/section address-space choreography; next: align-UP experiment + section-view absence

## Where we are
Branch `fix/dungeons2-shipping-exe`, repo `/home/marley/Nextcloud/Code/BedrockOnLinux`.
Everything below is COMMITTED (da4cf99, includes uncommitted sessions 31-32 work).
Runs 163-166 this session. Deployed lpcemu.so md5 `82582fe941ba209d159de3b292f0659b`
(build cmd unchanged: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`,
copy to `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
verify md5 both sides — and NEVER pipe gcc into head; SIGPIPE kills the compile and
silently leaves the old .so, which cost one build this session).

## What was proven this session (all from live /proc reads + logs)

1. **The tail path carries LIVE WINE SSNs, not alphabetical indexes (settled).**
   Run 163: the alloc storm's Alloc-shaped args sit at DIAGRCX[0x18]=-1 /
   DIAGRDX[0x18]=stack, and NOTHING at DIAG[123] (the alpha index, canary
   REMAP[123]=0x18 verified in the remap log).  The run-161 "index 14" story in
   the old patch-site comment was a misreading.  Consequence: the kuser thunk's
   game-branch REMAP is WRONG for tails (REMAP[0x18]=0xffff -> refuse -> run
   162's 6.7B refusal storm).  Fix shipped: the 7-byte tail patch now targets
   `ff 24 25 <abs32 of engine+TDT_TAILENTRY=0x1f8>`, whose value = the heal stub
   (0x70000100).  The stub has the terminate guard (r10 sentinels -1/-2 for SSN
   0x2c/0x53), TEB+0x370 tables check, counters, and jmps [TDT_TAILJMP]=disp
   (the real wine dispatcher).  kernel32!AllocConsole is NOT affected: wine's own
   ntdll stubs still call [0x7ffe1000], so the trampoline still sees it.

2. **Dormant session-31 stub bug: the two `cmp eax,imm32` opcodes were never
   written.**  The builder reserved 5 bytes per cmp and filled only the
   immediate; byte 0x00 decoded as `add [rax+rax],ch` -> fault at addr=0x30 with
   rax=0x18 (0x18*2).  66.5M STUBHEAL heals in run 163 (the stub was unentered
   until the TAILENTRY reroute).  Fixed: `c[cmpT] = 0x3D; c[cmpH] = 0x3D;`.

3. **The alloc machinery is fully decoded (all in live memory, run 164-166):**
   - Retry loop 0x147ebdd20-56: `rbx = ([0x14B3128F0] + 0x2000 + [0x14B3128F8])
     & rdx`; size r14=0x1001000; `r9d=0x40` (protect), `r8d=0x3000`
     (MEM_COMMIT|RESERVE); `rdx=r14; rcx=rbx; call 0x1480b08c4`; result rax;
     `test rax,rax; je retry` with `rbx += r14` per fail (result also stored to
     [0x14B312898]).
   - Wrapper 0x1480b08c4 (full decode): saves rdx/protect to locals, sets
     rdx=&local_base (*local_base = rcx = the game's base), r9=&saved-size,
     `mov [rbx-0x38],r8d` (**the header store — rbx = the caller's rbx = base**),
     `or rcx,-1`, call thicket 0x1480ca69e; on NTSTATUS>=0 returns
     [rsp+0x30] = the OUT base, else 0.  **The wrapper/game ADAPT to the OUT
     base** — any base wine grants is fine.
   - Thicket stub 0x1480ca69e: obfuscated entry (call+1/pop patterns), pushes
     rbx,rcx,rdx,r8,r9,r15; sub rsp,0x40; cookie check; pops restore ALL arg
     regs; `mov r10,rcx` at 0x1480ca6e1; tail at 0x1480ca6e4.  Args 5/6 reach
     the dispatcher at [rsp+0x28]/[rsp+0x30].
   - Three tails = three syscalls: stub1 0x1480ca69e (Alloc) <- wrapper1
     0x1480b08c4 only; stub2 0x1480ca77c <- wrapper2 0x1480b0920 (decode
     matches NtFreeVirtualMemory: rdx=&Base*, r8=&Size*, r9d=type); stub3
     0x1480ca7ef <- 0x1480ae559 and 0x1480b08ac (unknown, decode pending).
   - **THE CONVERGE PROOF**: the walk step 0x1001000 preserves the base's low
     12 bits (0x...038), so the raw syscall can never see a 64K-aligned base.
     On Windows this doesn't matter (the arena is pre-reserved at boot so the
     commits land on reserved pages); under wine the arena never materialized
     (all four globals 0x14B3128F0/F8/898/890 read 0; no >4MB anon reservation
     anywhere in the map).

4. **Safety nets — VERIFIED LIVE (the headline win: no more silent cascades):**
   - **DERAILREJECT**: derail_heal now requires heal_live_code(retv) for the
     direct [rsp] return (walked retv was already validated).  Run 164: refused
     ret=0x7ffffec7eb40 (a stack address) ~8 times per 8k faults — the exact
     rip=1/stack-resume class that killed runs 153-158.
   - **STUCKPARK**: after 65536 repeats of the same (rip,addr) the thread parks
     at engine+TDT_TAILPARK with rip/addr/rax/rbx/rcx/rdx/rsp saved to
     TDT_PARKREG=0x200 (u64[7]).  Runs 164/165/166 all ended in observable
     parks instead of silent death.  Watch out: parks hold locks; the beat
     loop keeps reporting.
   - **HEAPHEAL**: a data fault at rip==0x1480b08f3 (the header store) on an
     unmapped page mmaps the page RW (or mprotects a no-write page) and
     returns to re-execute.  Fired correctly in runs 165/166 (#0 each).

5. **The Alloc base align (in the heal stub, eax==0x18 only)**: rounds *rdx
   down to 64K before dispatch (the wrapper adapts to the OUT base, so this is
   invisible to the game; Windows silently rounds, wine returns c000000d).
   Stub length now 0x96 (assert updated); clobbers r11 only.

## Run-by-run state
- 163: TAILENTRY reroute shipped; stub cmp bug found (66.5M STUBHEAL storm,
  main thread pinned); log offset /tmp/d2_lpcemu_offset_163.txt.
- 164: stub fixed; ONE real Alloc reached wine (TAILN=1) and returned c000000d;
  the wrapper's header store [rbx-0x38] faulted (rip=0x1480b08f3,
  addr=rbx-0x38, rbx=0xfc79c6c000 — arena base, random per boot); FWD storm ->
  DERAILREJECT -> STUCKPARK (main thread).  The nets worked end to end.
- 165: HEAPHEAL shipped; header store healed; TWO tail dispatches; then a NEW
  fault INSIDE wine's ntdll.so (rip=0x75edf358ac40, file off 0x61c40) reading
  [rcx=0x3226c23c000] = arena+0x1000 — a helper thread (rsp 0x7ffffe0ffad0)
  touching the section view that ISN'T in the maps; FWD storm -> parks x2.
- 166: base align shipped; aligned Alloc reached wine (TAILN=3) — but the arena
  anchors at section_view-0x1000+0x38, so ANY reservation covering the arena
  covers the section view too; the LPC/helper thread faulted on the view
  (absent from the maps — see leads), parks, and the main thread derailed
  (rip=0xce and rip=stack fetch faults, DERAILREJECT #278k) — the protection's
  error path.  Game killed cleanly afterwards.

## The blocker, precisely
The game's allocator anchors its 16MB arena just below the driver-section view
(arena base = view - 0x1000 + 0x38 in every run: 165: view 0x3226c23c000 /
arena 0x3226c23b038; 166: view 0x1b35733e000 / arena 0x1b35733d038).  Any wine
reservation covering the arena therefore covers the view.  Meanwhile the view
the LPC thread wants is NOT in /proc/pid/maps at all in run 166 (nothing in
0x1b00000000-0x1c00000000), and lpcemu's LPC/shm machinery logged NOTHING in
the run-166 window — the section mapping never happened or was unmapped, and
wine's ntdll (not lpcemu) is what faults reading it.

## Next steps (in order)
1. **Identify the faulting ntdll.so function**: rip file offset 0x61c40 in
   `.../GDK-Proton-xuser/files/lib/wine/x86_64-unix/ntdll.so`
   (`nm -D --defined-only .../ntdll.so | sort` + offscreen math, or
   addr2line -e with the load bias 0x75edf3529000).  It reads [rcx] as a code/
   object pointer — likely the ALPC/section connect path.  That tells us which
   game call should have mapped the view.
   POST-SESSION PARTIAL ANSWER (via the new `d2_stubsnap.py --symbolize` +
   objdump): 0x61c40 is inside **NtQueryInformationThread** (symbol 0x617f0;
   next symbol NtSetInformationThread 0x623d0).  The instruction AT 0x61c40 is
   `mov $0x2,%edi; call sysconf` — no memory read — so the reported rip is
   most likely a RETURN address just after a faulting call inside
   NtQueryInformationThread's page-size path (or the recorded bias drifted).
   Working theory: a game thread issued QueryInformationThread with a buffer
   or thread object inside the un-reserved arena.  Disassemble 0x617f0-0x623d0
   and find the [rcx] dereference to pin the exact site.
2. **Align-UP experiment (2-line change)**: in the stub align block, round
   *rdx UP to 64K instead of down (`and r11,~0xffff` then add 0x10000 if the
   low bits were lost — or compute via `mov r11,[rdx]; add r11,0xffff; and
   r11,~0xffff`).  Rationale: the section view sits ~0x1000 ABOVE the game's
   base, so a range starting at round-UP(base) clears it; the game adapts to
   the OUT base either way.  Run 167 and watch: does the first dispatch
   succeed (rax=OUT base, loop exits, TAILN stops growing) and does the LPC
   thread still fault?
3. **Section-view absence**: grep the lpcemu.c for the /dev/shm section
   machinery (bol-osrxyvfq) and figure out why NOTHING logged in run 166 —
   the LPCH hook list (D2_LPCH_ONLY=2,b,c,1f,22,2b,33,54,55,57,73,74,81,a0,2c,53)
   may not include the map-view/connect message type the driver handshake needs.
   The ring froze at dlseq 2250 — check the ring/thunk logs for the map-view
   SSN dispatches that DID happen before the freeze.
4. If the arena/section overlap proves structural, consider reserving the
   arena ourselves AT THE GAME'S EXACT ARGS in HEAPHEAL (mmap the full
   0x1020000 span RW before the first dispatch) — BUT note wine's own
   reservation would then MAP_FIXED-clobber whatever lpcemu put there; the
   safe order is: map NOTHING, let the game's reserve succeed (align), and
   only heal genuinely-unmapped stores.
5. The console milestone is untouched this session: trampoline armed each run
   (state=1, dlseq ~2224-2250), fire still pending the allocator unblock.
   The mystery from run 162 (armed but silent for 2.1B entries) is moot now —
   the entries were refusals, never real dispatches.

## Instruments (all working)
- Engine page reader: dlseq=0x70000000+0xbf8, TDT_DLRING=0xc00 (8x32B
  {seq,tret,caller,ssn}), TDT_FWDCNT=0x730, DENYCNT=0x738, TAILN=0x1e4,
  TAILCNT=0x1e0, TAILDENY=0x1dc, TAILENTRY=0x1f8, PARKREG=0x200 (u64[7]),
  DIAGRCX=0x5000 / DIAGRDX=0x9000 (u64[2048] by rax value), REMAP=0xd000.
- The kill loop: python, walks /proc, matches cmdline lowercase
  (shipping.exe/gp_watch/wineserver/umu-run/d2_retry_launch/start.exe/
  services.exe/plugplay/winedevice/explorer.exe/rpcss/svchost/conhost/exe
  basename wine*), excludes self+ancestors, SIGKILL, then re-scans.  A bash
  `case` loop WILL match its own cmdline (returncode -9, happened twice).
- Log offset before each run: `stat -c %s /tmp/lpcemu.log >
  /tmp/d2_lpcemu_offset_NNN.txt`; read via `tail -c +$((off+1))`.
- Boot 60-90s; game pid via /proc/*/exe readlink (wine-preloader +
  Shipping.exe cmdline).  Watcher beats every 10s in /tmp/d2_watchNNN.log.
- Run artifacts: /tmp/d2_run{163..166}.out, /tmp/d2_watch{163..166}.log,
  /tmp/d2_lpcemu_offset_{163..166}.txt.  wine +seh,+server trace in
  ~/.local/share/bedrock-on-linux/logs/minecraft.log (grep, never cat).

## How much is left
- DONE: SSN name table builds; fake-driver handshake; console state machine
  RE'd; trampoline FIRES (early kernel32!AllocConsole logged, runs 160/161);
  tail dispatches flow to wine (this session); main-thread spin/DEATH cascade
  class eliminated (observable parks instead, this session).
- NEXT (sized): the arena/section address-space choreography — steps 1-4 above
  are concrete experiments with decision rules; the game dies/parks inside
  them today.
- LATER (sized): CONOUT$/stdio handles once the console allocs survive (the
  trampoline + console-name-open wrapper paths are already instrumented).
- LATER (unsized): lsass.exe helper handshake; a rendered game frame.  Both
  are uncharted past the furthest point reached — no experiment written for
  them yet; do not treat that as an estimate.
- PORT (later): Blockintosh port of everything proven here.

## Runbook (unchanged, verified again x4 this session)
Two background procs (tools.process.start works well): watcher
`python3 -u d2_gp_watch.py > /tmp/d2_watchNNN.log 2>&1` (repo copy is
canonical now — see Tooling below) + launcher
`D2_LPCEMU=1 D2_NOWATCH=1 D2_NOSTATIC=1 D2_LPCEMU_LOG=/tmp/lpcemu.log D2_VC=1
D2_FIX_TEB=1 D2_NOTERM=1 D2_ATTEMPTS=1 D2_WINEDEBUG=+seh,+server D2_NODIAG=1
D2_LPCH_ONLY=2,b,c,1f,22,2b,33,54,55,57,73,74,81,a0,2c,53 D2_LETALONE=1
D2_ACCEPT_ANY=1 D2_IMM_CALL=1 D2_NONULLPATCH=1 bash d2_retry_launch.sh
/tmp/d2_runNNN > /tmp/d2_runNNN.out 2>&1` (cwd=repo root).  D2_LETALONE=1 and
D2_NOSTATIC=1 MUST stay; NO D2_NOCONSOLE.  Commit as work completes; no
pull-first needed (upstream fully merged).  DIAG[123]=0 = healthy path.
One-step alternative for the whole loop: `python3 d2_harness.py NNN` (below).

## Tooling added for session 34 (post-handoff, tested offline + on decoys)
All no-ptrace (/proc/mem + nm/objdump only), same conventions as the rest of
the d2_* set:
- `d2_harness.py TAG` — the hand-driven loop as one command: preflight (md5
  repo-vs-deployed lpcemu.so; lpcemu.log offset file), starts watcher +
  launcher with the exact runbook env line, finds the game pid (wine-preloader
  + Shipping.exe cmdline), polls engine page + game globals (incl. PARKREG and
  the arena globals 0x14B3128F0/F8/898/890), detects PARKED / DEAD / STALLED
  (dlseq+TAILN frozen) / TIMEBOXED, then snapshots engine page, maps, arena/
  section analysis to /tmp/d2_snap_TAG_* + /tmp/d2_harness_TAG.{json,txt}.
  DEFAULT leaves the frozen game alive as a lab and prints poke/diff/stub/kill
  hints; `--kill` cleans up instead; `--cleanup-only` kills the d2 tree any
  time; `--memdiff SPEC...` runs post-freeze region diffs; `--preflight-only`
  verifies without launching; `--env K=V` passes experiment env vars.
  The LIVE LAUNCH PATH IS NOT EXERCISED YET — the first session-34 run is its
  smoke test; fall back to the manual two-proc loop above if it misbehaves.
- `d2_memdiff.py PID ADDR:LEN[:LABEL]...` — qword snapshot-diff across
  iterations; the "what is the parked/spinning thread polling" instrument.
- `d2_stubsnap.py PID dump ADDR... [--disasm]` — heap-stub dumps clamped to
  the containing mapping (reads that straddle unmapped holes fail — this
  bit us once already); `PID scan-stack ADDR:LEN` — find stack qwords pointing
  into exec anon/[heap]/shm mappings (frame reconstruction without ptrace);
  `--symbolize SO VA --bias B` — nm -D nearest-symbol resolver for rips inside
  wine .so files (produced the NtQueryInformationThread lead above).
- `d2_gp_watch.py` — the session-30/33 watcher promoted from /tmp into the
  repo VERBATIM (md5 64290b79e50eb065c513a06d5d8507bc); /tmp copies die on
  reboot.  Point D2_WRUN at the run tag as before.
- Kill-loop note: `d2_harness.py --cleanup-only` reimplements the python
  /proc walk (self+ancestors excluded, rescan excluded too — a bash `case`
  loop matches its own cmdline; verified the rescan no longer false-reports
  the harness's own ancestor shell).

