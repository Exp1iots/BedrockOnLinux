# Dungeons II session 35 handoff — GAME SURVIVES THE FLOOD, dlseq 202K, console sequence complete, lsass helpers live; delivery mechanism mystery open

## Where we are
Branch `fix/dungeons2-shipping-exe`, repo `/home/marley/Nextcloud/Code/BedrockOnLinux`.
All work COMMITTED: 01b09ad (FETCH-heal fix + Windows AV params + probes),
b31efd2 (fetch-fault gate out of vehd delivery + live VEH probes). Fork synced:
origin/main == upstream/main, work branch pushed (21de584..b31efd2).
Deployed lpcemu.so md5 `e8ffcb4a403499ca2094083f2b8d1573` both sides.
Build cmd unchanged: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`
(redirect warnings to a file; NEVER pipe gcc into head).
Next run number: **241**. Harness state cleaned at end of session.

## THE HEADLINE (run 240)
Game alive 190s+ (longest ever), dlseq **202233** (= 219's full progression,
reproduced without the death), and the ENTIRE console sequence completed:
- `console-name open reached wrapper (is_out=1 n=11)` — CONOUT$ open reached
- `console trampoline ARMED at 70000000+f80 (state=1 dlseq=2214)`
- `console-task: fail-gate patch @148072179 74->EB` + state var reset to 0
- `console: early kernel32!AllocConsole=0x6fffffebcbd4 -> 1`
- **lsass.exe helpers RUNNING**: `lpctest/lsass.exe /c ping -n 100000 127.0.0.1`
  (pids in run 240: 2524414, 2524891) — the helper handshake infrastructure
  is live for the first time.

Remaining wall: dlseq froze at 202233; the VMP trap thread spins in the ~100K
#UD loop (VEHDEL at rip=147e8c0e4 rsp=7ffffec7fe98, same rip/rsp forever) and
the fetch-fault thread STUCKPARKed at TDT_TAILPARK (0x700001d0). deny counter
saturated at 100000. Console-task state var (0x14b3187c8) = 0 (reset, create
path should re-run via the trampoline).

## What changed this session (lpcemu.c)
1. FETCH derail_heal site: game-image rips [0x140000000,0x148226000) route to
   `fwd:` instead of derail_heal (run 220: 98K heals stole VMP's remap).
2. vehd c0000005 delivery at fwd: top — Windows AV params: info[0]=8 for
   instruction fetch (x86 err bit 0x10), 1/0 for write/read; one-shot
   C5DELIVER forensic line (err, i0, caller at [rsp]).
3. **FINAL GATE (the one that matters)**: game-image FETCH faults (rip==addr)
   NO LONGER deliver; they fall through to FWD -> stuck-loop -> STUCKFWD
   refusal heal -> STUCKPARK (219-era survivable path). Only data AVs
   (rip != addr) still deliver.

## The delivery-mechanism mystery (OPEN — the big next question)
Runs 221-239 (every c0000005 fetch delivery): game dies ~1.2s after the first
delivery via its unhandled-exception self-destruct (`_exit(0xC0000005)` from
ntdll.so+0x547c8). Forensics run this session, all against the LIVE game:

- The game's ONE registered VEH: entry at heap 0x7ffffed28190, list head
  0x6ffffffa51e0 (ntdll PE .data). VECTORED_HANDLER struct = wine's
  {LIST_ENTRY entry; ULONG_PTR *count; void *unknown; PVECTORED_HANDLER *func}
  (from wine's exception.c — /tmp/exception.c): count ptr at +0x10, func at
  +0x20. func value is RtlEncodePointer'd (changes per boot: 0x3aae000000023b50,
  0xbe00000003879b1e, 0x60000000254db31b — per-boot cookie XOR).
- **The count (at entry+0x10 -> 0x7ffffed281b8) STAYED 1 through 990 polls at
  100Hz while ~100K #UD deliveries fired.** dispatch_exception's inlined VEH
  loop (at dispatch_exception+0x1dd, walks the same list head, does
  `add qword [rax],1` per pass) NEVER RAN.
- KUED (0x6ffffff40a90 = ntdll PE base 0x6ffffff30000 + rva 0x10a90)
  disassembled LIVE: `cld; mov rax,[rip+0x8d5a8] (instrumentation_cb @
  0x6ffffffce040); test; je +0xd (lands on the normal path);
  mov rdx,rsp; lea rcx,[rsp+0x4f0]; call dispatch_exception(0x6ffffff77e50);
  int3`. **instrumentation_cb = 0x0** — the normal path is taken.
- dispatch_exception exists (prologue: switch on rec->ExceptionCode, wine
  stub/name-thread/assertion cases, WARN path), and its VEH loop is confirmed
  inlined at +0x1dd (`lea rax,[list head]; cmp r14,rax; je exit;
  mov rax,[r14+0x10]; mov rdi,[r14]; add qword [rax],1; mov rcx,[r14+0x20]...`).

CONCLUSION SO FAR: the sigreturn switch (rip=g_kued, rsp=frame) does NOT
result in dispatch_exception executing — the #UD deliveries "progress" by
heal-wandering, and the real progression (dlseq 202K, console, lsass) is done
by the game's own gate/tail machinery on other threads. The 200K #UD loop =
my delivery rewriting to KUED and the thread returning to the SAME faulting
state (rip/rsp unchanged), so the rewrite is INEFFECTIVE end-to-end even
though derail_heal/STUCKPARK's identical ucontext rewrites demonstrably work
(SIGSEGV handler).

NEXT-SESSION DIAGNOSTIC (one rebuild): add KUEDRAN counters — in
gate_ill_handler AND gate_segv_handler tops: `if (g_kued && rip >= g_kued &&
rip < g_kued+0x100)` increment+log "KUEDRAN #n rip= rsp=". If KUEDRAN stays 0
while VEHDEL climbs, the sigreturn never restores the rewritten rip — compare
the SIGILL vs SIGSEGV handler installation (sa_flags, SA_RESTORER, libc
vs raw syscall sigaction) and the vehd frame math. Also log [rsp] (caller)
in the #UD VEHDEL line.

Also verified this session (context for future work):
- The game image on disk is ENCRYPTED (194MB `data`, no MZ) — .pdata must be
  read from LIVE memory; at the ~11s stage the whole game region is ONE
  `---p` VMA with pages DISCARDED (EIO on /proc/pid/mem) — SEH walk over
  game-image frames is structurally impossible at fault time; only the VEH /
  DRM callback could own these faults.
- The wine PE module space (ntdll PE r-xp at 0x6ffffff31000, base 0x6ffffff30000)
  appears in maps only LATER in boot — a probe that SIGSTOPs too early sees an
  86-line maps with NO PE VMAs (that cost hours; d2_veh_probe.py triggers on
  the VEHDEL #0 log line to avoid it).
- multiple wine-preloader pids exist per boot; the harness follows the first
  with the game-image VMA — the deliveries happen in that same pid.

## Next steps (in order)
1. KUEDRAN instrumentation (above) — settle WHY the sigreturn switch never
   reaches dispatch_exception. Fix that and the #UD loop / VMP traps may
   finally reach the DRM's real handler.
2. Console: the trampoline owns console alloc; watch for the state-var
   create-path re-run and whether a second AllocConsole/CONOUT$ handle
   materializes; then verify the stdio handle wiring (grep only):
   `tail -c +OFFSET /tmp/lpcemu.log | grep -a 'CONOUT\|stdio\|console'`
   and minecraft.log for lsass handshake progression (grep, never cat).
3. The #UD loop: once the delivery mechanism works, check whether the DRM
   handler advances the context (rip moves past 147e8c0e4) or spins.
4. Commit as work completes. Next milestone after console/stdio: rendered
   game frame, then port to Blockintosh.

## Practical notes (all verified this session)
- Launch ONLY via the harness: `setsid python3 d2_harness.py NNN </dev/null
  >>/tmp/d2_harness_NNN.out 2>&1 &` (setsid REQUIRED — plain nohup hung/died
  silently twice). Boot 60-90s; trust the game pid from /proc/*/exe readlink.
- Between runs: `PIDS=$(pgrep -f '[w]ineserver|[w]inedevice|[p]v-adverb|
  [s]rt-bwrap|[S]hipping.exe|[u]mu|[x]odus'); kill -9 $PIDS` then
  `rm -f /dev/shm/bol-* /dev/shm/wine-*`. The [x] bracket pattern is MANDATORY
  — a bare pkill/pgrep -f WILL match your own shell (hit twice this session).
- Run 222's double-launch (nohup + foreground sharing a run number) leaves
  the gate ptr unwired (flag=01 ptr=0) and the game dies at ~12s; the
  D2_LETALONE launcher skip is NORMAL (healthy boots print it too with
  ptr=1cee851ed77a0000 or similar nonzero).
- Record `stat -c %s /tmp/lpcemu.log > /tmp/d2_lpcemu_offset_NNN.txt` before
  each run; read via `tail -c +OFFSET | grep`, never cat. +ms timestamps are
  uptime-like (~38h+), not wall-clock.
- NEVER ptrace the game; /proc/pid/mem reads safe (read-only probes);
  SIGSTOP always SIGCONT in a finally.
- Probes: d2_stop_probe.py (boot-stage stop+maps/pdata), d2_veh_probe.py
  (VEHDEL#0-triggered, walks the VEH list, polls the count; needs the run
  number as argv[1] for the offset file).
- Kill via `python3 d2_harness.py --cleanup-only`; remove /dev/shm/bol-*
  leftovers after runs.
