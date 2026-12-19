# Dungeons II session 37 handoff — fix/dungeons2-shipping-exe

Repo: /home/marley/Projects/BedrockOnLinux (symlinked from ~/Nextcloud; use the
Projects path). This is the NEW VM (qemu64-class, no xsave/AVX, 2 cores, 4GB).
Session 36's summary + session 35 handoff are prior context. Environment was
rebuilt in session 36 (bol installed, store account linked by the USER in their
own XFCE session — never open sign-in windows; if asked, stop and tell the
user). Xvfb :0 + openbox + x11vnc :5900 still active, DISPLAY=:0 runbook works.

## HEADLINE: the delivery mechanism is SOLVED — it always worked. Session 35's
"count stayed 1, dispatch never runs" was a misread of a REFERENCE COUNT.
The DRM VEH is called on every delivery and declines by leaving the context
unchanged. The ~100K #UD loop is the DRM declining, not a delivery failure.

### The three-layer proof (all against live game memory)
1. **KUED runs per delivery.** Below the delivered frame, [FR-8] =
   0x6ffffff40aba = KUED+0x2a — exactly dispatch_exception's return address
   (ntdll PE 0x170047e50, disassembled from
   proton/GDK-Proton-xuser/files/lib/wine/x86_64-windows/ntdll.dll; note
   ImageBase 0x170000000, so VMA = 0x170000000 + rva).
2. **The VEH node count is a refcount, not a call counter.** The node
   (0x7ffffed272d0) IS linked (head 0x6ffffffa51e0: Flink/Blink both point at
   it, single-entry circular list). dispatch_exception's inlined loop:
   `mov 0x10(%r14),%rax; mov (%r14),%rdi; addq $0x1,(%rax)` (acquire, at
   0x170048044) ... `call *%rbx` (the VEH, 0x170047fd5) ... `mov
   0x10(%r14),%rdx; subq $0x1,(%rdx)` (release, 0x170047ffb). Count
   oscillates 1→2→1 per delivery; quiescent value 1 forever. Session 35
   polled the quiescent value and concluded "never called" — wrong.
3. **The VEH is the DRM's and it declines.** Encoded func node+0x20 =
   0xe8ce36bc80000000; decode = rol(enc, cookie&63) ^ cookie with the cookie
   at ntdll .bss 0x17009fc88 (live base 0x6ffffff30000 → live 0x6ffffffcfc88;
   CAREFUL: base+0x9fc88 = 0x...cfc88, I lost a nibble once). Decoded =
   0x147ec0058 (my rol/xor replication gave 0x47ec0058 — top nibble off, but
   the value is spilled verbatim in dispatch's frame at [FR-0xa0], so 0x147ec0058
   is right). First bytes: `e9 a3 7b 00 00` = jmp 0x147ec3c00 (real handler,
   VMP-mutated code — static analysis dead end).
4. **.pdata is DRM-poisoned.** The game's .pdata (rva 0xb31c000, vsize
   0x704640) is READABLE now (unlike the old host!) but every region around
   the traps shares ONE UnwindData (rva 0xa58ac9c) whose parsed UNWIND_INFO
   is version=0 flags=1(NHANDLER) — no handler, bogus codes. The SEH walk
   cannot consume anything in the game image. (An early "no RUNTIME_FUNCTION
   covers 0xe8c0e4" result was an artifact of reading only the first 0x1000
   bytes of .pdata — read the full vsize before binary-searching.)
5. **The unwinder DID run** (VEH returned ContinueSearch or the walk was
   reached): its CONTEXT copy (0x9a quads via rep movsq, rip=147e8c0e4 at
   copy+0xf8) sits at ~0x7ffffec7dfa0 in the below-frame scribble. Final
   flow ends at NtContinue(ctx, FALSE) (ntdll 0x17000f1f0, syscall 0x43) with
   ctx->Rip unchanged → re-execute the #UD → loop. Both "CE-unchanged" and
   "walk-then-NtContinue" end here; either way nobody fixes rip.

### Why the VEH declines — still open, but scoped hard
- ContextFlags ruled out: our delivery wrote 0x10000f; wine native writes
  exactly 0x10000b (3 sites in x86_64-unix ntdll.so: exception setup +
  NtGetContextThread + NtCallbackReturn). Fixed lpcemu to 0x100003|FLOAT =
  0x10000b (run 243) — no change in behavior, but the frame is now
  byte-exact native. rec fields verified native: code c000001d, flags 0,
  record NULL, addr=rip, nparams 0.
- The DRM's trap payloads are BOOT-INVARIANT (trap1 `1f bf 43 97 e2` and
  trap2 `27 82 4a 14 f2 d8 18 9a fb 3c 41 42` identical across runs 242/244/
  245/246) — so the VEH's decode is probably not per-boot-keyed; more likely
  a context/state check. Next lever: TRACE the VEH — e.g. mprotect its page
  PROT_NONE and single-step via our SIGSEGV machinery (page-granular tracer)
  to find which check fails. The VEH is VMP-mutated; do NOT try to read it
  statically.

## GATESKIP (new lpcemu machinery, committed 6826203)
The DRM virtualizes control flow through single-byte invalid-opcode traps
(x86-64 #UD bytes: 1f 27 d4 1e observed at 0x147e8c0e4 / 0x147e8c118 /
0x147e8c130 / 0x147e8c13c ...) with 2-5 byte encrypted payloads, separated by
`0f 85` (jne) branches that ALL target ~0x147e8c238 — a decision cascade.
Each trap's virtual instruction sets flags/rax; the jne's route on them.
lpcemu gate_ill_handler now: on any game-image #UD whose trap byte is in the
invalid set {1f,27,2f,37,3f,60,61,9a,ce,d4,d5,d6,ea}, scan forward ≤15 bytes
for the first `48 89|48 8b` (REX.W mov) and skip there; if [rsp] points into
the image (call-gate shape), also store rbx at [rsp+8] (the almost-certainly
stolen `mov [rsp+8],rbx`; shadow slot is caller scratch — safe regardless).
Results: trap 1 skips (+5 → 0x147e8c0e9, body `48 89 7c 24 10`), trap 2 skips
(+12 → 0x147e8c124 `48 8b f8`), then `test rax,rax; je 0x147e8c238` — trap 2's
skipped payload was supposed to zero rax, so rax is stale-nonzero, falls
through into the d4 cascade at 0x147e8c130 and loops there (GATESKIPMISS
diagnostics added: logs op + 15-byte window when the scan declines).
CEILING REACHED BY DESIGN: blind skipping drops virtualized computations.
dlseq across the era: 240: 202233 → 242: 202286 → 244: 202334 → 246: 202311.

## THE NEW LEAD — the deny storm is probably the real wall
Every run at the wall: DENYCNT (engine+0x738) saturates 100000 and dlseq
freezes. Run 246 lab (pid 58611, left ALIVE) engine page:
  DENYCNT=100001  LASTSSN=0xffffffff000015cb  BADSSN=41  DLSEQ=202311
  OKCNT=0  FWDCNT=0  TAILDENY/TAILCNT=0
eax=0x15cb is a WIN32U-range SSN (win32u syscalls are 0x1000+; the gate's
range check refuses >= 0x1d9 as garbage per the lpcemu comment "Out-of-range").
The game blocks on a UI/GDI syscall the syscall gate never forwards — this
predates GATESKIP (run 240 had deny=100000 too). TWO stuck threads: the trap
cascade thread (rip parked at 0x147e8c130) and the deny-storm thread
(re-dispatching SSN 0x15cb).
NEXT FIX: teach the syscall gate to forward win32u-range SSNs (0x1000-0x1fff)
to wine's win32u dispatch path instead of denying. The gate deny path is in
lpcemu.c (TDT_BADSSN / the 0x1d9 range check, ~line 1224+ comment and the
1733 BADSSN patch bytes). Verify with d2_harness counters: DENYCNT should
plateau LOW and dlseq should move past ~202K when the storm drains.

## Runs this session (all harness-launched, DISPLAY=:0)
- 242: delivery worked (no-xsave leg from f4ec825), 99K VEHDELs, dlseq 202286,
  STALLED. Lab forensics → the refcount discovery.
- 243: ContextFlags 0x10000b. Same wall (202286-class).
- 244: GATESKIP v1 (hardcoded 0x147e8c0e4 +5, [rsp+8]=rbx). Trap 1 cleared;
  NEW second trap at 0x147e8c118 loops. dlseq 202334 (best so far).
- 245: generalized GATESKIP. Trap 2 did NOT skip (buggy 15-byte peek into
  u64 — compiler-warned; codegen happened to equal the fixed build's md5 but
  behavior differed). dlseq 202314.
- 246: GATESKIP + GATESKIPMISS diagnostics. Trap 2 skips (+12); d4 cascade
  loop at 0x147e8c130 revealed as virtualized control flow. dlseq 202311.
  Lab left ALIVE: pid 58611, watcher 57607 → /tmp/d2_watch246.log.

## Environment state (unchanged from session 36 unless noted)
- bol 3.0.2, GDK-Proton-xuser rev wow64-archs-native32, prefix
  ~/.local/share/bedrock-on-linux/compatdata/pfx, game Dungeons II 1.2.2.0
  (real exe content/Dungeons/Binaries/WinGDK/Dungeons-WinGDK-Shipping.exe).
- lpcemu.so md5 7bebf4dd89ca244a26a350c0aa3dc004 (deployed, matches repo).
- Fake lsass helper: pfx/drive_c/lpctest/lsass.exe (wine cmd.exe copy).
- KUSD XState all-zero on this CPU (no xsave) — the f4ec825 no-xsave
  delivery leg is REQUIRED; do not revert the !g_kusd_xsize handling.
- Store account linked (user did it themselves — do NOT open sign-in UI).

## Next steps (in order)
1. **win32u forwarding in the syscall gate** (the deny storm). Read the gate
   deny path in lpcemu.c, add a 0x1000-0x1fff SSN class that forwards to
   wine's win32u dispatcher (find it via the loaded win32u PE's export or
   wine's own win32u_unix dispatch), rebuild, run 247, watch DENYCNT + dlseq.
2. If the storm drains and dlseq moves: the trap cascade thread may advance
   on its own (it might be waiting on the denied syscall's side effects).
3. If the DRM VEH still owns unreached traps: the page-guard VEH tracer
   (mprotect PROT_NONE on 0x147ec3c00's page + SIGSEGV single-step) to find
   its declining check.
4. Console milestone: state-var re-run, second AllocConsole/CONOUT$, stdio
   wiring: `tail -c +OFFSET /tmp/lpcemu.log | grep -a 'CONOUT\|stdio\|console'`
   and minecraft.log greps only (never cat).
5. Then lsass handshake, rendered frame (no GPU here — software Vulkan
   unsized), then Blockintosh port.
6. Commit as work completes; push when a milestone lands. d2_veh_probe.py's
   None-format fix is now committed (6826203).

## Practical notes (all verified)
- Launch: `setsid env DISPLAY=:0 python3 d2_harness.py NNN </dev/null
  >>/tmp/d2_harness_NNN.out 2>&1 &` from an interactive bash (the & + setsid
  pattern needs the shell to STAY ALIVE briefly — a command that returns
  immediately can kill the child before detach; if the harness dies, relaunch).
  Boot 45-75s; preflight verifies lpcemu md5 and writes
  /tmp/d2_lpcemu_offset_NNN.txt.
- Cleanup: `python3 d2_harness.py --cleanup-only` then
  `PIDS=$(pgrep -f '[w]ineserver|[w]inedevice|[p]v-adverb|[s]rt-bwrap|[S]hipping.exe|[u]mu|[x]odus'); kill -9 $PIDS; rm -f /dev/shm/bol-* /dev/shm/wine-*`
  — bracket patterns MANDATORY. WARNING: never combine the cleanup pgrep and
  any plain `d2_harness.py` invocation in ONE shell command line — the shell's
  own cmdline then contains `d2_harness.py` and the bracketed pattern matches
  it; the shell SIGKILLs itself (this happened once; harmless but confusing).
- Logs: grep/tail only, never cat. Never ptrace the game; /proc/pid/mem reads
  are safe. Write path: only with care (the game's code is live).
- The .pdata binary search MUST read the full section (0x704640 bytes), not a
  truncated prefix.
- wine ntdll PE objdump: `objdump -d --start-address=0x170000000+RVA ...` —
  ImageBase 0x170000000; live base 0x6ffffff30000.
- The VEH cookie decode: cookie at live 0x6ffffffcfc88 (NOT ...f9fc88);
  decoded = rol64(encoded, cookie & 63) ^ cookie; validate against mappings.
