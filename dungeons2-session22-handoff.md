# Dungeons II (BedrockOnLinux) — session 22 handoff
## (derailment chain decoded; game window reached; dthunk BADSSN+STUBHEAL landed)

## Goal & constraints (unchanged)
Get Dungeons II running under wine via BedrockOnLinux lpcemu. Branch
`fix/dungeons2-shipping-exe`, repo `/home/marley/Nextcloud/Code/BedrockOnLinux`.
NEVER ptrace the game (anti-debug kills it); SIGSTOP + /proc/*/mem reads are
SAFE; logs GB-scale — grep/head, never cat; BEFORE any commit: pull official
BedrockOnLinux (fork ~79 behind), do not commit/push without asking; port to
Blockintosh after it works.

## STATE: the game creates its window — the wmctrl milestone is HIT
Run 122: `DISPLAY=:0 wmctrl -l` shows a real window:
`0x06200003 Z:\home\...\Dungeons-WinGDK-Shipping.exe` — 657x400, Normal,
_NET_WM_STATE_FOCUSED. The game's process tree lives 60s+ (no more 14.5s
tamper-sweep death). Remaining blocker: the game's MAIN THREAD derails
~80ms after dthunk install into an eternal rip=8 fault spin (100% CPU);
the window thread/other threads idle in wine wait loops.

## Deployed build (md5 8ce287e6...) — repo lpcemu.so AND
## ~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so, in sync
Session 22 changes to lpcemu.c (COMMITTED 4bca771 + lpcemu.so tracked in
21de584; upstream merged in ebc34a2; branch == origin/fix/dungeons2-shipping-exe):
1. **dthunk BADSSN path** (out-of-range garbage-eax gate calls):
   `jae` at stub+0x73 now targets a BADSSN block at stub+0xf0
   (cmp eax,0x10000; jb FWD — plausible win32k SSNs still forward, run-74
   lesson; >=0x10000 = stale NTSTATUS -> lock inc BADSSNCNT (TDT 0x740),
   mov eax,0xc000001c, ret). 11 NOP pad at 0xe5-0xef. **RUN 119 LESSON: the
   block was first appended at 0xe5 while jae/disp targeted 0xf0 — the jae
   landed on the lock-inc's unpatched disp32 zeros = `add [rax],al` with the
   SSN in rax -> 100M faults/s at addr=ssn. ALWAYS verify the emitted array
   layout by hexdumping the .so (python find of the 14-byte prologue) and
   checking EVERY offset against the design.**
2. **gate_segv_handler STUBHEAL**: any fault with rip inside the engine page
   [page, page+0x4000) and sane rsp -> rip=page+0x57 (trampoline ret),
   rax=0xc000001c (byte-identical to the BADSSN ret path). Heals corrupted
   stub bytes forever instead of spinning. Logs "fix #N STUBHEAL".
3. **Telemetry**: preinstall heartbeat now logs gbase=[0x14ae76fe8] (game's
   own gate page base — STILL 0 in every run, change-logged on flip);
   dthunk beat every 2s: ok/fail/fwd/badssn/lastssn.
4. **Derailment snapshots**: STUBHEAL n==0 and FWD n==0 dump all 17 gregs +
   stack qwords rsp-64..rsp+184. THIS IS WHAT DECODED THE CHAIN (below).

## THE DERAILMENT CHAIN (fully decoded, deterministic, every run identical:
## ok=2162..2178 dispatches, badssn=43, then the spin)
1. Game unit calls the gate (jmp/call [gate_ptr] -> our trampoline
   page+0x50 `call [0x7ffe1000]; ret` -> dthunk at page+0x500).
2. 43 calls carry garbage eax (stale NTSTATUS, e.g. 0xc0000027) -> BADSSN
   refuses with 0xc000001c. The game's wrapper saves 0xc000001c to stack
   slots [rsp-8] and [rsp-16] (seen twice in the snapshot).
3. **A game thread then executes AT rip=page+0x53 (INSIDE the trampoline's
   disp32!) with rax=0xc0000027.** Bytes at 0x53 = `00 10` = `add [rax],dl`
   -> write fault at addr=0xc0000027. THE ORIGIN OF THE +3 IS STILL UNKNOWN
   (gate_ptr+3? a game VEH +3 fixup? — see NEXT STEPS #1). NOTE: no fault at
   0x50 preceded it (STUBHEAL #1 was the FIRST in-page fault) — so 0x53 was
   a direct jump/return target, not a fixup from a 0x50 fault... unless the
   VEH ran on a fault our handler never saw (wine-internal first-chance).
4. STUBHEAL heals it: rip=0x57, rax=0xc000001c. The thread rets — but its
   stack ABOVE was already ZEROED (the tamper response zeroes the frame).
5. Every `ret` pops 0 -> rip=0 -> our REPLAY fix (run 118) re-enters the
   trampoline -> BADSSN refuses -> ret -> next zero qword -> ... **REPLAY
   AMPLIFIES the zeroed-stack spiral**: rsp climbs +8 per cycle
   (fix #2 rsp=0xab8, fix #3 rsp=0xac0) until it popped the single nonzero
   remnant 0x8 -> rip=8 -> fetch fault, addr=8, NOT in page -> FWD to wine's
   handler -> returns -> refault. 110M faults/s forever.

## THE GAME'S REAL SYSCALL ARCHITECTURE (decoded this session from live disasm)
- Wrappers (e.g. VirtualAlloc at 0x1480b08c4) -> stub 0x1480ca69e:
  push regs; rcx = MAGIC 0x8f674e5e100427a7; rdi = scratch;
  `call 0x1480b1724` (copy1) -> **copy1 is an SSN RESOLVER: binary-tree
  lookup keyed by the magic against the table rooted at [0x14b319ad8];
  returns SSN in eax; on failure sets TAMPER BYTE [0x14b319acd]=1 and
  returns -1** -> pop regs; call/pop trick; r10=rcx(arg0);
  `not [rsp]; xchg r15,[rsp]` (encrypted return address anti-tamper);
  **RAW `syscall`** (eax=SSN, r10=arg0); un-encrypt; ret.
- The raw syscalls are the game's OWN SSNs — under wine they'd hit the
  LINUX kernel; lpcemu's seccomp tripwire only blocks kill-suspects
  (RET_ERRNO|EPERM); **there is NO general game-SSN remap for raw syscalls**.
- LIVE STATE in the derailed game: table root [0x14b319ad8]=0 (NEVER built),
  tamper byte [0x14b319acd]=0 (copy1 NEVER ran — the game's stubs never
  executed), [0x14b319c00]=0, gbase=[0x14ae76fe8]=0 (the init's alloc stores
  at 0x1480ae466/0x1480ae46d NEVER ran — our gate_ptr poke survives).
- Init alloc flow: 0x1480ae461 call 0x1480b08c4 (VirtualAlloc(NULL,0x1000,
  0x3000,4)) -> stores rax to BOTH gate_ptr [0x14ae76fe0] AND gbase
  [0x14ae76fe8] -> test rax,rax; je fail. Since the stores never ran, the
  init function (0x1480ae3ce..) never reached 0x1480ae466 — it derailed
  EARLIER (the init's own tree walk / another check).
- dthunk DIAGCNT per-SSN (shift-path dispatches): 0x6c=1078 (wine waits,
  other threads), 0x50=582, 0x0f=97, 0x33/0x28/0x51/0x17/0x39/0x4a...
  lpcemu's own LPCH wrappers show up as shift-path calls too
  (hook_orig_by_ssn ret is in lpcemu.so, not PE ntdll). DIAGFAIL=0
  (no unmapped-SSN failures), FWDCNT=0 (nothing forwarded).

## RUN 121 FINDING (important negative result)
Short LPCH list (2,b,a0,b8 — the pre-storm-era env) WITHOUT
D2_NOCONSOLE/D2_NOTERM: game got ONLY the 3 debug hooks (reduced install,
cmd_game=0), the preinstall loop never saw the game image, and the game
died with SIGSEGV at 2.9s (umu python exit(-11) propagating the game's
signal 11). **The LONG LPCH list (2,b,c,1f,22,2b,54,55,57,73,74,81,a0,2c,53)
+ D2_NOCONSOLE=1 + D2_NOTERM=1 is PROTECTIVE — do not "simplify" it back.**
Known-good launch (run 122/123 env):
`D2_ACCEPT_ANY=1 D2_NOSTATIC=1 D2_NONULLPATCH=1 D2_LPCH_ONLY=2,b,c,1f,22,2b,54,55,57,73,74,81,a0,2c,53 D2_NOCONSOLE=1 D2_NOTERM=1 D2_WINEDEBUG=+seh,+server D2_ATTEMPTS=1 D2_LETALONE=1 bash d2_retry_launch.sh /tmp/d2_run_remapNN > /tmp/d2_runNN.out 2>&1`
+ watcher `python3 -u /tmp/d2_gp_watch.py` env D2_WRUN=NN D2_NONOPBREAK=1.
Launch ONLY via tools.process.start background processes. The launcher's
"game pid" is the wine preloader pid; the monitor/watcher pid is the game.

## NEXT STEPS (in order)
1. **Identify who jumps to gate_ptr+3 (=page+0x53).** Candidates:
   (a) the game's VEH handler applies a +3 fixup for faults it attributes to
   the trampoline — find the VEH: scan the game image for
   AddVectoredExceptionHandler (0x0b0 SSN? check DIAGCNT — 0xb0=10 calls!)
   or RtlAddVectoredExceptionHandler usage in wine; then disassemble the
   callback and its fixup math. (b) a unit does `jmp [gate_ptr+3]`/reads
   gate_ptr wrong — grep the init disasm (/tmp/d2_init_disasm.txt covers
   0x1480ae3ce-0x1480ae6c7) and the live image for `ff 25`/`ff 24`-style
   gate_ptr references with +3 displacements.
2. **Identify the FIRST intolerable refusal.** The 43 BADSSN calls: extend
   the stub to snapshot rcx/rdx/r10 of the FIRST badssn into 3 new TDT
   slots (space exists: thunk ends 0x605, slots at 0x6a0; put FRCX/FRDX/
   FR10 at 0x748/0x750/0x758 — mmap is 0x4000, all free above 0x740).
   RCX at the derailment was 0x7000004c — if the game's gate protocol
   passes a CONTEXT/COMMAND POINTER in rcx (not a syscall arg), the dthunk
   should classify on rcx, not eax. 0x4c = the last byte of the V3 error
   path's mov eax,0xc000001c (0x48-0x4c) — suspicious: a return address
   INTO the error path, or the game mirroring engine internals.
3. **Consider gate-call REPLAY suppression**: REPLAY (rip=0 -> trampoline)
   amplifies the zeroed-stack spiral. If step 1-2 don't pan out, try
   rip=0 -> FWD (clean fast death) to see wine's crash site with
   D2_WINEDEBUG=+seh, or rip=0 -> set rip=page+0x57 + rax=0xc000001c
   directly (skip the gate round-trip, still climbs but slower).
4. **Why is gbase never stored**: the init function 0x1480ae3ce... never
   reaches 0x1480ae466. Single-step the init path WITHOUT ptrace: the
   init's tree walk (0x1480ae3ac..0x1480ae443) walks a DIFFERENT table
   ([rbx+0x10]/[rax+8] chains) — check its root global (find it from the
   disasm: the walk starts from [rip+...] near 0x1480ae39d) and whether it
   terminates. If the walk needs the SSN table (root 0x14b319ad8=0), the
   init DIED building it — find the table-builder 0x1480adeec (called from
   copy1 when root==0) and check what IT needs (it may be the FIRST thing
   to run — if it derailed, EVERYTHING downstream never ran).
5. **The window**: check what the 657x400 window IS (wine placeholder vs
   real game window) — screenshot it (import/xwd), check the game's window
   proc messages. If it's the game's bootstrap/error window, its content
   tells us how far init got.
6. After the derailment is fixed: CONOUT$/AllocConsole path (hook in place,
   untested live), then lsass handshake, then Blockintosh port.

## KEY FACTS (do not relearn)
- Engine page 0x70000000 (0x4000 bytes, RWX, sub-4GB): GATE_STUB_V3 header
  0x00-0x07 (xchg [rsp],r15; jmp +0x10; magic b6/b7 = C3/90 for NOSTATIC),
  NOPs 0x08-0x15, V3 stub 0x16 (cmp eax,0x1d9; jae 0x48; movzx remap
  [0x70000080+eax*2] — IDENTITY table; je 0x48; **+0x2b PATCHED:
  call [0x7ffe1000] -> jmp [page+0x480] guard**), error 0x48
  (mov eax,0xc000001c; ret), **trampoline 0x50: call [0x7ffe1000]; ret**
  (passes the game's 0xd77f integrity check). [0x7ffe0100]=page+0x16.
- TDT (thunk at page+0x500, 0x105 bytes ends 0x605): SLOT 0x7ffe1000,
  ORIG 0x6a0, NLO/NHI 0x6a8/0x6b0, WLO/WHI 0x6b8/0x6c0, OKCNT 0x6c8,
  FAILCNT 0x6d0, LASTSSN 0x6d8, FAKECNT 0x6e0, SPINOK 0x6e8, FWDCNT 0x730,
  DENYCNT 0x738, **BADSSNCNT 0x740** (new), DIAGCNT 0x1000, DIAGFAIL 0x1800,
  DIAGRCX 0x2000, DIAGRDX 0x3000. BADSSN block at stub+0xf0 (11-NOP pad
  0xe5-0xef). Thunk tail: jae@0x73 -> 0xf0; jb@0xf5 -> FWD@0xc1; lock inc
  disp patched at t+0xfb (rip-after 0xff).
- wine SSN numbering == the game's SSN numbering in practice (identity
  remap works: 0x18 allocs with rcx=-1/rdx=&base dispatched fine).
  win32u extent EMPTY under this wine (WLO/WHI = ffffffff/0) — win32k
  rets fwd via the ntdll-PE .pass path (win32k SSNs 0x1000+ dispatch
  through the same slot — run 74).
- The game's raw-syscall stubs + copy1 SSN resolver + magic
  0x8f674e5e100427a7 + table root [0x14b319ad8] + tamper byte
  [0x14b319acd] — SEE ARCHITECTURE SECTION. The stubs never ran in the
  derailed state (tamper=0, root=0).
- /proc/pid/mem reads of a STOPPED game are safe and fast (python one-
  liners); SIGSTOP does not disturb the game. The ucontext scan recipe:
  scan stack for RIP-greg (uc+0xa8) == target, gregs at uc+0x28, order
  R8,R9,R10,R11,R12,R13,R14,R15,RDI,RSI,RBP,RBX,RDX,RAX,RCX,RSP,RIP.
- Verify emitted stub arrays by hexdumping the built .so (python find of
  the 14-byte prologue 3d2c000000740f3d2d0000007523) — RUN 119's offset
  bug would have been caught by this.
- Artifacts: /tmp/d2_init_disasm.txt (init incl. alloc 0x1480ae461,
  stores 0x1480ae466/6d, test/je 0x1480ae474/7), /tmp/d2_alloc_wrapper.bin
  (0x1480b08c4 disasm source), /tmp/d2_alloc_stub.bin (0x1480ca69e raw
  syscall stub), /tmp/d2_copy1.bin (0x1480b1724 SSN resolver),
  /tmp/d2_v3live.bin (live engine page head). Logs rotated per run:
  /tmp/lpcemu.log.runNNN (run119 = my offset-bug storm, run120/122/123 =
  the decoded derailment, run121 = short-list SIGSEGV).
- md5 trail: 5b73d244 (session 21 end) -> f06d158e (BADSSN, broken offsets,
  run 119) -> 9203dfe5 (BADSSN fixed + STUBHEAL, runs 120-122) ->
  8ce287e6 (+ derailment snapshots, run 123) — DEPLOYED, in sync with repo.
- pkill -9 -f "Dungeons-WinGDK" returns -9 (kills own pgrep); rerun and
  verify with ps aux | grep | grep -v grep | wc -l == 0.
- COMMITTED: session 22 work in 4bca771 (lpcemu.c BADSSN+STUBHEAL+telemetry,
  d2 tools, handoff); lpcemu.so tracked in 21de584; upstream official repo
  merged in ebc34a2. Branch == origin/fix/dungeons2-shipping-exe, pushed.
  WORKING TREE CLEAN at session end.
