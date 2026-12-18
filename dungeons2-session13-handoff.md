# Dungeons II (BedrockOnLinux) — Session 13 handoff

Branch `fix/dungeons2-shipping-exe`. Working tree has uncommitted changes to
`lpcemu.c` (engine-at-0x7ffe0100 redesign + diagnostics). Deployed
`~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`
md5 `762973e2273a6e86f127486f894d6b39`. **No commits made — pull the official
BedrockOnLinux repo first (fork is 79 commits behind), then commit.**

## ROOT CAUSE OF THE GATE-INIT FAILURE — FOUND AND FIXED

The game's gate init (rva 0x80ae381–0x80ae6d7) always worked mechanically:
tree scan → alloc 0x1000 (wrapper 0x80b08c4 → gadget 0x80ca69e → wine
dispatcher) → store ptr/base → keystream fill → write ONE trampoline at
`(hash & 0x1df)*8` → protect (0x80ca7ef) → `add [gate_ptr],rbx` (pointer
lands ON the trampoline, not page base) → `flag 0x14b319acc = 1` → lsass scan.

What was missing: **the protection engine pointer at `[0x7ffe0100]`**.
Every unit's pass path ends in `jmp [gate_ptr]` → trampoline
`call [0x7ffe0100]; ret`. Under wine that slot is 0, so every gated
dispatch NULL-faults, the game's VEH catches it, retries — the death loop.

**Fix shipped this session**: lpcemu builds the V3 remap page (sub-4GB mmap —
the stub's `movzx eax,[rax*2+disp32]` needs a 32-bit ABSOLUTE table address;
run 42 died proving this at `page+0x1d`) and pokes `page+0x16` into
`[0x7ffe0100]`. Verified installed + readback in the game process. After
this, the init **completes and stores its own gate_ptr** (`flag=01
ptr=1cde9502ed7c0000` at patch time) — the death loop from the old
sessions is gone.

Notes:
- 0x7ffe0000 (KUSD) is unmapped during the LD_PRELOAD constructor phase —
  install must retry from the preinstall thread (first attempts fail with
  EIO/ENOMEM; a later attempt's plain `mem_poke` succeeds).
- Do NOT override `gate_ptr` / do NOT NOP the store sites anymore. The
  preinstall thread now only: installs/refreshes the engine pointer, logs
  gate_ptr transitions, PEB housekeeping.

## REMAINING BLOCKER — anti-tamper sweep at ~+4s (next session's target)

Runs 49/51/53/54 all die the same way ~3.5–5s after monitor attach:

- crash: `0x80000003 in ntdll+0x10df0 (DbgBreakPoint)`, thread 0x13c, stack
  ntdll+0x10de4 ← kernel32+0x11509 (**BaseThreadInitThunk+9**) = a
  CreateRemoteThread-style breakin thread running `DbgUiRemoteBreakin`.
- That code int3s only if `PEB->BeingDebugged != 0`. The game **sets it to
  0x1e itself** (persistently; no debug attach involved — our
  NtDebugActiveProcess hook never fires). It is a deliberate canary, and
  `DbgUiRemoteBreakin` is used as a convenient int3 gadget = self-destruct.
  Zeroing it (D2_ZEROBD) does NOT prevent the death.
- The game actively **zeroes `[0x7ffe0100]`** ("engine slot churn: 0 ->
  repoke" every tick) and **kills our preinstall thread** (zero 2s
  heartbeats; thread alive only ~<2s after hooks install).
- Interpretation: a usermode tamper sweep finds something of ours and
  responds with the breakin self-destruct. Suspects, most-likely first:
  1. Our LPC fn_array redirects (protection verifies its syscall table).
  2. The engine pointer in KUSD (it wipes it — a kernel-installed engine
     would be invisible to a usermode sweep; ours isn't).
  3. Our ELF threads / lpcemu pages in the process.
  4. The fake lsass.exe failing a protection check.
  5. d2_combo remnants (immsite `48 b9 0f 05 4c 87 3c 24` is the INIT's own
     movabs gadget, not ours).

### Concrete next experiments
1. `D2_NO_LPCH=1` + engine: if the sweep still kills at 4s, the trigger is
   the engine/threads, not the LPC hooks; if it survives, move the LPC
   emulation somewhere the integrity check can't see (e.g. hook at the
   [0x7ffe1000] dispatcher boundary instead of fn_array).
2. Engine-only install from the constructor (no preinstall thread at all)
   to test the thread-kill theory; re-poke the engine slot from wherever
   still lives (e.g. inside the emu hooks once LPC traffic starts).
3. Neuter the self-destruct: patch ntdll PE `call DbgBreakPoint` at RVA
   0x10ddf (`e8 0c 00 00 00` → 5x NOP) via /proc/self/mem — ntdll PE may
   be writable there (only the game image was EIO). If the int3 never
   fires, watch what the tamper sweep does next instead.
4. Check whether the gate_ptr teardown (fl goes 0000 post-resume) is a
   normal retry pass or tamper response.

## Decoded facts (all from /tmp/d2_dump.bin, file offset = rva, VA = rva+0x140000000)

Full init disasm: `/tmp/d2_init_disasm.txt` (VA-adjusted objdump).
Unit4 disasm: `/tmp/d2_unit4.bin` region 0x80d82d3+.

- Unit dispatch: `mov r10,[0x14ae76fe0]; mov r10,[r10]` (trampoline qword);
  `shr r10,48; or r10,0x1725; cmp r10,IMM`. Original IMM 0x97e7 (passes with
  trampoline hi16 0x90c3); d2_combo IMM_CALL patches to 0xd77f (needs
  0xc37f). Pass: `pop r10; je 0x80d828b` → `call +0; pop r10; sub r10,0x14;
  push r10; mov r10,rcx; ret` → 4x nop → `jmp [gate_ptr]` → trampoline
  `call [0x7ffe0100]`. At engine entry: eax = obfuscated SSN (V3 table
  decodes), r10 = first syscall arg.
- V3 remap table (GATE_REMAP[512]) is the game's own private→wine SSN map;
  LPC SSNs {2,b,c,1f,22,2b,54,57,9e,a0,b8} are identity so they land on the
  hooked fn_array slots.
- Miss flag 0x14b319acd=1 is set ONLY by the SSN hash-tree lookup
  (0x80b1724, miss branch 0x80b177f) returning -1 — a lookup miss, likely
  benign; acc 0x14b319acc is set only at 0x80ae565 (init success); nothing
  byte-writes 0 to either (zeroing is via teardown paths / wider stores).
- helper_pid 0x14b319ac8: init's lsass scan = Toolhelp snapshot
  (0x80cb5b4 = CreateToolhelp32Snapshot(2,0)), Process32First/Next via
  0x807dcf7/0x80cb960/0x80cb970, UTF-16 "lsass.exe" compare at
  0x80ae603–0x80ae63d, stores PID at 0x80ae640.
- Init RNG nonce at 0x14b319c00 (128-bit, xmm paddq chain).

## Tools/state added this session (all in lpcemu.c, built + deployed)

- `direct_peek/direct_poke` — guarded MMU access (SIGSEGV guard,
  `gate_fault` chains foreign-thread faults back to wine's handler instead
  of longjmping through an uninitialized per-thread env — that bug wedged
  the game's threads against PTRACE in runs 45/46).
- Preinstall thread is a singleton (`preinstall_once`) — duplicate
  constructor instances were flapping gate_ptr in run 41.
- PEB discovery without a TEB: `scan_find_peb` (TEB self-pointer scan);
  `peb_housekeeping` logs BeingDebugged (zero only with D2_ZEROBD).
- Debug-API hooks, installed regardless of D2_LPCH_ONLY:
  NtDebugActiveProcess 0x8a (DENIED by default, D2_ALLOWDEBUG=1 passes
  through), NtCreateDebugObject 0xa6, NtRemoveProcessDebug 0xd4 — none ever
  fired, so no debug attach is involved in the deaths.
- NtCreateThreadEx wrap 0x85 — installed but NEVER fires: wine's thread
  creation does not go through fn_array. Thread-creation visibility needs
  a preload-intercept of ntdll.so's RtlCreateUserThread instead.
- Two-view theory DEAD: direct (MMU) == /proc/mem for gate_ptr in every
  probe (runs 41–54, `VIEW PROBE ok`).
- Dead ends this session: gate_ptr preinstall/override + D2_KEEPGATE
  (trips tamper checks), BeingDebugged zeroing (canary re-set, death
  unchanged), NtCreateThreadEx/NtDebugActiveProcess interception (never
  fire), 4GB+ gate page (table disp32 truncation, run 42).

## Launch/runbook (unchanged)

- Launch ONLY via background process:
  `D2_ACCEPT_ANY=1 D2_NOSTATIC=1 D2_NONULLPATCH=1 D2_LPCH_ONLY=2,b,a0,b8
  bash d2_retry_launch.sh /tmp/d2_run_remapNN > /tmp/d2_runNN.out 2>&1`
  (D2_KEEPGATE dropped this session — do not re-add).
- Monitor: `python3 /tmp/d2_init_monitor2.py` (separate background process;
  it finds the game by comm `Dungeons` + 0x140000000 mapping — the
  launcher's "game pid" from wine-preloader is a different pid, trust the
  monitor).
- NEVER ptrace the game; /proc/*/mem read/write is safe. Logs: grep, never cat.
- Rebuild: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`,
  deploy to `.../GDK-Proton-xuser/files/lib/lpcemu.so`.
- Cleanup between runs: kill loop over /proc matching
  `*d2_retry_launch*|*lsass.exe*|*d2_combo*|*wine*|*umu*|*bwrap*|*d2_init_monitor*`
  (exclude self), then `rm -f /dev/shm/wine-* /tmp/lpcemu.log`.
- Useful artifacts: /tmp/d2_init_disasm.txt, /tmp/d2_unit4.bin,
  /tmp/d2_miss_region.bin, /tmp/d2_dump.bin (256MB live dump),
  /tmp/d2_init_monitor2.py.

## After the sweep is beaten

lsass.exe helper handshake is next (fake helper spawns reliably; game's
Toolhelp scan + LPC protocol — emu hooks are in place waiting for traffic;
`lpc_ssn[]` passthrough list may need extending). Then iterate to a window
(`DISPLAY=:0 wmctrl -l`), port to Blockintosh, pull official repo, commit.
