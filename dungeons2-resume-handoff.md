# CLI Agent Handoff: Dungeons II syscall-gate work — resume point

> **SESSION 5 UPDATE (2026-12-18): read `dungeons2-session5-handoff.md` first.**
> It supersedes the analysis below: the game DIES ~15-90s in (the "poll loop"
> was a death loop on a NULL gate pointer [0x14ae76fe0]; older "stuck state"
> data was read from dead processes). lpcemu.c hook-gate + lsass spawn fixes
> are committed.

Read `dungeons2-cli-handoff.md` first for background (environment, original
crash, evidence). This file covers only the work done after that handoff.
State as of 2026-12-17 (late), branch `fix/dungeons2-shipping-exe`, commit
`f24d069` pushed to GitHub. Nothing else is committed; leave it that way
without the user's approval.

## SESSION 4 RESULT (2026-12-17, latest — read this first)

**Progress:** the ACP fixme spin is BROKEN and reproducible.
`D2_VC=1 D2_IMM_CALL=1 D2_FIX_TEB=1 D2_NODIAG=1 D2_NOWATCH=1 D2_NT_ACP=C0000008
bash d2_retry_launch.sh` (retry-until-ptr=0, ~1-3 attempts) launches the game
patched; `ntstub` byte-patches ntdll fn[2] (ACP) to `mov eax,0xC0000008; ret`.
Result: zero `NtAcceptConnectPort` fixme spam; the game leaves the spin.

**New blocker (fully diagnosed):** the game then enters a poll loop —
~11k wineserver calls/s, all `get_handle_fd(handle=fffffff0)` → INVALID_HANDLE
(verify with `WINEDEBUG=+server`), one thread at ~58% CPU, no window, runs
for hours. The chain:

1. Game calls **NtCreatePort** (legacy LPC) through its gate. Wine's
   NtCreatePort (ntdll.so+0x53ef0, this GE-Proton10-32 build) is a pure stub:
   `mov $0xc0000002,%eax; ret` — no fixme, no server call. Port creation
   fails; the game's port-handle out-variable keeps its initial value
   `0xfffffff0`.
2. Because NtCreatePort failed, the protection's VM goes off-script: the
   prelude that sets EAX=SSN never runs, EAX stays 0xC0000002 → masked SSN 2
   → NtAcceptConnectPort spin (the original symptom).
3. With ACP patched to fail fast, the game's poll loop surfaces: ACP (fast
   fail, invisible) + `NtWaitForSingleObject(0xfffffff0, timeout=0)`-style
   wait → the get_handle_fd flood.
4. Wine implements NO legacy LPC at all (NtCreatePort/NtListenPort/
   NtAcceptConnectPort/NtReplyWaitReceivePort/NtConnectPort all stubs
   returning 0xC0000002) and no ALPC (no NtAlpc* exports anywhere in the
   build). The game waits for a helper process, name compared against the
   UTF-16 literal "lass.exe" (built byte-by-byte at RVA 0x80ae5c1-0x80ae601;
   exact-match scan over Process32 snapshot, PID stored at 0x14b319ac8).
   A dummy `lass.exe` in the prefix did NOT satisfy it (scan compares at
   entry+0x2c in the game's custom struct layout, likely mismatching Wine's
   real PROCESSENTRY32W; and the LPC wait would still block).

**Decision needed (ask the user):**
- (a) implement minimal legacy LPC in Wine (ntdll + wineserver) — the "real"
  fix, a substantial project;
- (b) keep iterating game-binary patches to bypass the LPC handshake
  (unknown depth; the game's poll loop is obfuscated, no static callers of
  the gadget);
- (c) stop here / different approach (e.g. Win32 Steam build of the game).

**Porting to Blockintosh:** user wants this after a fix. Blockintosh fails
the same way (user confirmed); it presumably uses a similar Wine build, so
the LPC gap will hit there too.

**CRITICAL methodology change: do NOT ptrace the live game once it reaches
the poll loop.** The protection uses exception-based anti-debug: gdb /
single-stepping / (likely) PTRACE_SYSCALL kill the game within ~a minute
with `err:seh:call_seh_handlers invalid frame 00007FFFFE0FF728` →
`NtRaiseException ... unable to dispatch exception` → process death.
SAFE: `ps`/`/proc/<pid>/stat|io|syscall|maps|fd|mem` (read-only /proc/mem
reads of stack + globals worked great), `wmctrl`. Plain ATTACH/GETREGS/
DETACH sampling also survived but stop using it if possible.

**Useful /proc tricks (no ptrace):**
- `/proc/<pid>/syscall` — "nr arg0..arg5 sp pc" when blocked in a syscall;
  poll it to catch the loop (`0 0x6 0x... 0x40 ...` = read(pipe fd, buf, 64)).
- read stack via /proc/mem at sp → game return addresses (rva = v - 0x140000000):
  found 0x80ca6e8 (gadget call site) live.
- game globals readable: helper PID at base+0xb319ac8, gate entry
  [base+0xae76fe0], RNG seed base+0xb319c00, state machine
  base+0xae74400/0xae74404.

**Tool changes this session (uncommitted):**
- `d2_ntstub.py` — SIP gate now handles class 8 too (`D2_NT_SIP8`, default
  C0000005); layout: test edx,edx / jne / mov eax,s0 / ret / cmp edx,8 / jne
  (rel8 0x06 → relocated prologue!) / mov eax,s8 / ret / orig[0:0x17] /
  `jmp [rip]` → orig+0x17. NOTE: D2_NT_SIP must be SET for the SIP patch to
  run at patch time (d2_combo only calls patch_sip when D2_NT_SIP non-empty).
- `d2_combo.py` — ntstub hook now passes D2_NT_SIP8.
- `d2_retry_launch.sh` — rewritten for the current env (no trace+virtual, no
  D2_STUB_SIP, WINEDEBUG="fixme+err" overridable, log prefix arg). The old
  version on disk was the SIP-era one (would set D2_STUB_SIP + trace+virtual
  and write /tmp/d2_sip_runR*.log) — do not resurrect it.
- `d2_stub_ok.py` (table-pointer redirect) is CONFIRMED BYPASSED by the
  game's gate path; byte-patching the fn[] TARGETS is what works.

**Launch/cleanup:** `d2_retry_launch.sh` cleans up wine/umu/bwrap + stale
`bedrock-on-linux play` wrappers + /dev/shm/wine-*-fsync + minecraft.log*
between attempts. CAUTION: `pkill -9 -f 'd2_retry...'` kills your own bash
(-f matches the shell's own cmdline) — use the bracket trick. Delete
minecraft.log before runs; with WINEDEBUG=+server it grew 3.6 GB in ~5 min.

## Earlier root cause (superseded by Session 4, kept for context)

The game's protection layer executes raw `syscall` instructions (NT syscall
numbers). Under Wine these hit the Linux kernel: `NtAllocateVirtualMemory`
(SSN 0x18) behaves as `sched_yield`, returns 0, and the game reads that as
success-with-NULL-base, skips building its dispatch page at RVA `0xae76fe0`,
and crashes at `+0x80d82da` reading address 0. BOL's crash.txt and the
decrypted exe under `~/.local/share/bedrock-on-linux/logs/decrypted/` confirm.

Fix approach: patch the live game process to reroute gadget syscalls through
Wine's real NT gate at `0x7ffe1000`.

## Tooling (committed, WIP)

- `d2_syscall_gate.py` — verifies + patches the live process (needs ptrace;
  `d2_combo.py` spawns the launcher as a child so no sudo is needed, or run
  the patcher alone with sudo). Env toggles:
  - `D2_V1=1` — original strategy: replace whole 18-byte gadgets with
    `call [0x7ffe1000]; ret`, NOP the 49 trampoline `xchg [rsp],r15`s.
  - default v2 — keep gadgets byte-identical except `syscall; not r15`
    (5 bytes) becomes `e8 rel32` into a code cave holding
    `call [0x7ffe1000]; not r15; ret` (11 bytes; the `not r15` decrypts the
    return address — essential).
  - `D2_FIX_TEB=1` — widen each thread's TEB StackBase by 0x10000 (see below).
- `d2_combo.py` — runs `bedrock-on-linux play` as its own child, patches at
  image-map time, polls-widens TEBs while the process is frozen, watches for
  exit. `D2_NODIAG=1` disables BOL diagnostics.

## Patch site knowledge (build 1.2.2.0, base 0x140000000)

- 3 static gadgets, 18 B each, at +80CA6E4, +80CA7C2, +80CA835:
  `not [rsp]; xchg [rsp],r15; syscall; not r15; xchg [rsp],r15; ret`.
- Variant gadget +80CA8AB (10 B, tamper-sink tail after).
- movabs imm64 at +80AE524: the immediate IS gadget code copied to a runtime
  page; must be replaced with `call [0x7ffe1000]; ret` bytes.
- 49 integrity constants `cmp r10,0x97e7` must become `0xd77f` to match.
- 49 trampolines: `xchg [rsp],r15; jmp [rip+rel32] -> 0xae76fe0`.
- The game imports `AddVectoredExceptionHandler` — a VEH is part of the
  protection's exception-based control flow.

## TEB widening (works, verified)

The game runs protected code with `rsp` 8 bytes past the thread stack top and
expects the resulting AV to be caught by its handler. In this WineGDK build
the page above the stack is the read-only `apisetschema.dll` mapping, and
Wine's `call_seh_handlers` refuses frames outside the TEB stack limits.
`widen_teb_stacks(fh, pid)` scans rw mappings for TIB pairs (StackBase/
StackLimit exactly bounding a 1–64 MB rw region) and bumps StackBase by
0x10000. Verified: the `err:seh:call_seh_handlers invalid frame` error
disappears. TEBs found at `0x7ffc0008` and `0x6fffffcb5678`.

## Results matrix (all runs 2026-12-17)

| config | result |
|---|---|
| Original 103-site v1 patch (sudo, no diag, no widen) | init OK, table built, died 14 s at the SEH invalid-frame error |
| v1 + diag(+seh) + widen + xgameruntime DLL present | SEH frame check passed, but "Unhandled exception" — zero handlers called on the faulting thread |
| v2 (intact gadgets + cave stub) | init does not complete → null-table crash at 13 s |
| v1 + deterministic widen, xgameruntime DLLs removed | null-table crash again at ~11 s — patch appears ineffective |
| v2 + broken forever-freeze loop | survived 280 s but hung: no window, ~0% CPU |

## RESOLVED: why identical configs stopped reproducing (session 3)

**The game-dir `xgameruntime.dll` had been removed** by the earlier DLL
experiments (backed up to `/tmp/xgr-{game,sys32,root}.dll.bak` at
06:48–07:25) and never restored. With it missing, EVERY run — including the
byte-identical successful config — dies at the null-table check
(`+0x80d82da`) or spins single-threaded. Restoring
`/tmp/xgr-game.dll.bak` → `.../Binaries/WinGDK/xgameruntime.dll` brought the
row-1 behaviour back immediately (verified 2026-12-17 ~09:15). Keep the DLL
in the game dir; system32's copy alone is not sufficient.

Other new facts (all verified experimentally this session):

- **Gate race is NOT the problem**: at patch time (~0.2 s after image map)
  the syscall gate is usually fully installed (KUSD flag 0x7ffe0308 = 01,
  [0x7ffe1000] = valid ntdll.so dispatcher pointer). One run caught it
  half-installed (flag=01, ptr=0) — the watcher now polls [0x7ffe1000]
  (`syscall gate ptr` lines in the watch log) if this ever matters again.
- **NEW_CMP bug fixed**: the 49 integrity constants were only correct for
  the `call [gate]; ret` immediate (0xd77f). The `jmp [gate]` immediate
  makes the checked word 0x977f|0x1725 = 0x977a, so every default-imm run
  before the fix was tamper-flagged. `NEW_CMP_CALL`/`NEW_CMP_JMP` are now
  derived from the actual immediate bytes (`_new_cmp`); `D2_IMM_CALL=1`
  selects the old call form (still the default for v1 runs).
- **The stack-top AV is an upward stack-growth mechanism.** The protected
  code grows its stack UPWARD past TEB StackBase, one page at a time, each
  probe an intentional AV whose handler commits the page. In this Wine the
  page above the stack is the read-only apisetschema.dll mapping
  (0x7ffffec80000, 0x16000 bytes above the main PE stack).
- **mprotect route (works mechanically, wrong semantics)**:
  `gate.mprotect_above_stacks()` ptrace-injects mprotect (leader thread
  only, `_inject_mprotect`) to flip the region(s) above each stack to rw.
  Flipping one page moves the crash one page up (EC80008 → EC81008);
  flipping the whole region lets the game grow ~85 KB and then die on the
  now-deniable exception — the handler MUST run (it commits pages/builds
  state), so suppressing the probes derails init. Kept behind
  `D2_MPROTECT_AT` (also runs in-freeze); leave it OFF for normal runs.
- **VC2 static gadget (D2_VC=1) — the handler accepts the probe.**
  `VC_STATIC = not [rsp]; not [rsp]; call [0x7ffe1000]; ret; nop; nop`
  (first instruction is the ORIGINAL bytes, so the probe AV faults on the
  original `not [rsp]`; the double-not cancels on the normal path, giving
  v1's proven exit state). With D2_FIX_TEB widen + VC2 + xgameruntime:
  NO "invalid frame", NO unhandled probe exception — the game's handler
  accepted the fault (better than this morning's "zero handlers called").
  This is the furthest the probe/growth phase has ever gotten.
- **VB (D2_VB=1, keep not+xchg prefix) is WRONG**: drops the gadget tail,
  exits with [rsp]=A, r15=~RET — the game spins inside
  NtQueryInformationProcess with an encrypted r15. Do not use.
- The dynamic-gadget immediate: `jmp [gate]; nop` (tail call) matches the
  original `syscall; xchg; ret` semantics for the parked convention;
  `call [gate]; ret` (old v1) works with the trampoline xchgs NOPed.
  Both are implemented; D2_IMM_CALL picks the old proven form.
- Early freezes (<1 s after resume, all threads) kill the game — the
  0.05–0.5 s widen/mprotect windows are deadly. In-freeze (patch-time)
  and ≥2 s delayed operations are fine.

## Current best config and the remaining blocker

```
D2_VC=1 D2_IMM_CALL=1 D2_FIX_TEB=1 D2_NODIAG=1 python3 d2_combo.py
```
(xgameruntime.dll present in the game dir!)

Result: probe phase passes cleanly, then the game still never builds the
dispatch table — it reaches a trampoline-dispatch check
(`mov r10,[0x14ae76fe0]; mov r10,[r10]` at +0x80d82d3/+0x80d82da) with the
pointer still NULL, and dies there (or nondeterministically spins
single-threaded at ~100% CPU for minutes). The watcher's `dispatch table
ptr` line never leaves 0x0.

Next steps, in order:

1. **Why does the build never run under widen?** Without widen the table
   also doesn't build before the probe kills the game (probe fires ~0.07 s
   after resume today — the machine is much faster than yesterday's ~2 s).
   The build's first syscall (NtAllocateVirtualMemory, SSN 0x18) must go
   through a patched gadget or the probe handler. Set a ptrace hardware
   watchpoint (DR0/DR7 via PTRACE_POKEUSER) on 0x14AE76FE0 to learn whether
   the game EVER writes the pointer; if never, breakpoint the static
   gadgets (exec BP at 0x1480CA6E4) and log which gadget calls happen
   before the check runs.
2. **Sample the spin state** (`d2rip.py`, `d2regs.py` at the repo root; earlier sample showed a frozen RIP inside Wine's
   NtQueryInformationProcess with r15 = ~(game address) — i.e. a mangled
   gadget dance. If the spin shows the same under VC2, the dance state at
   the probe-resume path may need the `xchg [rsp],r15` tail preserved
   (byte budget: 18 B — not[rsp](4)+not(4)+call(7)+ret(1)+nops(2) has no
   room; consider a cave in the DYNAMIC page instead).
3. If the handler accepts the probe but the growth still needs real
   per-page commits, combine VC2 with the mprotect ONLY above the
   apisetschema region (the handler then commits the pages beyond it).
4. Wine-side fallback (handoff's preferred alternative): relax
   `call_seh_handlers`'s frame check in the GDK-Proton build to accept
   frames up to ~1 MB above StackBase; then plain v1 + widen should let
   every probe dispatch like on Windows.

## The old open puzzle — next steps (in order)

The first successful patched run cannot currently be reproduced: identical
configs now crash at the unpatched ~11 s timing, as if the patch never
executes, even though every write was verified to stick at write time.

1. Build a byte-watcher: re-read the patched gadget bytes (~+80CA6E4, 18 B)
   once per second from `/proc/<pid>/mem` while the game runs; log any
   change. Answers: does the protection restore its code?
2. If bytes revert: find the writer (ptrace watchpoint or breakpoint on the
   restoring code path); consider patching after the integrity sweep instead.
3. If bytes persist: diff the environment of the original successful run
   (~06:40, logs/minecraft.log.prev) vs now — BOL_DIAG, umu flags, prefix
   state. Note the successful run predated the xgameruntime DLL copies, the
   cave write, and the launch.py +seh edit (that edit was reverted before
   commit).
4. VEH question: does the game register its vectored handler under Wine?
   ptrace breakpoint on kernel32!AddVectoredExceptionHandler, or a filtered
   +relay run, would answer it.
5. The game never loads xgameruntime under BOL (no `C:\xgr.log` ever) — the
   community Steam/Proton fix (mahirsn/Dungeons2_linux_fix) cannot help this
   GDK build on its own; the crash wall precedes it. DLL backups are in
   `~/.local/share/bedrock-on-linux/backups/xgr/` (the /tmp copies die on
   reboot).

## SESSION 4 — start here (after the Blockintosh comparison)

Committed and pushed through 40ef9cd on `fix/dungeons2-shipping-exe`.
The user rebooted into their Hackintosh to test Dungeons II under
**Blockintosh** (a Bedrock Launcher for macOS based on BedrockOnLinux).
First task of the new session: compare their handling with ours.

When comparing Blockintosh, look specifically for:

1. How they route the protection's raw `syscall` instructions (Wine's
   syscall gate at 0x7ffe1000, a kernel/ntdll patch, or something else) —
   our root cause: raw NT SSNs hit the Linux kernel.
2. How they deal with the upward stack-growth probe past TEB StackBase
   (the intentional AV + handler mechanism; we get it dispatched via TEB
   widening and accepted via the VC2 gadget's original `not [rsp]` fault).
3. Whether they ship/restore `xgameruntime.dll` next to the exe (its
   presence in the game dir is REQUIRED for our runs to progress at all).
4. Any Wine-side patches they carry (call_seh_handlers frame check
   relaxation would be the clean fix for the probe dispatch).
5. Their launch env vars / prefix tweaks that differ from BOL's
   (xgameruntime loading, GDK bits, wow64 settings).

Then continue with the "Current best config and the remaining blocker"
section above: the dispatch table at 0x14ae76fe0 is never built after the
probe phase passes; the config to resume from is

```
D2_VC=1 D2_IMM_CALL=1 D2_FIX_TEB=1 D2_NODIAG=1 python3 d2_combo.py
```

with xgameruntime.dll present in Binaries/WinGDK/ (restored and also
backed up under ~/.local/share/bedrock-on-linux/backups/xgr/).

## Environment notes

- Logs: `~/.local/share/bedrock-on-linux/logs/` (minecraft.log, proton.log
  when BOL_DIAG=1, crash.txt).
- Decrypted exe for static analysis:
  `~/.local/share/bedrock-on-linux/logs/decrypted/Dungeons-WinGDK-Shipping.exe`.
- Analysis scripts from the earlier session in repo root: `d2_xref.py`,
  `d2_disas.py`, `analyze_crash.py`.
- Leftover hung game processes can be cleared with `pkill -f Dungeons`
  (bracket a char class so the pkill does not match its own command line;
  killing by `pgrep | grep -v $$` PID list is safer).
- Session-3 ptrace samplers are committed at the repo root: `d2rip.py` /
  `d2regs.py` (RIP / full-register sampler, run as the game's ptrace
  ancestor or root). More diagnostics live in
  `~/.local/share/bedrock-on-linux/logs/d2-tools/` (Wine 10
  dispatch_exception source, VEH/TEB/gate pollers). All /tmp artifacts were
  persisted before the reboot: xgameruntime backups in
  `~/.local/share/bedrock-on-linux/backups/xgr/`.
- Pre-existing unrelated test failure: `tests/test_store_titles.py:676`.
- Do not commit or push without the user's approval.
