# Dungeons II — Session 5 handoff (lpcemu / VEH syscall gate)

Branch `fix/dungeons2-shipping-exe`. Goal: get the GDK build running under
BedrockOnLinux via the `lpcemu.so` LD_PRELOAD emulation library; afterwards
port everything to Blockintosh (fails the same way there).

## Fixes landed (lpcemu.c; rebuild+deploy with
`gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl` and copy to
`~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`)
1. **spawn path bug** — wine64 derivation appended `files/bin/wine64` after a
   path that already ended in `/files` (doubled segment) → silent execl fail.
   The fake `lsass.exe` helper now spawns reliably (check wine pid via proton
   winedbg `info process`, typically ~0x118).
2. **HOOK GATE BUG (major)** — the hook thread gated on maps containing
   "Dungeons-WinGDK-Shipping.exe", but the game image maps as
   `/dev/shm/bol-* (deleted)`; the string NEVER appears in the game's maps.
   **The table redirects never applied to the game in any prior session.**
   The gate now also matches `/dev/shm/bol-`. Hooks verifiably install.
3. VM wraps added (NtAllocVM 0x18 / NtFreeVM 0x1e / NtProtectVM 0x50).
4. One-shot stack scan in `emu_NtAcceptConnectPort` (fires when out-ptr <=
   0x10000) — the syscall dispatcher runs on its own stack
   (0x7ffffe000000-0x7ffffe100000); caller chain found: `[+0x20]=0x148072290`,
   `[+0x80]=0x1480ca6e8` (gadget).
5. SIP probe (`NtSetInformationProcess(NULL,0,buf,4)`) faked to SUCCESS
   (logged once); ACP per-iteration logging gated to 20 lines.
6. Channel page mmap at 0x7fff00003000 (RW) in `hook_all`.

## ROOT CAUSE (established this session)
**The game's syscall-gate pointer `[0x14ae76fe0]` is NULL from process start
and never becomes nonzero** (watched live at 5 Hz for a full run). Tree root
`[0x14b319ad8]` = 0 too. Code bytes intact (self-check bytes @0x80d8ad5 and
gadget @0x80ca6e0 verified live == dump).

Chain: raw `syscall` → SIGILL → game VEH (rva ~0x80eaea0, filters
c000001d/c0000096) → re-dispatch 0x80d8a94 → integrity self-checks (pass) →
gate check `r10=[0x14ae76fe0]; r10=(r10)` → **NULL deref → AV → VEH → retry
forever**. One thread spins (ACP(0x1,0,NULL,0,0x7fff00003000,4) +
SIP(NULL,0,buf,4) probes) ~8–14M iterations, then all threads exit; the game
dies ~15–90 s in.

Verified no-ops (tested live, no behavior change): emu ACP → SUCCESS; SIP
probe → SUCCESS; helper pid 0x118 written to 0x14b319ac8; mmap of
0x7fff00003000.

## VEH syscall gate map (rva, base 0x140000000)
- Gadget 0x80ca6e0: `pop rdx; mov rcx,r10; notq [rsp]; notq [rsp];
  call *0x7ffe1000; ret` — the game is wine-aware, calls wine's dispatcher.
- SSN getter table ~0x7a02100: `mov eax,N; ret` with wine SSNs
  (0x02=AcceptConnectPort, 0x18=AllocateVirtualMemory, …).
- Re-dispatch 0x80d8a94: save regs → tree lookup 0x80b1724 (magic keys
  0x8f674e5e100427a7 / 0xa7829e3d7570c21b; root [0x14b319ad8]; miss sets flag
  byte [0x14b319acd]=1) → self-checks own code bytes → gate ptr check:
  `(u64)[0x14ae76fe0]` deref, high16 must == **0xCA5A** ((hi|0x1725)==0xd77f)
  → fail: `jmp 0x190cdbea1` (garbage → AV → VEH → the death loop); pass:
  0x80d8ae7 thunk chain → gadget.
- VEH SSN adjuster 0x80b179c: NtMajorVersion==10 (KSH 0x26c; wine=10 OK) &&
  NtBuildNumber>=18362 (KSH 0x260; wine=19045 OK) → `or 0x44` else `or 4`.
- KSH offsets per wine wdm.h: NtBuildNumber@0x260, NtMajorVersion@0x26c.

## NEXT SESSION — start here
Gate INIT rva 0x80ae381–0x80ae6d7 (lsass scan at 0x80ae579; allocs gate page
"0x1000/0x3000/4" and stores the pointer at 0x14ae76fe0) RUNS (QSI calls
observed) but never stores the pointer.
1. Disassemble 0x80ae381–0x80ae579 (pre-scan part) from a fresh
   `/tmp/d2_dump.bin` (mapped-regions dump from the live game) and find the
   failing precondition before the alloc/store.
2. Check whether d2_combo's static-site patches (d2_syscall_gate.py
   verify_and_patch, VC2: `syscall; not r15` → cave
   `call [0x7ffe1000]; not r15; ret`) touch the init's early path — with
   [0x7ffe1000]==0 (the "ptr=0 GOOD STATE" lottery), patched sites call NULL.
   Try D2_V1/D2_VB/D2_VC modes, or run WITHOUT d2_combo entirely, and see if
   the gate pointer ever becomes nonzero.
3. Last resort: lpcemu pre-installs a fabricated gate page (first QWORD
   high16 = 0xCA5A + trampoline code). Prefer making the game's own init run.

## Infra notes (verified this session)
- Launch via background process only:
  `bash d2_retry_launch.sh > /tmp/d2_lpc_runN.log 2>&1`, env `D2_LPCEMU=1`.
  ptr=0 lottery ~30–50 %/attempt; "no ptr=0 run in 6 attempts" = relaunch.
- Cleanup in two steps (pkill matches own shell): kill `/proc/*/exe`
  wine|umu|bwrap; then `rm /dev/shm/wine-*-fsync* logs/minecraft.log*
  /tmp/lpcemu.log /tmp/lpcemu_probe.log`.
- lpcemu.log / minecraft.log reach 10–25M lines during the loop — use
  `grep -m`/`head`, never `cat`.
- Disassembly: dump mapped regions of the live game (EIO on unmapped holes)
  to a file, slice to temp file, `objdump -D -b binary -m i386:x86-64
  --adjust-vma=0x140000000+off`. (`--start-address` with binary input
  silently yields nothing.)
- Gate-ptr watcher pattern: poll `/proc/GPID/mem` @0x14ae76fe0.
- Globals 0x14ae74400/04 (=5/0x2e) are a cpuid feature detector at
  rva 0x8071140 — red herring, constant on every machine.
- The game DIES ~15–90 s in; older "stuck state" analysis was on dead
  processes.
- winedbg: use proton's own binary with WINEPREFIX=compatdata/pfx (the host
  winedbg spawns a second wineserver session on the prefix).
- Logs: minecraft.log (wine), /tmp/lpcemu.log (emu), /tmp/lpcemu_probe.log
  (constructor probes), /tmp/lsass_spawn.log, /tmp/d2_lpc_runN.log (launcher).

## User context
- No commits/pushes without user approval. After BedrockOnLinux works: port
  everything to Blockintosh (confirmed to fail the same way).
