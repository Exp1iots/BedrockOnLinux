# Dungeons II session 39 handoff — deny storm SOLVED at source level; VEH decline path fully mapped

Branch `fix/dungeons2-shipping-exe`. Previous: session 37 (superseded in parts, noted inline).
Environment: new VM, qemu64-class (no xsave) — the f4ec825 no-xsave delivery leg is REQUIRED, do not revert.
Delivery mechanism SOLVED and untouched: vehd delivers every game #UD to wine; win32u SSN forward (6913615) in.

## Milestone 1 — storm model proven (run 251 logs)

Across the ENTIRE boot, wine dispatched exactly ONE distinct exception:
`100001 x c000001d addr=0000000147E8C130` (grep of all 1.5M +seh lines in
`~/.local/share/bedrock-on-linux/logs/minecraft.log`). The 1f (0x147e8c0e4)
and 27 (0x147e8c124) trap bytes NEVER fired as exceptions — the storm thread
enters the pipeline at the d4 directly. Full cycle (all confirmed live):

    d4 trap 0x147e8c130 -> vehd -> wine dispatch_exception
    -> VEH 0x147ec0058 (= `jmp 0x147ec7c00` stub) returns 0
    -> SEH walk: game _XcptFilter handlers (return 1, does NOT stop this
       wine build's walk) -> base frame ntdll __C_specific_handler 0x170046290
    -> fp at ntdll .data 0x17009e010 -> kernelbase.UnhandledExceptionFilter
       (kernelbase+0x6bd90, live base 0x6fffffbf0000) verdict > 0
    -> NtTerminateProcess((HANDLE)-1, c000001d) at 0x1700462d0
    -> thunk denies (DL ring ssn=0x2c, DENYCNT++)
    -> NtContinue re-executes trap -> loop x100001 -> thread PARKS
       (dlseq frozen at 202334 — no new SIGILLs; the storm is over, the
       thread gave up after its 100001-attempt limit and sleeps).

So "the deny storm" and "the stuck trap cascade" are ONE thread, now parked.
There is no live gate traffic to fix — the fix must make the FIRST d4 succeed.

## Milestone 2 — VEH body traced end-to-end (run 252, tracer v3)

Tracer v3 (ring 65536, cap 1M, VEH ENTER marker, veh-exit after 16384
consecutive outside steps) captured all 64016 steps including the full body.
Commits with lpcemu.c.

## Milestone 3 — the decline path, exactly (live disasm + trace)

The VEH body (0x147ec7c00) decline chain for c000001d @ 0x147e8c130:

1. Prologue: r14 = EXCEPTION_POINTERS*; stack cookie magic 0x5f9e72401613;
   exception-code filter `rbx = (code ^ 0x21f7b0c8aca119c5) * 2` compared
   against 0x43ef619059423382 / 0x43ef61905942338c (custom codes 3/4 —
   never seen this boot). For c000001d: rbx = 0x43ef6190d94233b0, both
   compares fail; `test dl,dl; je 0x147ec85c8` taken (dl = 0 when the
   api-set state byte is 1).
2. State check 0x147ec7c46: lazy-create state860, `call 0x147ed0204(1)`.
   THE API-SET CHECK (see below) — returns 1 (found) — healthy path.
   `r13b = *state860; test r13b; jne skip; not r14` — state==0 would invert
   the EXCEPTION_POINTERS pointer (deliberate Win7 sabotage). state=1: fine.
3. Descriptor read 0x147ec7ced: `rdx = [0x14b3128f0]; r8 = [0x14b3128f8];
   r8 += rdx`, then a 4-iteration rebase loop over the trap's home slots
   (ctx+0x48/0x50/0x58/0x60): slots in [desc0, desc0+desc8) get
   `- desc0 + 0x140000000`. With descriptors 0 the loop is a no-op for
   pointer-valued slots. Body then builds a local blob (0x67, 0x2a0031...).
4. Trap-byte gate 0x147ec8764-0x147ec8786: `rax = trap rip (KEY);
   r12b = [trap rip]; [rbp-0x80] = r12b; cmp r12b, 0x7; je 0x147ec8d67`.
   **THE TRAP'S FIRST OPCODE BYTE MUST BE 0x07** for the direct op lookup.
   d4 != 0x07 -> fall to the registered-set walk.
5. Set walk 0x147ec878c: r9 = [0x14b3128c0] (the REGISTERED-TRAPS set),
   std::map/set walk keyed by the trap rip (0x147e8c130).
   **SET IS EMPTY (self-linked sentinel only) -> NOT FOUND
   -> `cmp rdx,[r9]; je 0x147ec8d67`.**
6. Op-map walk 0x147ec8d67: r8 = [0x14b3128b8] (the OP-HANDLER map),
   walk keyed by the trap rip -> **MAP IS EMPTY -> sentinel ->
   `cmp rdx,[r8]; je 0x147ec97a3` -> decline tail 0x147ec97a3-0x147ec98f4
   -> return 0 (ContinueSearch).** (Session 37's 0x147ec3c00 body address
   was an arithmetic slip; real body = 0x147ec7c00.)

The UNREACHED handling path (what a registered trap gets):
0x147ec8d38: `rax = trap rip; cmp [rbp-0x80], 0x17; jne 0x147ec8d4d;
mov byte [trap rip], 0x17; jmp 0x147ec8a1f` — else
`mov byte [trap rip], 0x06` — **the VEH PATCHES THE TRAP BYTE (a VM state
machine: d4 -> 06/17 ... -> eventually 07) then releases a mutex and does
the op-map lookup -> op found -> `call 0x147ebfc00` executes the op.**
The trace PROVED the decline path jumps 0x147ec87c6 -> 0x147ec8d67
(indirect), never touching the patch block, and the live bytes at
0x147e8c130 are STILL `d4 04 a6 0f 85 ff 00 00 00` (unpatched).

## Milestone 4 — WHY the tables are empty: the registration never registered

The ONLY writers of the op tables:
- INSERT1 0x147ebff10: 4 call sites, all INSIDE the VEH body
  (0x147ec8da9 -> opmap8b8, 0x147ec918c/0x147ec9340/0x147ec989b -> map8e8),
  all find-or-insert followed by `or dword [node],-1`. The style-B block
  (0x147ec8d73, insert-on-miss into opmap8b8) has NO inbound branches —
  dead in this build. So the VEH does NOT lazily register the d4.
- INSERT2 0x147ebfe00: callers 0x147ebf558 (INIT!), 0x147ec87d6/87e6
  (the set-found path), 0x147ec8e9b/8eab (body found-path).

**The INIT registers the traps** — in the init continuation (the function
0x147ebd86c, reached via its tail at 0x147ebdade):
- 0x147ebdc26: `xor ecx,ecx; call 0x1480b0a3c` (PEB walk -> ImageBase)
  -> `call 0x1480b0480(-1, ImageBase, &out, 0x18)` — a PBI + loader-list
  module walk (NtReadVirtualMemory of 0xc0-byte LDR entries, comparing
  DllBase == ImageBase) that produces the DESCRIPTORS:
  `[0x14b3128f0] = out.qword, [0x14b3128f8] = out.dword`.
- 0x147ebdd04: arena alloc `VirtualAlloc((desc0 + 0x2000 + desc8) & ~0xfff
  + 0x1001000, 0x1001000, MEM_RESERVE|COMMIT, RWX)` -> [0x14b312898].
  **THE 16MB RWX REGION 0x1010000-0x2011000 in /proc/pid/maps IS THIS ARENA
  — allocation SUCCEEDED -> descriptors were VALID (~0x8000/0x5000) at
  alloc time. They are 0/0 NOW (consumed/zeroized, or overwritten by a
  second init pass whose query failed).**
- 0x147ebdf5d: `AddVectoredExceptionHandler(1, 0x147ec0058)` -> handle at
  [0x14b312890]. RAN (the VEH is live).
- 0x147ebf4d0-0x147ebf558: THE TRAP REGISTRATION. Builds a local array at
  [rbp+0x240...] from a table at rsi (records 0x80 bytes; takes +0x10 and
  +0x90 of each), **adds desc8f0 to each non-null entry**, then
  `cmp [rbx],r13; je 0x147ebf5f0` — **SKIPS THE SET INSERT when the first
  adjusted entry is NULL** — else INSERT2 into set8c0 (0x147ebf558) and a
  big xmm copy loop (2 x 0x80 chunks) into the new node.
- The table at rsi comes from a chain of WIDE-STRING lookups in the
  continuation (0x147ebe006: rdx = [0x14b312440] = decrypted-data ptr;
  scans, 0x147e82fc0 / 0x1480b1ef0 / 0x1480b2400 lookups, one with a
  failure branch to 0x147ebe0bf `call 0x1480ca69b`). The source data at
  0x14ae6b630+ is ENCRYPTED at rest (reads as garbage); [0x14b3129c0]
  (a second data ptr) is ZERO.

**Net: set8c0 and opmap8b8 are EMPTY because the init's trap registration
produced nothing — either its decrypted table was empty (a decrypt/lookup
step failed under wine) or every adjusted entry was NULL (desc8f0 = 0 at
registration time in the LAST init pass).** The init demonstrably ran
TWICE (map8e8's object pointer changed 0x7fffff6c0ba0 -> 0x7fffff6c0920
between two reads mid-session), so later passes with a broken query can
have zeroed the descriptors and re-registered nothing.

## The api-set check (0x147ed0204) — DECODED, and it is HEALTHY

PEB module walk (gs:TEB+0x60 -> PEB; LDR InMemoryOrder list via
NtReadVirtualMemory), for each module FNV-1a-32 (basis 0x811c9dc5, mul
0x1000193, case-folded) over export names, comparing against
0x0b2dc38a8e4baecd; on match resolves the export, re-hashes the suffix
after '.' (api-set versioning). Result cached in [0x14b3131cc]:
2 = found, 1 = not found; returns (cache == 2). LIVE: cache = 2, resolved
fn cached at [0x14b315e30] = 0x6fffffee25c0 — **this is wine's
api-ms-win-core-path-l1-1-0.dll (Proton provides it). state=1 = the
healthy Windows-10 path.** The init's "unpack/hook" branch (state==0,
blob check `48 8b`, VP dance, hooking a wine ntdll data pointer at
0x6ffffffce040 to the direct dispatcher 0x147f9f449) is the WINDOWS-7
FALLBACK and is correctly NOT taken here. 0x147f9f449 (builds a CONTEXT
frame and calls the SAME body 0x147ec7c00) has ZERO callers in this build.

## PEB / process facts (proven, for future probes)

- PEB at **0x7ffd0000** (NOT the classic 0x7ffffffdf000 — that region reads
  zeros). ImageBaseAddress = 0x140000000, Ldr = 0x6ffffffa52a0.
- Loader list entry 0 = the EXE, DllBase == ImageBaseAddress -> the init's
  module walk WOULD succeed today. (So a CURRENT re-query should work; the
  failure was transient or order-dependent.)
- RWX regions: 0x1010000-0x2011000 (the DRM VM arena, 0x1001000 bytes) and
  0x70000000-0x70010000 (our engine page).
- The game's text (0x140001000-0x148072000) is r-xp, yet the VEH's patch
  write `mov byte [trap_rip],0x06` never faulted in the traced run — it
  was simply never executed (decline path skips it). Do not assume the
  text is writable.

## Key globals (all live-verified)

| addr          | meaning                                      | live value |
|---------------|----------------------------------------------|------------|
| 0x14b3128b8   | op-HANDLER map container (ptr to obj)        | 0x7fffff6c0c30, myhead 0x7fffff6c0c60, EMPTY |
| 0x14b3128c0   | REGISTERED-TRAPS set container               | 0x7fffff6c0d10, EMPTY |
| 0x14b3128e8   | second map (style-B inserts; body refs)      | obj ptr CHANGED mid-session (two init passes) |
| 0x14b312860   | state byte ptr (api-set found)               | -> 0x7fffff6c0b40, byte=1 |
| 0x14b3128f0/f8| descriptors {base,size?} for rebase+registration | 0 / 0 (were ~0x8000/0x5000 at arena alloc) |
| 0x14b312898   | VM arena base                                | 0x1010000 |
| 0x14b3128a8   | init refcount (lock add)                     | 1 |
| 0x14b312448   | init flag byte (tail writes r13b)            | 1 (writer r13 anomaly unresolved — non-blocking) |
| 0x14b312888   | init ptr (tail writes r13)                   | 0 |
| 0x14b3131cc   | api-set check cache                          | 2 (FOUND) |
| 0x14b315e30   | resolved api-set fn                          | 0x6fffffee25c0 |
| 0x14b312440   | decrypted-data ptr for string chain          | 0x14a40aad6 (data encrypted at rest) |
| 0x14b312890   | VEH handle                                   | set (VEH live) |
| 0x14b319c00   | VM RNG state                                 | 0x78275200d6274a35 |

Insert helpers: 0x147ebff10 (INSERT1, op maps), 0x147ebfe00 (INSERT2, sets),
0x147ebfc00 (find-or-create used by body found-path and init map8b0 store).
Mutex fns: 0x1480c4978 (enter), 0x1480c49ec (release).

## Next steps (in order)

1. **Trace the registration loop** (the decisive experiment): page-guard
   SIGSEGV single-step of 0x147ebf4d0-0x147ebf600 on a FRESH run (the
   init runs during boot; guard the FIRST page, step, restore) to see:
   rdi (entry count), the table at rsi (+0x10/+0x90 entries), the desc8f0
   addend at 0x147ebf51b, and which branch skips the INSERT2 at
   0x147ebf558. Also log 0x147ebe043/0x147ebe0b6 (the string-chain lookup
   results) — a failure there empties the table upstream.
2. Depending on findings: (a) fix the wine-side difference that breaks the
   decrypt/lookup chain, or (b) have lpcemu pre-register the d4 trap +
   opmap entry after init (node layout: key at +0x20, lock obj at +0x140 —
   copy the shape INSERT2 produces; feasible but fragile), or (c) if the
   descriptors are the break, re-run the module-walk query from lpcemu and
   restore [0x14b3128f0/f8] before the registration.
3. Do NOT bother with the trap-byte 0x07 alone: with an empty opmap the
   0x07 path still declines (walk -> miss -> 0x147ec97a3).
4. Then the original roadmap: console milestone (state-var re-run, second
   AllocConsole/CONOUT$, stdio wiring), lsass handshake, rendered frame
   (software Vulkan, unsized), Blockintosh port.

## Run state

- Run 252 lab ALIVE at analysis end: game pid 93091, /tmp/lpcemu.log
  11.2MB (tracer data inside, grep 'vehtc: S'), watcher /tmp/d2_watch252.log,
  deny=100000 pinned, dlseq frozen, thread parked. Cleanup before run 253:
  `python3 d2_harness.py --cleanup-only` ALONE, then a SEPARATE bracketed
  pgrep kill; NEVER one shell line mixing the cleanup pgrep and a plain
  d2_harness.py string.
- Runs consumed through 252; next run = 253. minecraft.log truncates on
  next launch — the 100001-count evidence lives in the log until then.
- lpcemu.so deployed md5 738d6e712ef05535b6340134d67b9cc3 == repo.
- Disasm dumps in /tmp: veh_tail.bin, veh_unpack*.bin, setwalk*.bin,
  reg1.bin, cont2.bin, body1.bin, statequery*.bin, q1-q3.bin, vehreg.bin,
  th1/th2.bin, vmhook.bin, prewalk.bin (all objdump-able with
  `--adjust-vma=<addr> -b binary -m i386:x86-64 -M intel`).

## Practical reminders (unchanged, all verified)

- Launch ONLY via the harness from an interactive bash:
  `setsid env DISPLAY=:0 python3 d2_harness.py NNN </dev/null >>/tmp/d2_harness_NNN.out 2>&1 &`
  (boot 45-75s; preflight writes /tmp/d2_lpcemu_offset_NNN.txt).
- Logs: grep/tail only, never cat. Never ptrace the game; /proc/pid/mem
  reads are safe. D2_VEHTRACE=1 arms the tracer.
- Build: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`.
  Deploy: cp to `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`
  + md5 verify.
- Engine counters (engine page 0x70000000): TDT_OKCNT=0x6c8, FAILCNT=0x6d0,
  LASTSSN=0x6d8, FWDCNT=0x730, DENYCNT=0x738, BADSSNCNT=0x740, DLSEQ=0xbf8.
- The store account is linked (user did it themselves) — NEVER open
  sign-in UI; if anything asks for sign-in, stop and tell the orchestrator.
