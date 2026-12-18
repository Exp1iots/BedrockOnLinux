# Dungeons II session 34 handoff — ARENA RESERVED (size-signature grant); walk exits, AllocConsole fired; next: CONOUT$/stdio handles + lsass handshake

## Where we are
Branch `fix/dungeons2-shipping-exe`, repo `/home/marley/Nextcloud/Code/BedrockOnLinux`.
Everything below is COMMITTED (348dbdd). Runs 168-169 this session.
Deployed lpcemu.so md5 `6be13bb2d747c17a85e9d7012002ad08`
(build cmd unchanged: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`,
copy to `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
verify md5 both sides; NEVER pipe gcc into head).

**The allocator milestone is DONE.** Run 169: the arena retry-walk exited with a
sane granted base, the 16MB arena reservation exists in maps
(`0x1f96f951000-0x1f970952000`, first since session 33), dlseq advanced
2224->2243, and the armed console trampoline fired `kernel32!AllocConsole -> 1`.

## The two bugs fixed this session

1. **v1 fake-block cmp encodings were garbage (caught by sim, never run live).**
   The session-33 "fix" (D9->CB keeping the 4C prefix) decoded as `cmp rbx,r9`:
   0x4C = REX.W1R1B0, so ModRM reg field got +8 (r9) while rm stayed rbx. The
   intended `cmp r11,rcx` needs r11 as r/m (REX.B=1) and rcx as reg (R=0):
   **`49 39 CB`**. Verified with `as`: Intel `cmp r11,rcx` = `49 39 cb`;
   `4c 39 cb` = `cmp rbx,r9`. With the wrong bytes, `jae .adone` was always
   taken (rax=0x18 still live) — the fake could never fire. Lesson: hand-built
   REX prefixes for reg-reg cmps must be assembled and objdump-verified, not
   hand-decoded.

2. **The in-window grant was structurally unreachable (run 168: FAKECNT=0 at
   400M dispatches with ARENA_LO/HI armed).** The walk marches +0x1001000 per
   failure and had already escaped the 16MB window before the tails were
   patched — the packer decrypts the thicket mid-boot and ~1s of marching at
   12M/s is ~200GB. rbx never comes back (it only marches up), so an
   in-window test can never match again.

## The v2 fix: size-signature grant (position-independent)

The walk's alloc dispatches have an exact signature that does not depend on
the base: `*r9 == 0x1001000` (the wrapper's RegionSize cell — the walk loop
does `mov rdx,r14; mov rcx,rbx; call wrapper`, and the wrapper's NT call puts
&RegionSize in r9; only the walk uses size 0x1001000). On match the stub
**stores ARENA_LO into \*rdx** (the BaseAddress cell the wrapper returns as
the arena base) and returns STATUS_SUCCESS. The walk exits with the preferred
base no matter how far it marched (a marched candidate would be past the
47-bit limit = garbage). ARENAHEAL backs the span on fault.

Sim (`/tmp/d2_sim7.c` = header + `sed -n '3743,3911p' lpcemu.c` + main; ntcall
helper with register-var asm, engine page mmap'd at 0x70000000, gs mocked via
ARCH_SET_GS, sentinel re-set AFTER install because the builder overwrites
TDT_TAILJMP): five behavioral cases pass — walk-shape grants LO (status=0,
\*Base=LO, fakecnt+1, TAILN unchanged), term-deny c0000022, wrong-size falls
to wine (sentinel), escaped-march (base 0xdead0000c0000000) still grants LO,
null-base falls through. Stub len is now **0xBE** (was 0xC2) — guard updated.

## Run-169 facts (the mechanism worked exactly as designed)

- Game pid 2116047. TAILN climbed to 1,167,845,174 then FROZE; FAKECNT=1.
- **g3 (0x14b312898) = 0x1f96f951000 = ARENA_LO** — the walk's success store.
- dlseq 0x8b0 -> 0x8c3; arena `0x1f96f951000-0x1f970952000 (16MB)` in maps;
  harness view candidate (arena+0xfc8) = 0x1f96f951fc8.
- Console trampoline ARMED at +f80 (state=1, dlseq=2224) BEFORE the grant;
  `console: early kernel32!AllocConsole=0x6fffffebcbd4 -> 1` fired after it;
  console-task state var reset to 0 (create path re-runs).
- Game left ALIVE as a lab (harness reason=STALLED, i.e. idle-waiting).

**Reframed picture of the 12M/s flood:** it is the arena-WAITER loop making
argless syscalls (diag capture: rcx=TAILEXP, rdx=0, r8=0 — yield/delay shaped),
NOT the walk marching. Walk alloc attempts are rare (~1 per 1.17G dispatches);
the fake granted on the walk's FIRST post-patch attempt. The walk's allocs DO
carry r9=&RegionSize (the grant proves the size check passed on a real walk
alloc); the post-exit dispatch that showed r9=0x1f96f960000 was a non-alloc.

## New instrument: live .adone register recorder (diag, live-only)

SIGSTOP game -> overwrite stub .adone (stub offset 0x64 = PAGE 0x70000164 —
add 0x100 for TAILHEAL; the run-168 live-patch attempt failed on this) with
`mov [0x70000340],rcx; jmp 0x70000300; nop nop` and write a trampoline at
engine 0x300 recording rcx/rdx/r8/r9/[rsp+0x28]/[rsp+0x30]/[r9]/[rdx]/rsp,
then `lock inc TAILN; jmp [TDT_TAILJMP]`. SIGCONT, read slots, done. This is
how the stack-arg signature ([rsp+0x28]=0x3000 type, [rsp+0x30]=0x40 protect)
and the r9 truth were established. The diag is NOT in the .so — a fresh boot
has the clean v2 stub. Hexstrings for both patches are in the commit history
and the session transcript if needed again.

## Current state at close-out

- The lab (pid 2116047) survived with dlseq=2243 (frozen since the grant;
  utime creeping = light activity), console-task state var 0x14b3187c8 = 0
  (reset for re-entry; trampoline owns console alloc), diag recorder still in
  its live stub (harmless, live-only). **Killed at close-out**
  (`--cleanup-only`, 19 procs, /dev/shm clean) — run 170 boots fresh with the
  clean v2 stub (no diag patch).
- Run-168's game died on its own at ~220s mid-spin (no STUCKPARK/DERAIL lines;
  not investigated — the v2 fix eliminates that spin entirely).

## Next steps (in order)

1. **Run 170** (`python3 d2_harness.py 170`): watch dlseq past 0x8c3, the
   console-task state var, and lpcemu.log (grep trampoline/console/CONOUT/
   lsass from the offset file; never cat). Decision rule: dlseq moves past
   0x8c3 -> follow the new gate in the log; frozen at 0x8c3 -> read the
   walk-exit path (0x147ebdd58: `cmp [0x14b319c00],r13; jne 0x147ebddaf`)
   and what consumes g3 next.
2. **Section-view anchoring against the granted base**: the harness's view
   candidate = arena+0xfc8 (0x1f96f951fc8-shaped); check whether lpcemu's
   LPC/shm machinery logs anything now that the arena is real (session-33's
   "nothing logged" question).
3. **CONOUT$/stdio handles**: verify what the trampoline's AllocConsole path
   produced (handles visible to the game); then look for the lsass.exe
   helper handshake in the wine trace (minecraft.log, grep only).
4. Only if a later re-reserve with size exactly 0x1001000 appears: make the
   grant one-shot (after the first FAKECNT increment, fall through to wine).

## How much is left

- DONE: tails carry live wine SSNs; alloc path decoded; walk exits via the
  size-signature grant; 16MB arena reservation real (run 169); console
  trampoline armed + kernel32!AllocConsole fired returning 1.
- NEXT (sized — run 170 + watch/grep exists): advance past dlseq=0x8c3;
  CONOUT$/stdio handle wiring; lsass.exe helper handshake.
- LATER (unsized): a rendered game frame — depends on how much GPU/XALIA
  work hides behind the handshake.
- UNCHARTED (unsized, no estimate possible): the Blockintosh port — nothing
  beyond "port what works" exists; its size is unknown until a frame renders
  on Linux.

## Key offsets (unchanged unless noted)

- Engine page 0x70000000; TAILHEAL 0x100 (**stub len 0xBE**); TAILPARK 0x1d0,
  TAILDENY 0x1dc, TAILCNT 0x1e0, TAILN 0x1e4, TAILEXP 0x1e8, TAILJMP 0x1f0,
  TAILENTRY 0x1f8, PARKREG 0x200 (u64[7], ends 0x237 — diag recorder used
  0x300-0x366 + slots 0x340-0x380, live-only), TDT_ORIG 0x6a0, OKCNT 0x6c8,
  FAILCNT 0x6d0, LASTSSN 0x6d8, FAKECNT 0x6e0, FWDCNT 0x730, DENYCNT 0x738,
  ARENA_LO 0x748, ARENA_HI 0x750, DLSEQ 0xbf8.
- Game: walk loop 0x147ebdd20 (`add rbx,r14` @dd2f, march step = size = r14 =
  0x1001000; result store -> 0x14b312898; `je` back @dd56; exit path @dd58),
  wrapper 0x1480b08c4 (home slots: BaseAddress [r11-0x28], size [r11-0x20],
  type [r11-0x38]; NT call: r10=-1, rdx=&Base, r8=0 ZeroBits, r9=&Size, stack
  [rsp+0x28]=type 0x3000, [rsp+0x30]=protect 0x40; success path returns
  [rsp+0x30]-of-return = the BaseAddress cell), thicket 0x1480ca69e with
  patched tails @0x1480ca6e4/7c2/835, game globals 0x14B3128F0/F8/898(g3)/890,
  0x14b319c00 (walk-exit compare), state var 0x14b3187c8, gate_ptr 0x14ae76fe0.
- ntdll.so true load bias run 169 = 0x7cd9e7d18000 (disp 0x7cd9e7d58e1c,
  exp tables 0x7cd9e7db4280); exe base 0x140000000 (packed container, RE from
  live mem only).

## CAUTION (carried forward)

- The lpcemu.log +ms timestamps are uptime-like offsets (~38h), not wall-clock.
- /proc/pid/task/tid/syscall "running" proves nothing about kernel time.
- NEVER ptrace the game; SIGSTOP = freeze (always CONT in a finally); /proc
  mem reads safe; writes via open("wb",0).
- GB-scale logs: offset file /tmp/d2_lpcemu_offset_NNN.txt, read via
  `tail -c +OFFSET`, grep only. wine trace in
  ~/.local/share/bedrock-on-linux/logs/minecraft.log (grep, never cat).
- Stub offsets are STUB-relative (+0x100 for page addresses) — this cost one
  failed live-patch this session.
- Kill via `python3 d2_harness.py --cleanup-only` (the python /proc cmdline
  loop), never a bash case loop; remove /dev/shm/bol-* leftovers after runs.
