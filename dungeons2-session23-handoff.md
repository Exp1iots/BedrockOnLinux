# Dungeons II (BedrockOnLinux) — session 23 handoff
## (unit layer decoded statically; fail-path module at ~0x190cdb000 is the new lead)

Entry point doc. Background: `dungeons2-session22-handoff.md` (derailment
chain, game syscall architecture, runbook detail — superseded only where this
doc corrects it). Older docs kept for history.

## 1. Header — state of the world
- Branch `fix/dungeons2-shipping-exe`, repo
  `/home/marley/Nextcloud/Code/BedrockOnLinux`. Working tree CLEAN; everything
  through this doc committed locally, NOT pushed (user pushes or asks).
- Commits this session: `b07ca60` (session-22 handoff touch-up: stale
  "UNCOMMITTED"/"fork ~79 behind" markers fixed — upstream was already merged
  in `ebc34a2`), plus this handoff commit.
- Deployed artifact verified in sync: repo `lpcemu.so` ==
  `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
  md5 `8ce287e683cc9a72e6ca5a12e66f752a`.
- Commit discipline: upstream already merged (`ebc34a2`); do not commit or
  push without asking the user (established ritual: they say "pull and
  commit" / "ready to push").
- Environment at close: no game/wine/umu processes; 13 stray `d2_gp_watch.py`
  watchers from earlier runs killed (all confirmed exit -15). No game was
  launched this session — all work was read-only static analysis of existing
  artifacts.

## 2. Current state in one paragraph
The session-22 milestone stands: the game creates a real window
(`wmctrl` `0x06200003`, 657x400, FOCUSED) and survives 60s+ (14.5s tamper-sweep
death is gone); the remaining blocker is the main thread derailing ~80ms after
dthunk install into an eternal rip=8 fault spin (full chain decoded in the
session-22 doc: 43 BADSSN refusals → stack zeroing → execution at page+0x53 →
STUBHEAL → rets climb zeroed stack → rip=0 REPLAY amplification → rip=8 spin).
Session 23 decoded the unit layer statically from `/tmp/d2_dump.bin` (no new
runs): 49 syscall-wrapper "units" at 0x1480d7efc..0x1480da71c (stride 0xD6),
each resolving its SSN via copy1 with a unique magic, then jumping through
gate_ptr into our engine page. The most important new fact: **the 43 BADSSN
calls are almost certainly all 43 unit-gate attempts failing because copy1's
SSN table root [0x14b319ad8] = 0 (never built) — every unit's copy1 lookup
fails and hands garbage eax to the gate.** The dthunk is refusing correctly;
the disease is upstream (empty table), and the tamper-response code lives in
a module our dump does not cover.

## 3. The blocker, precisely
### Unit layer structure (fully decoded from one unit, all 49 identical in shape)
Each unit = one syscall wrapper (disasm source: `/tmp/d2_unit5.bin`, unit at
0x1480d7fd2, full table `/tmp/d2_units.txt`):
1. `push rbx,rcx,rdx,r8,r9,rdi,rbp; mov rbp,rsp; sub rsp,0x20; mov rdi,rsp`
   (rdi = scratch on stack) — syscall args preserved across the dance.
2. `movabs rcx, <magic>` (per-unit 64-bit key, e.g. 0x49a1bd1d59ad2258);
   `call +1/pop r10` trick; `call copy1` (0x1480b1724, the SSN resolver,
   binary tree keyed by the magic, root [0x14b319ad8]; failure sets tamper
   byte [0x14b319acd]=1 and returns -1); pop regs (rcx = caller's arg0
   restored).
3. Checker (entered via `jmp`): three integrity checks —
   a. `movzwq r10, [unit+7]` (the 4 bytes before the gate jmp; static bytes
      `38 04` → 0x0438) then `or r10,0xf0f0; cmp r10,0xf4f8`;
   b. `movzwq r10, [gate_jmp]` (must be `ff 25`) `or 0x1311; cmp 0x37ff`;
   c. the 0xd77f check: `r10 = [gate_ptr]; r10 = [r10]; shr r10,0x30;
      or 0x1725; cmp 0xd77f` — i.e. the UPPER DWORD of the first qword at the
      gate target must satisfy (v|0x1725)==0xd77f (bits ⊇ 0xC05A, ⊆ 0xD77F).
      Our trampoline already passes (verified live, session 21/22).
4. Pass path: `call +1/pop r10; sub r10,0x14; push r10; mov r10,rcx; ret` →
   **lands on the 4 bytes before the gate jmp and slides into
   `jmp [gate_ptr]` with rax = copy1's returned SSN and r10 = arg0** — the
   standard syscall ABI. The gate ABI is confirmed: eax=SSN, r10=arg0.
5. Fail path (any check fails): `call +1; jmp <target>` — **47 of 49 units
   jump into ONE shared module at 0x190cdb2ed + n*0xD6** (n = unit index,
   0x190cdb2ed..0x190cdc97f+); the other two jump to 0x18c0d74cc and
   0x17959898f. ALL these targets are OUTSIDE the 256MB dump
   (covers 0x140000000..0x150000000) — a runtime-mapped module, most likely
   the protection engine's own image. This is presumably where the tamper
   response lives (stack zeroing, thread kills, BeingDebugged canary of
   session 13-21 lore, and possibly the page+0x53 writer).

### Corrections to session-22 hypotheses
- **gate_ptr+3 has ZERO static references** (rip-relative and absolute scan
  of the whole dump). The +3 execution at page+0x53 is runtime-computed.
  New top suspect: the fail-path module (0x190cdb000 region) — it is the only
  code we have never seen. Secondary suspect: the pass-path `push r10; ret`
  with a corrupted r10 (r10 = retaddr-0x14; if the checker was entered via a
  corrupted return address, the ret target is garbage).
- **Session-22 next-step #2 (snapshot rcx as a command pointer) is MOOT**:
  rcx at the gate is just arg0 (the checker's `mov r10,rcx` exists to build
  the syscall ABI). Do NOT spend a build on FRCX. If snapshots are wanted,
  snapshot copy1's inputs/outputs instead (magic in rcx at its entry, eax at
  exit) — that directly measures the empty-table failure.
- ok=2162-2178 dispatches vs 43 BADSSN: consistent with ALL unit gates
  failing (root=0 → copy1 returns -1/garbage → BADSSN) while the ok traffic
  comes from lpcemu's own LPCH wrappers and other-thread wine waits that
  carry real SSNs. Not yet proven — the copy1 instrumentation below proves
  or kills it.

### Ruled out / dead ends (one line each)
- No static gate_ptr+3 reference anywhere in the image (scan + abs qword scan).
- Units do not compute +3: their pass path is unit-local (retaddr-0x14).
- The 0xd77f check does NOT fail on our page (verified live previously).
- Short LPCH list without D2_NOCONSOLE/D2_NOTERM = SIGSEGV at 2.9s (run 121);
  the long list is protective — never "simplify" it.

## 4. Concrete next steps (in order, with decision rules)
1. **Dump the fail-path module.** Launch (runbook below), find the game pid
   with the watcher, SIGSTOP, read `/proc/pid/maps`, find the mapping
   containing 0x190cdb2ed (also check 0x18c0d0000 / 0x179598000 regions),
   dump it with /proc/pid/mem (SIGSTOP + mem is SAFE; never ptrace).
   Disassemble 0x190cdb2ed onward with objdump. Decision rule: if that code
   writes [gate_ptr] / fixes rips to +3 / zeroes stacks / kills threads, the
   page+0x53 mystery and the tamper response are the same thing.
2. **Instrument copy1 (proves the empty-table theory).** With the game
   stopped early, patch the first bytes of copy1 (0x1480b1724) via
   /proc/pid/mem to stash [0x14b319ad8], rcx (magic), and returning eax into
   3 spare TDT slots (0x748/0x750/0x758 are free), then resume.
   Decision rule: if root==0 and eax==garbage at every unit call, the
   BADSSN storm is purely the empty table; if root!=0 with valid nodes,
   the failure is inside the tree walk — pivot to the builder.
3. **Make copy1 succeed.** Two candidate fixes, in order of preference:
   (a) find why init never builds the table (session-22 #4: init
   0x1480ae3ce derails before the alloc stores at 0x1480ae466; the
   table-builder is 0x1480adeec) and unblock it — this is the "real" fix;
   (b) if the builder needs something we can pre-seed, pre-build the tree
   ourselves from the 49 magics in `/tmp/d2_units.txt` (node format must be
   reverse-engineered from the builder/copy1 disasm in `/tmp/d2_copy1.bin`
   and the live dump first). CAUTION: patching copy1 or the table region may
   be hash-checked by other layers — verify with the unit checkers' behavior.
4. Only then revisit session-22 #3 (REPLAY suppression) and #5 (what the
   657x400 window shows — screenshot via `import`/`xwd` on DISPLAY=:0).
5. After the derailment is fixed: CONOUT$/AllocConsole path, lsass handshake,
   then the Blockintosh port.

## 5. Runbook (all verified; details in session-22 doc)
- Launch ONLY via tools.process.start background process (exact env, run 122:
  `D2_ACCEPT_ANY=1 D2_NOSTATIC=1 D2_NONULLPATCH=1 D2_LPCH_ONLY=2,b,c,1f,22,2b,54,55,57,73,74,81,a0,2c,53 D2_NOCONSOLE=1 D2_NOTERM=1 D2_WINEDEBUG=+seh,+server D2_ATTEMPTS=1 D2_LETALONE=1 bash d2_retry_launch.sh /tmp/d2_run_remapNN > /tmp/d2_runNN.out 2>&1`)
  + watcher `python3 -u /tmp/d2_gp_watch.py` (env D2_WRUN=NN D2_NONOPBREAK=1)
  as a separate background process. Kill watchers at session end (this
  session found 13 orphans). The launcher's "game pid" is the wine preloader;
  trust the watcher/monitor pid.
- NEVER ptrace the game (anti-debug kills it). SIGSTOP + /proc/*/mem
  read/write is safe. Logs hit GB scale — grep -m/head, never cat.
- Rebuild+deploy: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`,
  copy to `~/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`,
  verify md5 vs repo. Current deployed md5 8ce287e683cc9a72e6ca5a12e66f752a.
- Artifacts: `/tmp/d2_dump.bin` (256MB live dump, file offset = rva,
  VA = rva+0x140000000), `/tmp/d2_units.txt` (49 units: entry, magic,
  gate_jmp site, fail_jmp target), `/tmp/d2_unit5.bin` (one unit for objdump:
  `objdump -D -b binary -m i386:x86-64 --adjust-vma=0x<va> <file>`),
  `/tmp/d2_init_disasm.txt`, `/tmp/d2_copy1.bin` (resolver),
  `/tmp/d2_scan_ref.py` (rip-rel/abs reference scanner, numpy-assisted),
  logs `/tmp/lpcemu.log.run120-122`. pkill -9 -f "Dungeons-WinGDK" kills its
  own pgrep — use the /proc loop, then verify with ps | grep -v grep.
- Engine page 0x70000000, [0x7ffe0100]=page+0x16, gate_ptr [0x14ae76fe0],
  gbase [0x14ae76fe8], TDT layout — see session-22 KEY FACTS (unchanged).
