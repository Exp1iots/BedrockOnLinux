# Dungeons II session 51 handoff — tree was never broken; the blocker is the DQFAIL-zeroed path cells

## Goal & constraints (unchanged)
Branch `fix/dungeons2-shipping-exe`, repo `/home/marley/Projects/BedrockOnLinux`.
Milestone: make the first d4 at 0x147e8c130 succeed (NtCreateFile through the DRM's thunk);
then console/stdio wiring, lsass handshake, rendered frame (software Vulkan, unsized),
Blockintosh port. NEVER open sign-in UI (the store account is linked; if anything asks for
sign-in, stop and tell the orchestrator). Never ptrace the game; /proc/pid/mem reads are safe.
Logs: grep/tail only, never cat. Cleanup: `python3 d2_harness.py --cleanup-only` ALONE, then a
SEPARATE pgrep sweep. `rm -f /tmp/d2_server_*.log` after every run (2GB tmpfs). Launch:
`cd /home/marley/Projects/BedrockOnLinux && nohup setsid env DISPLAY=:0 python3 d2_harness.py NNN
--skip-preflight --env D2_NOIDENT2=1 --env D2_NOSTATIC=1 --env D2_REGINT3=1 --env 'D2_REMAP2=...'
</dev/null >/tmp/d2_h_NNN.out 2>&1 &` — launch in its OWN bash call (a combined sweep+launch call
collided once: the old watcher was still alive, the new harness died silently with an empty out
file). Build: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c -ldl`, deploy to
`/home/marley/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`.
Commit as work completes; PUSH when the d4 milestone lands. Next run = 309.

## THE MODEL RESET (all verified live in runs 306-308)
1. **The cookie tree is FULL — it was never stalled.** The "9 nodes"/"missing cookie
   0x8f674e5e100427a7" readings were a measurement bug: BFS from the handle followed node+8,
   which is the PARENT pointer; children live at +0 and +0x10. Node layout: {+0 left, +8 parent,
   +0x10 right, +0x19 in-tree flag, +0x20 key u64, +0x28 val u32}. A faithful simulation of the
   walk (0x1480b1724, with its sentinel header node key=0/flag=1) descends ~9 levels and HITS the
   storm cookie at node 0x7fffffae8dc0 with val 0x18 = NtAllocateVirtualMemory. SSNCNT=0 in run
   307: the ssnfix never fired because nothing misses.
2. **The DRM keeps its own complete {cookie -> wine SSN} table in the arena** — stride 0x40 at
   0x7fffffae8940: {cookie, ssn, 0, flags 8075_00XX_00080004, ptr1(root), ptr2, ptr3, end}.
   Flag lo32 variants: 0x00080004 = regular, 0x7e = chunk header, 0x00000004 = chunk tail;
   lo32 0x9d = ASCII string cell (excluded — one such cell, cookie 0x746174536e6f6974, is the
   text "tatSnoit" from a path string). 253 clean pairs, SSNs 0x06-0x102, cross-checked:
   NtCreateFile 0xb8afdc9c5b9995c3 -> 0x55, storm cookie -> 0x18, and every tree node with
   SSN>=6 matches. The 3 tree nodes with SSNs 1/2/5 (keys 0x6e8e../0x4541../0x2530..) are not in
   the table — they come from the ABI seed path and are already in the tree.
3. **ssnfix full table committed (c172bd4)**: ssn_seed[] = the 253 pairs; the table moved out of
   the page (16 entries max in 0x900-0x1000) to a dedicated RWX mmap at engine_page+0x10000
   (g_ssn_tbl, 0x2000 bytes = 512 entries); the stub's scan bound is now `cmp $0x2000,%edx`;
   SSNCNT stays at pg+0x8f0 (the watcher reads it there). The ssnfix is now a dormant backup —
   the tree hits everything the DRM has used so far.
4. **Allocs work**: ARENA_LO armed (0x1022a220000 in 307, 0xd1cb197000 in 308 — lpcemu
   fake-allocs the arena base; ARENAHEAL gate-segv fixes map the 16MB pages on demand, rip
   0x7bde71b9 = wine's memset). The 16MB arena = real, written, used.
5. **The deny storm decoded**: DENYCNT (pg+0x738) = the terminate guard counting the
   {NtQueryInformationProcess(0x19), NtWaitForSingleObject(4), NtTerminateProcess(0x2c),
   NtContinue(0x43)} cycle — the game's unhandled-exception/self-destruct loop, ~3.5K cycles/s,
   kept alive by lpcemu's terminate-guard (NtTerminateProcess/NtTerminateThread denied at the
   tail-heal stub, deny=2c/53). The d4 VEH declines (GATESKIPMISS/VEHDEL at 0x147e8c130) run at
   ~14/s — the crash-loop and the d4 storm are the same failure seen from two sides.
6. **Run 308 (+23=NtQueryVirtualMemory in D2_REMAP2 for the MemoryMappedFilename module walk at
   caller 0x1480b018b, class 2, base 0x140000000)**: no stage-level change. The walk queries are
   NOT what loops (TAILN=1; the G2LOG rawval=0x23 snapshot = a one-shot tail dispatch).

## THE CURRENT BLOCKER (the actual frontier)
The dat-open (AFSTAT site 0x1480af6ff, call -> wrapper 0x1480d99a0) fails c000001c with
CONSTANT garbage args in every run 306/307/308: iosb ptr rdx=0x80100080, unistr len=0xF7EF2E
(16253166). These are constants, not alloc artifacts — they are the DRM's
desc-query-failure fallback state.

**Smoking gun found**: the FIND1-nameobj cell (obj@0x7fffffae1780) holds the FULL exe path in
its buffer ('Z:\home\marley\.local\share\bedrock-on-linux\games\dungeons2\current\Dungeons\
Binaries\WinGDK\Du...'), cap=122, but **len=0** — the cell's length field was ZEROED. The dat
path is built from these path cells (the string chain, FIND1 at 0x147ebe0b6 / 0x147ebe043); a
zeroed len propagates a dead path into the dat-open unistr.

The zeroing = the DQFAIL path: the desc-query (wrapper 0x1480b0480, val 63 =
NtReadVirtualMemory reading the Windows Ldr module data) fails on wine BY DESIGN (run-295
poison lesson), and its failure handler zeroes the desc/path cells before the
desc-seed {0x147e00000,0} fallback. On Windows the query succeeds and never zeroes.

## NEXT STEPS (in order)
1. **Neuter the DQFAIL zeroing**: find the zeroing stores in the desc-query failure path
   (lpcemu.c already tracks DQFAIL — grep `DQFAIL` in lpcemu.c for the known site), NOP them,
   so the boot-time path cells (with the real Z: exe path, cap=122) survive into the string
   chain. Risk check first: verify what else the zeroing resets (a live dump of the cells
   before/after the DQFAIL beat, or a breakpoint-style regi probe on the store site).
2. Re-check the string chain: FIND1 (0x147ebe0b6) should then hit with the exe path; the dat
   path cell (r15 in the dat-open function, buf at +8, len at +0x10 — loaded after a 0xff-retry
   loop starting ~0x1480af57d) should carry '...\Splitmap-Shipping.dat' (the file EXISTS at
   .../WinGDK/Splitmap-Shipping.dat).
3. Expected cascade: dat-open succeeds -> registry record fills -> REGB/ITER/INS2 run ->
   the trap set [0x14b3128c0] and opmap [0x14b3128b0] populate -> the first d4 at 0x147e8c130
   finds its handler -> THE MILESTONE -> PUSH.
4. If the DQFAIL neuter alone is not enough, trace the desc-query's read target (what
   NtReadVirtualMemory reads: PEB/Ldr addresses) and consider serving Windows-shaped Ldr data
   from lpcemu (bigger job; only if 1-3 stall).
5. Do NOT allow info-query services in REMAP2 beyond what is proven needed: 23 was allowed in
   308 with no observed harm, but the 270-276 poison lesson stands for 25/54/63/245.
6. Then the roadmap: console/stdio wiring, lsass handshake, rendered frame, Blockintosh port.

## Key files / state
- `lpcemu.c` — ssnfix full table (c172bd4); REMAP2 swap + .probe from earlier commits.
- Run 308 lab ALIVE at last check: game pid 65943 (mid crash-loop), watcher /tmp/d2_watch308.log,
  /tmp/lpcemu.log (grep/tail only). The next session can inspect it live or clean it.
- Tree walk facts: walk 0x1480b1724; handle [0x14b319ad8]; sentinel = [handle] with key=0/flag=1;
  miss path (patched) 0x1480b177f -> jmp [pg+TDT_SSNSLOT]; hit = eax=[rdx+0x28]; the walk's
  exit conditions: rdx flag!=0, rdx.key<search, or rdx==start -> miss.
- Wine SSN reference (PE ntdll stubs, mov r10,rcx; mov eax,SSN at each export): 4=NtWaitForSingleObject,
  6=NtReadFile, 15=NtClose, 24(0x18)=NtAllocateVirtualMemory, 25(0x19)=NtQueryInformationProcess,
  35(0x23)=NtQueryVirtualMemory, 44(0x2c)=NtTerminateProcess, 67(0x43)=NtContinue, 85(0x55)=NtCreateFile.
  Parse recipe: export name table -> address-of-function RVA -> file offset via section mapping ->
  SSN = imm32 at off+4.
- The dat-open call site: 0x1480af6fa `call 0x1480d99a0`; args rcx=rbp-0x69 (handle out),
  edx=r12d, r8=rbp-0x51 (OA, len 0x30), r9=rbp-0x21 (iosb); OA.name = rbp-0x61 (a stack unistr
  built earlier in the function); the dat path object = r15 {buf +8, len +0x10}.
