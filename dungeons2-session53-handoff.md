# Dungeons II session 53 handoff — approach B landed end-to-end; the opmap branch is reachable but map C is EMPTY (root cause: the registration's FIND1 lookup runs with an empty name, so the REGB/ITER/INS2 insert chain never fires)

## Goal & constraints (unchanged)
Branch `fix/dungeons2-shipping-exe`, repo `/home/marley/Projects/BedrockOnLinux`.
Milestone: make the first d4 at 0x147e8c130 succeed through the DRM's VEH/thunk; then
console/stdio wiring, lsass handshake, rendered frame (software Vulkan, unsized),
Blockintosh port. NEVER open sign-in UI (the store account is linked; if anything asks for
sign-in, stop and tell the orchestrator). Never ptrace the game; /proc/pid/mem reads are safe.
Logs: grep/tail only, never cat. Cleanup: `python3 d2_harness.py --cleanup-only` ALONE, then a
SEPARATE pgrep sweep. `rm -f /tmp/d2_server_*.log` after every run (2GB tmpfs). Launch line
(CANONICAL — see launch lesson below): `cd /home/marley/Projects/BedrockOnLinux && nohup setsid
env DISPLAY=:0 python3 d2_harness.py NNN --skip-preflight --env D2_NOIDENT2=1 --env
D2_NOSTATIC=1 --env D2_REGINT3=1 --env 'D2_REMAP2=85=NtCreateFile,74=NtCreateFile,
17=NtQueryInformationFile,6=NtReadFile,15=NtClose,40=NtSetInformationProcess' </dev/null
>/tmp/d2_h_NNN.out 2>&1 &` — launch in its OWN bash call, expect the 30s tool timeout (that is
the SURVIVABLE path), verify with pgrep. Build: `gcc -shared -fPIC -O2 -pthread -o lpcemu.so
lpcemu.c -ldl`, deploy to
`/home/marley/.local/share/bedrock-on-linux/proton/GDK-Proton-xuser/files/lib/lpcemu.so`.
Commit as work completes. Next run = 455.

## POISON LESSONS (standing, sessions 45-52 + new this session)
1. **Do NOT over-allow info-query services in REMAP2** (54/63/245/17/39 poison). The DRM only
   progresses when its queries FAIL and it falls back to internal defaults. D2_NOIDENT2=1 stays
   in the launch line.
2. **Seeding identities must be exact-name** (40=NtSetInformationProcess; wrong name idles boot).
3. **NEW (run 452): unbounded per-call logging can eat /tmp (tmpfs = RAM).** A wedged boot spun
   wrap_NtTerminateThread ~380k/s and filled /tmp twice in minutes. Now throttled (first 50,
   then every 65536th). When adding LOGF on hot syscall paths, throttle from the start.
4. **NEW (this environment): the launch bash call MUST be the canonical line verbatim.** Launch
   calls that returned instantly (I dropped the `cd <repo> &&` prefix twice) got their children
   killed by the tool's cleanup — the harness died 3x with 0 bytes of output (452-v1, 453).
   The canonical line reliably hits the 30s timeout and the setsid'd tree survives.
5. **NEW: D4C1D-style branches must deliver, not fall through.** The D4DB block below any
   d4-rip branch re-delivers 0x80000004 whenever g_vehd_drs is consumed (run 452 postmortem:
   infinite D4DB accept/resume/refault loop). Deliver inside the branch and return.

## SESSION 53 (runs 443-454, commits 5f3dc2d..0c47efb)
- **5f3dc2d**: session-52 handoff doc.
- **79bf72a (D4DB)**: fabricated 0x80000004 at d4 sites (Dr0=site, Dr6=0xffff0ff1, Dr7=0x401),
  one-shot DR stamp consumed in vehd's sigreturn path. Run 444: ACCEPTED by the DRM VEH
  (both 3/4 codes je 0x147ec80d2). Decoded the accepted-arm: it unconditionally calls two
  TRACE EMITTERS the DRM leaves encrypted under wine (0x147e818a8 → OUT #GP;
  0x147e82804 → garbage reads) — the D4EMIT unwind (below) handles both.
- **cca7ae9 (D4EMIT + d2_cells.py)**: fault with rip in the blob whose [rsp] ra is inside the
  VEH body 0x147ec7c00-0x147ec9950 → unwind (rip=[rsp], rsp+=8, rax=0); D2_NOD4EMIT=1 kill
  switch. Run 445: all 5 emitter calls skipped, no storm, flow advanced. d2_cells.py reads the
  DRM state cells live (`python3 d2_cells.py <pid>`).
- **0c47efb (D4C1D v2 + NtTerminateThread throttle)**: after a D4DB acceptance at a site, the
  NEXT #UD there delivers c000001d ONCE (the opmap branch's input), delivering IN-BRANCH
  (fall-through would hit the D4DB block again — see poison lesson 5). Bounded: one declined
  delivery, then the D4SKIP backstop resumes +2 (d4 is 2 bytes).
- **Run 454 (pid 57115) — the milestone sequence, key log /tmp/lpcemu_454_key.log:**
  `D4DB #1 @147e8c130` accepted → 5x D4EMIT unwound → `D4C1D #1` delivered c000001d → the VEH
  ran the full opmap chain (custom-shape check → map B → map C lower_bound) → NOT FOUND →
  declined once → `D4SKIP #1 -> 147e8c132` (bounded, NO storm from the canary) → flow advanced
  to the call gate `0x140f5a2c0: mov ecx,0x63; call 0x144d642f0` → #UD op=60 declined →
  `D4SKIP #2 -> 144d642f1` → AV @144d642f1 → 1.9M VEHDEL storm (same terminal as 442/445).
  BOTH D4C1D outcomes proven reachable; the decisive answer: **MAP C IS EMPTY**.
- **Map C root cause (live tree walk, /proc/57115/mem)**: opmap [0x14b3128b0], mid
  [0x14b3128b8], trapset [0x14b3128c0] — all three containers allocated (session 52's
  "populated with real arena blocks") but ZERO nodes (root==head==sentinel, count=0).
- **Regi census (454 and 445 identical)**: K64 #1 (arg2 EMPTY — the fmt collapses to '%ls')
  → DQFAIL #1 (DQFAIL-WIN wrote base=140000000 size=bdeb000 into the stack struct) → AFSTAT #1
  (dat opens SUCCEED, h≠0, st=0) → FIND1 #1 rax=0 with **lookup name rdx=''** (nameobj
  {ptr=7fffff6a1780, len=0, cap=115}, buffer holds path residue) → FB #1 rax=0 → flow leaves
  the regi chain. **L1res, REGB (0x147ebf4c9), ITER (0x147ebf545), INS2 (0x147ebf558) NEVER
  HIT** → the insert loop never ran → map C empty. FIND1's "lookup" is SHA-256-based (the
  locator object at 0x14a494080 holds the K-constant table + a DRM code ptr 0x1480b1b24); the
  empty name hashes to nothing.
- **Desc-cell echo (open question)**: cells read f0=0x147e00000 f8=0 — exactly lpcemu's own
  early `desc-seed` values — even though DQFAIL-WIN wrote {base=140000000, size=bdeb000} into
  the out-struct afterwards. Either the caller's copy never landed, or a later DRM pass
  re-derived the cells from the seed (feedback echo). The seeded f8=0 size is itself the known
  0/0-cell RVA-rebase poison (run 282/310 lesson).
- **Boot flakes 446-453**: 446 STUCKPARK + corrupted dlseq; 447 ran the v1 D4C1D (flag never
  set); 448/450/451 wedged pre-registration (deny=0/1, state=S, 100% CPU spin, some with the
  NtTerminateThread log storm, some silent); 449 was /tmp 90% full; 452 = the storm run;
  453 = the launch-protocol casualty. Recovery = rerun with the canonical line + pgrep verify.

## THE CURRENT BLOCKER (the actual frontier)
The d4 mechanics are DONE: the fabricated-#DB delivery is accepted, the encrypted emitters are
unwound, the second-phase c000001d reaches the VEH's opmap branch and is processed correctly.
The canary's HANDLER cannot run because map C has no node for the site — and the DRM's own
insert machinery (REGB → ITER → INS2) never fires because the registration's FIND1 lookup runs
with an EMPTY name (nameobj len=0, K64's arg2=''). Downstream, the call-gate region
0x144d642f0 (caller `mov ecx,0x63; call` @0x140f5a2c0) stays encrypted — only the DRM's own
handler/decryptor can fix that page (a skip never can), so the name-chain repair is the load-
bearing fix, not gate-side node planting (that remains the fallback but does not decrypt).

## NEXT SESSION PLAN (in order)
1. Resolve the desc-cell echo: dump 0x14b3128f0/f8 at every regi hit (FIND1's probe already
   dumps them) and find the writer. Change lpcemu's desc-seed to write the REAL shape
   (base=0x140000000, size=0xbdeb000 as DQFAIL-WIN computed — NOT 147e00000/0). Change ONLY
   these two cells (poison rule: no other DRM-state manipulation).
2. Trace who should supply K64's arg2 (the second path component; fmt '%ls<016e>%ls'). The dat
   opens succeed now (AFSTAT h≠0) — the name chain should be buildable from real dat content.
3. If the name chain repairs, verify REGB/ITER/INS2 fire and map C gains nodes (tree-walk after
   registration; d2_cells.py + the MSVC walker in session53-decode-notes.md). Then the d4's
   c000001d finds its key → handler 0x147f9f90c → continuation [node+0xa0]+[node+0x20].
4. Fallback (only if the DRM path stays dead): gate-side node planting — first decode
   0x147ec8838+ (post-lookup continuation machinery) to learn the minimum valid node
   (key=rip, +0x138=0 refcount, +0x140=lock obj, +0xa0=handler region). NOTE: the handler does
   bookkeeping (registry iter 0x147fa0158, security-check epilogue 0x148071110); whether it
   DECRYPTS 0x144d642f0 is unknown — the DRM's own insert path (step 3) is the only mechanism
   that plausibly decrypts it.
5. Standing poison lessons 1-5. NEVER add 54/63/245/17/39 to REMAP2 without proof; keep
   D2_NOIDENT2=1; canonical launch line; throttle any new hot-path LOGF.
6. Then the roadmap: console/stdio wiring, lsass handshake, rendered frame, Blockintosh port.

## Key files / state
- lpcemu.c — committed through 0c47efb (D4DB + D4EMIT + D4C1D v2 + NtTerminateThread throttle).
  Key globals: g_vehd_drs/g_vehd_dr0/dr6/dr7 (~line 8060), g_d4c1d_rip/g_d4c1d_arm (8115),
  d4tab policy (8395-8465), D4DB block (8475-8500), c000001d delivery (8530).
- session53-decode-notes.md — full decode: VEH arms, DR-consume tail, opmap branch disasm,
  node layout, run 445/454 sequences, tree-walk evidence, next-session detail.
- dungeons2-session52-handoff.md — session-52 state (cascade completion, DR blocker, A/B choice).
- d2_cells.py (live DRM state-cell reader), d2_vehdump.py (VEH+blob dump; setsid nohup).
- Logs preserved: /tmp/lpcemu_454_key.log (run 454 decisive lines), /tmp/lpcemu_445.log (D4EMIT
  proof). Boot telemetry in /tmp/d2_h_NNN.out (dlseq lines: deny climbing = registration active).
- Addresses: VEH entry 0x147ec0058 → body 0x147ec7c00; 3/4 arm 0x147ec80d2; emitters
  0x147e818a8/0x147e82804; decline 0x147ec97a3; opmap branch 0x147ec86ca→0x147ec8764; not-found
  0x147ec8d67; handler 0x147f9f90c; DR consume 0x147ec851b; resume 0x147ec97ff; nested-key
  0x147ec8392; custom 0xC6000096 check 0x147ec85d2 (table [0x14b312900]); state obj
  [0x14b312860]→0x7fffff6a0b40; guard [0x14b3128e0]=1; desc f0/f8 [0x14b3128f0/f8]; trees
  [0x14b3128b0/8b8/8c0] (all count=0); nested counter [0x14b319c00]; d4 sites 0x147e8c130
  (bytes d4 04), 0x147e8c23f; call gate 0x144d642f0 (caller 0x140f5a2c0); encrypted canary op=60;
  game image 0x140000000-0x148226000; blob 0x147e00000-0x148100000 (541/768 pages encrypted);
  KUED 0x6ffffff40a90. Regi sites: L1res 0x147ebe043, FIND1 0x147ebe0b6, FB 0x147ebe0bf,
  REGB 0x147ebf4c9, ITER 0x147ebf545, INS2 0x147ebf558, DQFAIL 0x1480b04f4, MARCH 0x147ebdd2f,
  K2E 0x1480b1f3e, K64 0x1480b1f9e, LFAIL 0x1480b2016, AFSTAT 0x1480af6ff.
- win_context: Dr0-3 ctx+0x48..0x60, Dr6 +0x68, Dr7 +0x70, rip +0xf8, +0x80/+0x88/+0xb0
  (custom path), +0xe8/+0x108 (scrubbed trace fields).
- Wine SSN reference: 4=NtWaitForSingleObject, 6=NtReadFile, 15=NtClose, 24=NtAllocateVirtual-
  Memory, 25=NtQueryInformationProcess, 35=NtQueryVirtualMemory, 40=NtSetInformationProcess
  (wine ssn 0x1c), 44=NtTerminateProcess, 67=NtContinue, 85=NtCreateFile.
