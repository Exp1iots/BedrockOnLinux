# Dungeons II session 52 handoff — registration cascade completes on wine; the blocker is the unset debug registers (instrumented-syscall return never armed)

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
Commit as work completes; PUSH when the d4 milestone lands. Next run = 443.

## POISON LESSONS (standing, from sessions 45-51 — re-verified this session)
1. **Do NOT over-allow info-query services in REMAP2.** The runs 270-276 matrix proved every DRM
   info call that succeeds with wine-shaped data poisons the cascade: val 54 (system module walk)
   -> dispatch trampoline 0x1480caf4e c0000005 storm; val 63 (Ldr walk) -> wine-garbage desc
   cells -> no arena; val 245 (suspend) -> frozen desc build; 17/39 stay denied too. The DRM only
   progresses when its queries FAIL and it falls back to internal defaults. D2_NOIDENT2=1 (the
   all-deny table) is in the standing launch line; only add a service to D2_REMAP2 when proven
   needed. Run-295 re-proved 63: the desc-query (wrapper 0x1480b0480) fails on wine BY DESIGN and
   its DQFAIL path is what seeds the desc.
2. **Seeding identities must be exact.** The seed table is val->name pairs resolved through the
   ntdll export scan; a wrong name for a needed SSN idles the boot (run 441: seeding 40 with
   NtSetInformationKey left the dthunk at ok=0/fwd=237 for the whole run). The DOMAIN MISMATCH
   logs in build_remap_table are the all-deny cross-check reporting EXPECTED divergence — not a
   poison.

## SESSION 52 (runs 433-442, commits a55cf63..fcbd5b6)
Context from the earlier 52-block commits (all live-verified):
- **a55cf63 (52b)**: the dthunk's `jmp [rip+disp]` is an INDIRECT jump — both disps now read
  TDT_FWDSTUB (pg+0x748). With forwarding working, the DRM's gate-page builder ran for the first
  time: it allocates its own cookie tree at 0x72000000, builds its walker into the kuser-slot
  page +0x800, and REBUILDS TDT_REMAP/TDT_REMAP2 with its own content (remap2[0x55]=0xaf55 sent
  the dat-open into the dispatcher's limit reject). Engine mapping grown 0x10000 -> 0x2000000;
  env seeds captured in g_reseed[] and re-applied from every beat (remap2_reseed).
- **04507f1 (361-363)**: stub reseed — the builder trashes the dthunk dispatch stub (0xa80) and
  cons trampoline (0xf00); snapshot each region the first beat its signature reads correct,
  re-apply every beat, keep the 0x7ffe1000 slot pointer aimed at the cons trampoline.
- **880d539 (396-405)**: landing-pad proxy v3 — the 0xE0000A00 un-relocated home-base
  continuation (the DRM per-ssn stub the encoded-return gate rets into) runs a contract-correct
  adapter: pad [rsp]=(stash+0xb) for the dispatcher's pop-minus-0xb epilogue, TEB+0x370 tables
  repair, r11=rdx, jmp *[TDT_ORIG]; stash block at pg+0x11040. Proven: NtClose (ssn 0xf) and a
  second dispatch run the real wine impl and return STATUS_SUCCESS to real DRM sites
  (0x1480ae6eb, 0x1480af366). Channel-hi page mmap at 0x7fff08000000 (DERAILREJECT storm fix).
- **0d257ea (412-425)**: STORMWALK (stray rax=0x2b impl-fault walks out via the outermost
  game-image stack value); C6-form C5SKIP; 48 8B skips fabricate dest=0. C5SKIP gated OFF by
  default (D2_C5SKIP=1 restores): run 412 proved the bc3 node fault delivery is HANDLED by the
  DRM — exception-based control flow; the VEHDEL log's bv=0 is a pre-delivery fp+0x200 read.
- **d5cca43 (431-432)**: D4SKIP deliver-once-then-skip per-rip for the d4 loop at 0x147e8c130
  (broke the 1.5M-delivery loop; flow advanced to new traps 0x147e8c23f and the exe's encrypted
  region 0x144d642f0); mem_peek returns 1/0, not a byte count (the ==2 length check never fired).
  DCLSKIP: never deliver faults with rip inside the decline callee 0x148071110..b00 — unwind one
  frame instead (delivering there recursed ~0x1fc0/level, stack death ~26s). regtc traces PG2
  fully — the resource-query chain (header scan 0x1480caa40, getters e8da/e91b/e975, failure jmp
  e9eb -> tail 92a) ran as silent passthroughs before, so the record loop — and with it the trap
  registration — never executed.

### Runs 437-442 (fcbd5b6) — the fixes and the breakthrough
1. **C5SKIP/C5SKIP2 decode-gap fixes.** The decoder now covers mod=00 register-indirect forms:
   REX.W 48 89/8B /r (3B) and the no-REX 32-bit 89/8B /r mod=00 (2B) / mod=01 (3B) forms; 32-bit
   loads zero the dest like the REX form. Run 437: the file-info wrapper's out store
   `mov [rbx],rax` at 0x1480aff6b (rbx=0xac garbage from the DRM gadget chain — the query
   SUCCEEDED, only the copy faulted; the old decoder matched only mod=01 so every repeat fell
   through to delivery and the KUED declined forever: 5.8M VEHDEL loop, stack intact). Run 439:
   the file-BASIC-info wrapper's `mov [rbx],eax` at 0x1480afffa (rsi/rdi out stores landed, only
   r9 was garbage). Run 440: the chain passed BOTH wrappers.
2. **remap2 names=0 retry fix.** build_remap_table now treats nfun/nnames==0 as not-ready
   (return -1). Run 438: a transient zero-content ntdll mapping was read, the old code fell
   through to SUCCESS with an EMPTY nstab — 0/5 ABI seeds, no env seeds, g_reseed empty, the
   beat loop never retried, and the gate refused everything (85/74/17/6/15 all denied) for the
   whole run.
3. **d5tab policy**: with 439/440 evidence, the one-shot-then-skip d5tab policy covers the new
   shapes at any image site.
4. **BREAKTHROUGH (run 440): the REGISTRATION CASCADE COMPLETES on wine.** Trap set
   [0x14b3128c0] and opmap [0x14b3128b0] populated with real arena blocks (op=4 x2, op=0x19,
   op=3 handler blocks live in the arena), and the DRM's VEH is properly registered in wine's
   VEH list — encoded handler 0x147ec0058 verified via wine's xor/ror magic.
5. **Blocker decoded**: the VEH accepts only 0x80000003 (int3) / 0x80000004 (single-step) and
   validates Dr0-3 against the blob range from the desc cells. The trap pipeline is HARDWARE
   DEBUG REGISTERS; the d4 opcodes (first at 0x147e8c130) are never-execute canaries that wine
   runs because the DRs are never set.
6. **Run 442**: the registration's refused dispatch (gate/regt S-sample ax=40 = SSN 0x28, class
   r12/r13=40 = ProcessInstrumentationCallback) is NtSetInformationProcess
   (ProcessInstrumentationCallback). This Proton's wine returns without installing (KUSD+0x2f8
   stays 0), so the DRM's syscall-return dispatcher never arms. Seeding 40=NtSetInformationProcess
   restores the 440 shape and lets DQFAIL-WIN write its cells (base=140000000 size=bdeb000,
   residue at 0x7ffffec7ed28). Run 441 (wrong name, lesson 2) idled the boot instead.

## THE CURRENT BLOCKER (the actual frontier)
The d4 canaries trap in wine as plain c0000005 (DEP/violation at rip=0x147e8c130 et al) because
the hardware DRs are unset, and the VEH declines them (GATESKIPMISS/VEHDEL). The DRs are never
set because the registration's instrumented-syscall dispatch —
NtSetInformationProcess(ProcessInstrumentationCallback=40) — is not implemented by this Proton's
wine: it returns without writing the instrumented-callback pointer to KUSD+0x2f8, so the kernel's
instrumented syscall-return path (which would re-enter the DRM's dispatcher after every syscall,
where it sets the DRs) never engages. The DRM's syscall-return dispatcher never arms.

Two candidate approaches for the next session (READ THE CODE FIRST, then CHOOSE ONE and state
the choice + rationale BEFORE implementing):
- **(A) Emulate the instrumented syscall return in the gate's dispatch tail**: capture the
  callback pointer from the ax=40 dispatch (the register block the DRM passes:
  ProcessInstrumentationCallback takes the callback address in rdx) and jump it after wine
  returns from the syscall — i.e. install the DRM's dispatcher as the post-syscall continuation
  in lpcemu's gate tail, the way the real kernel would with KUSD+0x2f8 set.
- **(B) Fabricate the DR context at delivery**: deliver d4 traps as 0x80000004 (single-step,
  STATUS_SINGLE_STEP) with a fabricated DR context — Dr0=site, Dr6=B0 (bit 0 match), Dr7
  enabled for Dr0 — so the VEH's validation passes. BUT FIRST decode the VEH's post-gate opmap
  lookup at 0x147ec7cd6 onward to learn exactly which shape it expects (exception code, Dr6/Dr7
  bits, rip relationship to the blob range) before fabricating anything.

## NEXT SESSION PLAN (in order)
1. Read lpcemu.c's gate dispatch tail and the ax=40 dispatch path (grep `ax=40`, `0x28`,
   `instrument`, the landing-pad adapter from 880d539). Decide A vs B; the closeout leans A
   (it fixes the ROOT CAUSE — every later registration step that depends on the instrumented
   return then works for free) but B is cheaper if the post-gate opmap lookup at 0x147ec7cd6
   decodes to a simple {code, Dr0..3, Dr6, Dr7} check. Decode 0x147ec7cd6 onward EITHER WAY —
   it is needed to verify A's tail shape too.
2. Implement the chosen approach in lpcemu.c, build, deploy, run 443 (standing launch line).
3. Success criterion: a d4 trap delivered as 0x80000003/0x80000004 ACCEPTED by the DRM's VEH
   (no GATESKIPMISS/VEHDEL decline at 0x147e8c130), the canary block executing its real
   handler (op=4 NtCreateFile through the DRM's thunk) — THE MILESTONE. Then PUSH.
4. If the DR validation needs the desc-cell blob range and it is zeroed: check DQFAIL-WIN's
   cells (run 442 wrote base=140000000 size=bdeb000) — the range may now be real.
5. Standing poison lessons 1-2 above. NEVER add 54/63/245/17/39 to REMAP2 without proof; keep
   D2_NOIDENT2=1 in the launch line.
6. Then the roadmap: console/stdio wiring, lsass handshake, rendered frame, Blockintosh port.

## Key files / state
- `lpcemu.c` — C5SKIP/C5SKIP2 decoder (mod=00 + 32-bit forms), build_remap_table nfun/nnames==0
  -> -1 (retry), d5tab one-shot-then-skip, D4SKIP/DCLSKIP, STORMWALK, landing-pad proxy v3
  (stash block pg+0x11040, adapter contract [rsp]=stash+0xb), stub reseed, g_reseed[]/
  remap2_reseed, DQFAIL regi site 0x1480b04f4, seed table (incl. 40=NtSetInformationProcess).
- Logs (grep/tail only): /tmp/lpcemu_440.log (regt G seg samples with map8b0/opmap8b8/set8c0
  pointers; DQFAIL armed), /tmp/lpcemu_441.log (wrong-name idle: fwd=237 forever), /tmp/lpcemu_442.log
  (regt S-samples ax=40 r12/r13=40 at rip=7f83fbb4642x; DQFAIL-WIN cells; then the 2.6M VEHDEL
  storm at rip=144d642f1, the encrypted-region canary — sampled every 1024th).
- Addresses: trap set [0x14b3128c0], opmap [0x14b3128b0], map8b0 0x14b3128b0, VEH handler
  0x147ec0058 (encoded), VEH post-gate opmap lookup 0x147ec7cd6 (UNDECODED — next step), first
  d4 canary 0x147e8c130, second 0x147e8c23f, encrypted-region canary 0x144d642f0, decline callee
  0x148071110..b00, KUSD+0x2f8 (instrumented-callback slot, stays 0), DRM blob
  0x147e00000-0x148100000, game image 0x140001000-0x148226000, wine ntdll base 0x6ffffff30000.
- Wine SSN reference (PE ntdll stubs, mov r10,rcx; mov eax,SSN at each export): 4=NtWaitForSingleObject,
  6=NtReadFile, 15=NtClose, 24(0x18)=NtAllocateVirtualMemory, 25(0x19)=NtQueryInformationProcess,
  35(0x23)=NtQueryVirtualMemory, 40(0x28)=NtSetInformationProcess, 44(0x2c)=NtTerminateProcess,
  67(0x43)=NtContinue, 85(0x55)=NtCreateFile. Parse recipe: export name table ->
  address-of-function RVA -> file offset via section mapping -> SSN = imm32 at off+4.
