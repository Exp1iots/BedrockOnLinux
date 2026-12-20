# Session 53 decode notes (runs 444-446)

## D4DB acceptance (run 444/445) — CONFIRMED
- D4DB fabricated 0x80000004 (Dr0=site, Dr6=0xffff0ff1, Dr7=0x401) is ACCEPTED by the VEH:
  both 3/4 codes je 0x147ec80d2 (shared arm).
- Arm: format ctx+0xf8 (rip) + ctx+0xe8 → emitter 0x147e818a8; zero both; format ctx+0x60
  (Dr6) + ctx+0x108 → emitter again; zero; format ctx+0x70 (Dr7) → 0x147e82804; zero...
  → jmp 0x147ec8221 (nested-key block 0x147ec8392) → DR consume 0x147ec851b.
- Emitters 0x147e818a8 + 0x147e82804 are ENCRYPTED under wine (pages 0x147e81000-0x147e87000
  high-entropy; 541/768 blob pages still encrypted — selective on-demand decryption).
  Windows decrypts them before first DR delivery; wine never reached them pre-D4DB.
- Emitter faults: 0x147e818a8 starts f5 e7 d2 → OUT (privileged) → #GP at 0x147e818a9 →
  SIGSEGV rip=147e818a9. 0x147e82804 → garbage data reads (rip varies, e.g. 147e82806).
- VEH decline path 0x147ec97a3: lazily allocates state obj [0x14b312860] (0x1480ac824(1)),
  sets state byte via 0x147ed0204(1) → observed 1; returns (state==0) ? 1 : 0.
  With state=1 the opmap not-found path (0x147ec8def) returns rbx-2 = -1 =
  EXCEPTION_CONTINUE_EXECUTION with ctx unchanged → refault storm.
- Storm mechanism confirmed: deliver → decline/continue-exec → refault same rip forever.
- FIX (committed cca7ae9): D4EMIT — fault with rip inside blob 0x147e00000-0x148100000
  whose [rsp] ra is inside VEH body 0x147ec7c00-0x147ec9950 → unwind (rip=[rsp], rsp+=8,
  rax=0). D2_NOD4EMIT=1 kill switch. Run 445: all 5 reached emitter calls skipped cleanly
  (ras 147ec814e/81cb/8218/82aa/833e), no storm, flow advanced.

## DR consume tail (0x147ec851b) — decoded
- ctx->Dr7(+0x70)=0x400; Dr6(+0x68) &= ~0xf, btr 13/14/15; Dr0-3 (+0x48..0x60) = 0.
- cmp rip against r9/rdi (the matched DR) → je 0x147ec97ff (marker ctx: rip=rsi=0,
  +0x98/+0xa0=rbx, post-processor 0x1480b08a0, read back repaired rip, 0x1480c4978 resume).
- Resume-at-site semantics: after consume, execution resumes AT the canary → the d4 then
  EXECUTES → #UD (c000001d) → the opmap branch (the "second phase" / real handler).

## Opmap branch (c000001d) — fully decoded (0x147ec86ca..)
- 0xC6000097-shape check first (0x43ef6190d94233b0); jne → decline.
- c000001d path: rcx = ctx->rip; if 0 → 0x147ec8764. If [rip]==0xb0f (bytes 0f 0b = ud2!):
  ctx->rip += 2 → post-processor → resume. Else → 0x147ec8764.
- 0x147ec8764: map B [0x14b3128b8] must be non-null; r12b = *rip (trap byte); if 7 → d67.
- Map C [0x14b3128c0] (the "trap set") lower_bound(rip): NOT FOUND (rdx==head) → 0x147ec8d67
  → also walk map B → if also absent: 0x147ebff10 + orl -1 marker; state byte → return
  rbx (state==0) or rbx-2=-1 (state!=0) → STORM for unregistered sites.
- FOUND exact key: node = mapC node; rbx=[node+0x140] lock obj → 0x1480c4978(lock,0);
  verify [node+0x20]==rip else 0x147ec8adf; lock xadd [node+0x138],1 (refcount);
  if old!=0 → 0x147ec8a15 (skip handler); if 0 → call 0x147f9f90c(rip, node).
- Handler 0x147f9f90c: node+8 != 0 → lock [0x14b3185e8] via *[0x148226b00]; lookup
  [0x14b3185e0] registry by rip (0x147f9f644); iterate tree calling 0x147fa0158(key,0);
  unlock *[0x148226af8]; epilogue __security_check 0x148071110.
- After handler: r15 = [node+0xa0] + [node+0x20] (handler region + key); more node fields
  (+0x00,+0x10,+0x130), 0x147ec9e94, nested counter [0x14b319c00], RNG 0x1480b0640.
- Custom code branch (0xC6000096-shape 0x43ef6190d94232a6): requires [rip]==0x6cf3
  (f3 6c = rep insb, #UD); word from ctx+0x88 → table [0x14b312900] via 0x147ebf9c0;
  call *slot(word, ctx+0xb0, ctx+0x80); then ctx->rip += 2 (0x147ec8660) → post-processor
  → resume. Table live: [0x14b312900]=0x7fffff6a0ed0 (allocated; entries unseen).

## Node layout (MSVC tree): +0x00 _Left, +0x08 _Parent, +0x10 _Right, +0x18 _Color,
## +0x19 _Isnil, +0x20 key. Container = ptr to {head}; root = head->_Parent.

## Run 445 sequence (pid 41506)
1. D4DB #1 @147e8c130 → accepted (5 D4EMITs) → post-processor → resume at site.
2. Second #UD @147e8c130 → d4tab dn=2 → D4SKIP +2 (the c000001d second phase NEVER ran).
3. Flow ran real code (0f85 jnes) to call gate: 0x140f5a2c0: mov ecx,0x63; call 0x144d642f0
   (encrypted region, whole page ciphertext). #UD op=60 @144d642f0 → c000001d delivery →
   declined (map C has no key) → D4SKIP +1 → AV @144d642f1 → c0000005 → state-byte
   continue-exec → 2.1M+ VEHDEL storm. Same terminal blocker as run 442.
- desc cells: [f0]=0x147e00000 (blob base), [f8]=0 (size 0 — empty desc table).
- dthunk ok=0 throughout (DRM NtCreateFile thunk never ran).

## Next steps
1. Walk map C keys in a live run DURING/AFTER registration (correct layout this time).
   If 0x147e8c130 / 0x144d642f0 present → change lpcemu: after a D4DB acceptance at a site,
   let the NEXT #UD there deliver c000001d (opmap branch) instead of D4SKIP.
2. If keys absent → find/decode the node builder in the registration body (the regi-armed
   int3 sites L1res/FIND1/FB/REGB/ITER/INS2 at 0x147ebe0xx-0x147ebf5xx are in that area) or
   plant nodes gate-side: key=rip, +0x138=0, +0x140=lock obj, +0xa0=handler region — decode
   0x147ec8838+ continuation machinery to learn the minimum valid node.
3. The call gate needs the region 0x144d642f0 DECRYPTED (the handler's job). A skip can
   never fix it — the whole page is ciphertext.
4. Anti-debug state byte [0x14b312860]→*obj = 1 (set on first decline). It converts every
   unhandled code into a continue-exec storm. Consider whether the gate should keep it 0
   (write via gate) — NOT done (poison lessons: don't over-manipulate DRM state).

---

# Session 53 part 2 (runs 448-454) — D4C1D landed; map C root cause found

## Bugs found + fixed (commit 0c47efb)
- D4C1D v1 (run 447): flag never SET (arming missing). v2 armed correctly but the
  arm-match branch only PRINTED and fell through: the D4DB block below sees the same d4
  bytes with g_vehd_drs already consumed → re-delivers 0x80000004 → accept → resume-at-site
  → refault → re-arm → infinite D4DB loop; c000001d was UNREACHABLE by fall-through.
  Fix: deliver c000001d INSIDE the branch (vehd_deliver + return), bypassing D4DB.
- wrap_NtTerminateThread logged EVERY call. Run 452's wedged boot spun it ~380k/s
  (wine thread-exit retry loop, caller 0x7f0310674fca, handle=-2 code=0) and filled /tmp
  (tmpfs=RAM) twice. Throttled: first 50, then every 65536th. Root cause of the spin
  itself not pinned (harness + chain died); suspect hook_orig_by_ssn(0x53) returning 0
  in an early-boot/stub-trashed window → wrapper returns c0000001 without terminating →
  caller retries. If it recurs: map the caller from /proc/pid/maps BEFORE killing.

## Launch protocol discovery (this environment)
- Launch bash calls that return INSTANTLY (no `cd <repo> &&` prefix → different job
  control) get their children killed by tool cleanup: harness died 3x with 0 bytes of
  output (452-v1, 453). The CANONICAL line (`cd /home/marley/Projects/BedrockOnLinux &&`)
  reliably hits the 30s tool timeout and the setsid'd tree SURVIVES. Always use the
  canonical line verbatim; expect the timeout; verify with pgrep.

## Run 454 — the milestone sequence (pid 57115), key log: /tmp/lpcemu_454_key.log
1. `D4DB #1 rip=147e8c130 -> 80000004` — VEH accepted (again).
2. 5x `D4EMIT` (ras 147ec814e/81cb/8218/82aa/833e) — encrypted emitters unwound.
3. `D4C1D #1 rip=147e8c130` — the second-phase c000001d DELIVERED to the opmap branch.
   The VEH ran the full chain: custom-shape check → map B → map C lower_bound.
4. `D4SKIP #1 rip=147e8c130 -> 147e8c132 (delivery #2 declined)` — map C lookup: NOT
   FOUND → not-found path returned -1 (state=1) → continue-exec → refault → arm clear
   → bounded skip +2. NO storm from the canary. EXACTLY the designed backstop.
5. `D4SKIP #2 rip=144d642f0 -> 144d642f1 (delivery #3 declined)` — call gate #UD (op=60)
   also declined → AV @144d642f1 → 1.9M+ VEHDEL storm (same terminal as 442/445).
   => BOTH D4C1D outcomes are now proven reachable; the decisive answer is: MAP C EMPTY.

## Map C root cause — trees exist, ZERO nodes, inserts never ran
Live tree walk (pid 57115, d2_cells.py + inline MSVC walker):
- opmap [0x14b3128b0] cont=7fffff6a0ca0 → head=root=sentinel, count=0
- mid   [0x14b3128b8] cont=7fffff6a0c30 → count=0
- trapset [0x14b3128c0] cont=7fffff6a0d10 → count=0
Session-52's "populated with real arena blocks" = containers allocated, not nodes.
Custom table [0x14b312900]=0x7fffff6a0ed0 (allocated, entries unseen). State obj
[0x14b312860]=0x7fffff6a0b40 (byte=1 after declines). Guard [0x14b3128e0]=1.
desc [f0]=0x147e00000 [f8]=0. nested counter [0x14b319c00] nonzero garbage-ish.

Regi probe census (run 454): L1res, REGB, ITER, INS2 NEVER HIT. Sequence observed:
K64 #1 (arg2 EMPTY, arg1=path prefix) → DQFAIL #1 (DQFAIL-WIN wrote base=140000000
size=bdeb000 to stack struct @7ffffec7ed28) → AFSTAT #1 (dat opens SUCCEED, h≠0,
st=0) → FIND1 #1 rax=0, **lookup name rdx=''**, nameobj {ptr=7fffff6a1780, len=0,
cap=115, buffer holds path residue} → FB #1 rax=0 (fallback also fails) → flow leaves
the regi chain. REGB (registration block 0x147ebf4c9) never entered → INS2 (insert
call 0x147ebf558) never called → map C empty. Same FIND1/K64 shape in run 445
(preserved log) — pre-existing degradation, not new.

FIND1-locator object (0x14a494080, len=168): [0]=0x1480b1b24 (DRM code ptr in the
L1res/query module), +0x40 = the SHA-256 K constant table. FIND1's "lookup" is a
HASH-based name comparison; the empty name hashes to nothing → no match.

## Desc-cell inconsistency (open question)
DQFAIL-WIN wrote {base=140000000, size=bdeb000} into the out-struct, but the cells
read 147e00000/0 — the values of LPCEMU's own early `desc-seed` line
(`[8f0/f8] <- 147e00000/0 (was 0)`, fired BEFORE the DQFAIL hit). Either the caller's
copy never landed, or a later DRM pass re-derived the cells from the seed values
(feedback echo). The seeded f8=0 (size) is itself suspect — 0/0 cells are the known
RVA-rebase poison (run 282/310 lesson).

## Next session plan (priority order)
1. Resolve the desc-cell echo: dump cells at every regi hit; find the writer. Fix the
   lpcemu desc-seed to write the REAL shape (base=0x140000000 image, size=0xbdeb000
   as DQFAIL-WIN computed, NOT 147e00000/0) — the 0-size cell feeds the degraded name
   chain. Poison rule: change ONLY these two cells, no other DRM state.
2. Trace WHO should supply K64's arg2 (the second path component; the fmt '%ls<016e>%ls'
   branch) — from the string chain / dat content. The dat opens succeed now (AFSTAT
   h≠0); the name chain should be buildable from real dat content.
3. If the name chain repairs, verify REGB/ITER/INS2 fire and map C gains nodes
   (tree-walk after registration). Then the d4 canary's c000001d should find its key
   and call handler 0x147f9f90c → continuation [node+0xa0]+[node+0x20].
4. Gate-side planting remains the fallback (needs 0x147ec8838+ continuation decode
   first) — but NOTE: the handler does bookkeeping (registry iter, security-check);
   whether it DECRYPTS the call-gate region 0x144d642f0 is unknown. The DRM's own
   insert path (step 3) remains the only mechanism that can plausibly decrypt it.
5. Boot flakes persist (446/448/449/450/451 wedged pre-registration, deny=0/1, state=S,
   some with the NtTerminateThread storm, some silent CPU spin). Rerun on flake; the
   canonical launch line + pgrep verify is the recovery. /tmp check: `df -h /tmp`.

