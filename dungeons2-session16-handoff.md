# Dungeons II — session 16 handoff (thunk storm fixed; gate_ptr integrity crash understood; run 78 survived 125s+, died in c0000005 terminate)

Read this, then session 13 for background. Supersedes session 5.

## State at end of session 16
- Dispatcher-thunk bugs FIXED and verified (runs 75-78): no terminate storm, no CPU burn, gate init completes, fake lsass spawns. lpcemu.so md5 1f2df05fbdb69d2c146d86e7a4af7265 deployed.
- Run 78 (D2_WINEDEBUG=+seh) survived **125s+** with OKCNT ~4.5M gate passes (~40k/s, last SSN mostly 0x43, fwd=131 static) — longest survival ever. Was killed by us at cleanup, but had ALREADY started dying: lpcemu.log tail showed repeated `NtTerminateProcess: caller=0x7a9d1ed39fca handle=0xffffffffffffffff code=c0000005` and threads down to 2 (main R, one nanosleep). No window (wmctrl), zero emu_Nt/LPC traffic — game never reached the lsass handshake.
- THE "NULL context cell" MYSTERY IS SOLVED: the 48 integrity-check sites read **GATE_PTR_ADDR 0x14ae76fe0 — the game's own gate_ptr cell** (see lpcemu.c comments ~line 950). Runs 75/76 crashed because gate_ptr was 0 at the first check (init churn zeroed it, preinstall refill lost the race). Run 78: cell held 0x70000050 (our +0x50 gate trampoline, first-qword magic 0xc37f|0x1725==0xd77f passes) from first poll — checks passed all run.

## Next steps (in order)
1. **Find the post-125s killer.** The c0000005 NtTerminateProcess storm at caller 0x7a9d1ed39fca (map that address to its module via /proc/pid/maps next run). Check /tmp/d2_seh78.log (extract via offset file /tmp/d2_mcl_offset78.txt) for the exception that started it. Candidates: a later tamper stage, a second integrity family, or OOM/resource.
2. **Blob dump fix**: /tmp/d2_blob_watch.py's 128MB read of 0x190c00000-0x191400000 always fails (unmapped hole; run 78 maps show NO 0x190c region — the fail-path blob at 0x190cdb645 is never mapped when checks pass). Rewrite to parse /proc/pid/maps and dump only mapped ranges, or drop this task — the fail path may be irrelevant now.
3. Watcher stat parsing is bogus (thr=7415013): st[19] after ') ' split is not num_threads — use st[17].
4. If game survives past ~190s: `DISPLAY=:0 wmctrl -l`, then lsass handshake iteration (emu hooks in place for SSNs 0x73/0x74/0x81/0xa0 etc., watch `grep emu_Nt /tmp/lpcemu.log`; lpc_ssn[] passthrough may need extending).

## Practical notes (verified)
- Launch (bg): `env D2_ACCEPT_ANY=1 D2_NOSTATIC=1 D2_NONULLPATCH=1 D2_LPCH_ONLY=2,b,c,1f,22,2b,54,57,73,74,81,a0,2c,53 D2_NOTERM=1 [D2_WINEDEBUG="+seh"] bash d2_retry_launch.sh /tmp/d2_run_remapNN > /tmp/d2_runNN.out 2>&1`. Cleanup: `bash /tmp/d2_cleanup.sh` (may need a follow-up kill -9 on d2_* watchers + Dungeons).
- Start `python3 /tmp/d2_blob_watch.py` (fix dump first) as separate bg process. Launcher "game pid" is wrong — trust the `peb found` pid from /tmp/lpcemu.log.
- NEVER ptrace the game; /proc/*/mem rw + SIGSTOP/SIGCONT safe. Logs 10-25M lines — grep/head only.
- Gate lifecycle: lpcemu preinstalls gate_ptr(0x14ae76fe0)=engine+0x50 only while it's 0; NOPs some init zero-stores; init stores its own gate_ptr later (flag=01). Run 78 run78.out showed `gate state at patch: flag=01 ptr=0000000000000000` then preinstall aimed it.
- BEFORE any commit: pull official BedrockOnLinux (fork 79 commits behind); ask first. Then port to Blockintosh.
