/*
 * d2_sigret_test.c — offline rig for the vehd delivery mechanism question.
 *
 * Question: lpcemu's vehd_deliver rewrites the handler ucontext
 * (rip -> KiUserExceptionDispatcher, rsp -> a freshly built wine
 * exc_stack_layout below the faulting rsp) and returns; the kernel's
 * sigreturn should restore that.  In the game (runs 221-240) the rewrite
 * never took effect: the thread re-faulted at the same rip/rsp and the
 * VEH count never moved.  This rig replicates the exact rewrite against
 * a synthetic KUED, with NO game and NO wine, to settle whether the
 * sigreturn mechanism itself works on this kernel/libc.
 *
 * Phase 1: full vehd_deliver replica (rip+rsp rewrite, frame at fr).
 *          PASS = synthetic KUED -> my_dispatch sees code/rip, exit 42.
 * Phase 2 (run with arg "2"): rip-only rewrite (rsp untouched) — the
 *          derail_heal/STUCKPARK shape — separates "rip restore broken"
 *          from "rsp-to-fresh-frame broken".
 *
 * FAIL exits: 7 handler re-entered (sigreturn restored the ORIGINAL
 * context), 8 vehd_deliver refused, 5 fell out of ud2, 3 sigaction.
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ucontext.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef int32_t  s32;

#define VEHD_CLEAR 0x1000
#define VEHD_FR_SIZE 0x780
#define VEHD_CTX    0x000
#define VEHD_EX     0x4d0
#define VEHD_REC    0x4f0
#define VEHD_MFRAME 0x590

static volatile u64 g_kued;
static volatile int g_entries;
static int g_quiet;             /* suppress in-deliver logging (phase 3) */

void syn_kued(void);
void syn_kued2(void);

/* Wine win_context: rsp at 0x98, rip at 0xf8 (home[6] to 0x30, flags/
 * mxcsr to 0x38, segs, eflags 0x44, dr[6] to 0x78, rax 0x78, rcx 0x80,
 * rdx 0x88, rbx 0x90, rsp 0x98, rbp 0xa0, rsi 0xa8, rdi 0xb0, r8-r15). */
#define WCTX_RSP 0x98
#define WCTX_RIP 0xf8

/* machine_frame: rip@0, cs@8, eflags@0x10, rsp@0x18, ss@0x20 */
#define MFR_RIP 0x00
#define MFR_RSP 0x18

void my_dispatch(void *ctx, void *rec)
{
    u64 code = *(volatile u64 *)((char *)rec + 0);
    u64 raddr = *(volatile u64 *)((char *)rec + 0x10);
    u64 crip = *(volatile u64 *)((char *)ctx + WCTX_RIP);
    u64 crsp = *(volatile u64 *)((char *)ctx + WCTX_RSP);
    dprintf(2, "DISPATCH: code=%llx rec_addr=%llx ctx_rip=%llx ctx_rsp=%llx "
            "%s\n",
            (unsigned long long)code, (unsigned long long)raddr,
            (unsigned long long)crip, (unsigned long long)crsp,
            code == 0xc000001dULL ? "REC-CLEAN" : "REC-CLOBBERED");
    _exit(42);
}

/* Synthetic KUED, wine's KiUserExceptionDispatcher shape: reads the
 * context from [rsp] and the rec from [rsp+0x4f0] (matches the live
 * disassembly: mov rdx,rsp; lea rcx,[rsp+0x4f0]), calls dispatch with
 * SysV (rdi=context, rsi=rec). */
asm(
".text\n"
".globl syn_kued\n"
".type syn_kued,@function\n"
"syn_kued:\n"
"  cld\n"
"  mov %rsp, %rdi\n"
"  lea 0x4f0(%rsp), %rsi\n"
"  call my_dispatch\n"
"  int3\n"
);

/* Phase-2 target at a distinct address (rip-only test). */
asm(
".text\n"
".globl syn_kued2\n"
".type syn_kued2,@function\n"
"syn_kued2:\n"
"  cld\n"
"  mov %rsp, %rdi\n"
"  lea 0x4f0(%rsp), %rsi\n"
"  call my_dispatch\n"
"  int3\n"
);

/* Replica of lpcemu vehd_deliver (fp==NULL leg; the game's deliveries
 * take the fp leg but the sigreturn semantics are identical).  Real
 * field offsets: win_context at +0, CONTEXT_EX at +0x4d0, rec at
 * +0x4f0, machine_frame at +0x590 — verified against wine master
 * exc_stack_layout (C_ASSERTs: rec 0x4f0, machine_frame 0x590, size
 * 0x5c0). */
static int vehd_deliver(ucontext_t *uc, u64 rip, u32 code)
{
    greg_t *g = uc->uc_mcontext.gregs;
    u64 grsp = (u64)g[REG_RSP];
    u64 fr;
    char *ctx;
    u64 *ce;
    u64 *rec;

    if (!g_kued)
        return 0;
    if (grsp <= 0x100000ULL || grsp >= 0x800000000000ULL)
        return 0;
    fr = (grsp - VEHD_CLEAR - VEHD_FR_SIZE) & ~63ULL;
    ctx = (char *)fr + VEHD_CTX;
    ce = (u64 *)(fr + VEHD_EX);
    rec = (u64 *)(fr + VEHD_REC);
    memset((void *)fr, 0, VEHD_FR_SIZE);

    *(volatile u64 *)(ctx + 0x78) = (u64)g[REG_RAX];
    *(volatile u64 *)(ctx + 0x80) = (u64)g[REG_RCX];
    *(volatile u64 *)(ctx + 0x88) = (u64)g[REG_RDX];
    *(volatile u64 *)(ctx + 0x90) = (u64)g[REG_RBX];
    *(volatile u64 *)(ctx + 0x98) = (u64)g[REG_RSP];
    *(volatile u64 *)(ctx + 0xa0) = (u64)g[REG_RBP];
    *(volatile u64 *)(ctx + 0xa8) = (u64)g[REG_RSI];
    *(volatile u64 *)(ctx + 0xb0) = (u64)g[REG_RDI];
    *(volatile u64 *)(ctx + 0xf8) = (u64)g[REG_RIP];

    /* CONTEXT_EX: all/legacy/xstate chunk (off, len) pairs; fp==NULL ->
     * xstate off=0 len=25 (wine context_init_xstate(NULL) shape). */
    ce[0] = (0x4d0ULL << 32) | (u64)(u32)(-(s32)0x4d0);
    ce[1] = (0x4d0ULL << 32) | (u64)(u32)(-(s32)0x4d0);
    ce[2] = (25ULL << 32) | 0ULL;

    rec[0] = code;                          /* ExceptionCode */
    rec[1] = 0;                             /* flags */
    rec[2] = rip;                           /* ExceptionAddress */
    rec[3] = 0;                             /* nparams */

    *(volatile u64 *)(fr + VEHD_MFRAME + MFR_RIP) = rip;
    *(volatile u64 *)(fr + VEHD_MFRAME + MFR_RSP) = grsp;

    if (!g_quiet)
        dprintf(2, "deliver: rip=%llx rsp=%llx -> fr=%llx kued=%llx\n",
                (unsigned long long)rip, (unsigned long long)grsp,
                (unsigned long long)fr, (unsigned long long)g_kued);

    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)(0x100 | 0x400 | 0x40000);
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)fr;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)g_kued;
    return 1;
}

static void ill_handler(int sig, siginfo_t *info, void *uctx_)
{
    ucontext_t *uc = uctx_;
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    int n = ++g_entries;
    (void)sig; (void)info;
    dprintf(2, "ILL handler #%d: rip=%llx rsp=%llx\n", n,
            (unsigned long long)rip,
            (unsigned long long)(u64)uc->uc_mcontext.gregs[REG_RSP]);
    if (n > 5) {
        dprintf(2, "FAIL: handler re-entered %d times — sigreturn did not "
                "restore the rewritten rip/rsp\n", n);
        _exit(7);
    }
    if (!vehd_deliver(uc, rip, 0xc000001d)) {
        dprintf(2, "FAIL: vehd_deliver refused\n");
        _exit(8);
    }
    /* return -> sigreturn must resume at g_kued over the frame */
}

/* Phase 3: identical to phase 1 but BOTH dprintf lines run BEFORE the
 * frame build, so the log splash is wiped by the memset.  Validates the
 * ordering fix planned for lpcemu vehd_deliver. */
static void ill_handler3(int sig, siginfo_t *info, void *uctx_)
{
    ucontext_t *uc = uctx_;
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    u64 grsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
    u64 fr = (grsp - VEHD_CLEAR - VEHD_FR_SIZE) & ~63ULL;
    int n = ++g_entries;
    (void)sig; (void)info;
    dprintf(2, "ILL handler3 #%d: rip=%llx rsp=%llx -> fr=%llx kued=%llx\n",
            n, (unsigned long long)rip, (unsigned long long)grsp,
            (unsigned long long)fr, (unsigned long long)g_kued);
    if (n > 5) {
        dprintf(2, "FAIL3: re-entered %d times\n", n);
        _exit(27);
    }
    if (!vehd_deliver(uc, rip, 0xc000001d)) {
        dprintf(2, "FAIL3: vehd_deliver refused\n");
        _exit(28);
    }
}

/* Phase 2: rip-only rewrite — the derail_heal/STUCKPARK shape. */
static void ill_handler2(int sig, siginfo_t *info, void *uctx_)
{
    ucontext_t *uc = uctx_;
    int n = ++g_entries;
    (void)sig; (void)info;
    if (n > 5) {
        dprintf(2, "FAIL2: re-entered %d times — rip-only restore broken\n", n);
        _exit(17);
    }
    dprintf(2, "ILL handler2 #%d: rewriting rip only -> %llx\n", n,
            (unsigned long long)g_kued);
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)g_kued;
}

static void install(void (*h)(int, siginfo_t *, void *))
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = h;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGILL, &sa, NULL)) {
        dprintf(2, "FAIL: sigaction: %s\n", strerror(errno));
        exit(3);
    }
}

int main(int argc, char **argv)
{
    int phase = argc > 1 ? atoi(argv[1]) : 1;
    if (phase == 2)
        g_kued = (u64)(uintptr_t)&syn_kued2;
    else
        g_kued = (u64)(uintptr_t)&syn_kued;
    g_quiet = (phase == 3);
    dprintf(2, "phase %d: kued=%llx\n", phase,
            (unsigned long long)g_kued);
    install(phase == 2 ? ill_handler2 :
            phase == 3 ? ill_handler3 : ill_handler);
    g_entries = 0;
    asm volatile("ud2");
    dprintf(2, "FAIL: fell out of ud2 without dispatch\n");
    return 5;
}
