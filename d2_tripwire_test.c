/* standalone validation of the seccomp tripwire copied from lpcemu.c */
#define _GNU_SOURCE
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <ucontext.h>
#include <time.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>

typedef uint64_t u64;

static volatile u64 g_sigsys_cnt;

static void sigsys_handler(int sig, siginfo_t *si, void *uctx_)
{
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uctx_;
    greg_t *gr = uc->uc_mcontext.gregs;
    long nr = si->si_syscall;
    u64 site = (u64)(uintptr_t)si->si_call_addr;
    u64 n = __sync_fetch_and_add(&g_sigsys_cnt, 1);

    /* seccomp SIGSYS delivers rip = insn+2, i.e. already past the syscall
     * (si_call_addr == the same address); never adjust rip */

    if (nr == __NR_prctl) {
        fprintf(stderr, "handler: prctl(opt=%lx a1=%lx) at %llx -- faked ok\n",
                (unsigned long)gr[REG_RDI], (unsigned long)gr[REG_RSI],
                (unsigned long long)site);
        gr[REG_RAX] = 0;
    } else if (nr == __NR_exit_group || nr == __NR_exit) {
        fprintf(stderr, "handler: %s(code=%lx) at %llx -- BLOCKED (saved rip=%llx, delta=%lld)\n",
                nr == __NR_exit_group ? "exit_group" : "exit",
                (unsigned long)gr[REG_RDI], (unsigned long long)site,
                (unsigned long long)gr[REG_RIP], (long long)((long long)gr[REG_RIP] - (long long)site));
        gr[REG_RAX] = (greg_t)(long)-EPERM;
    } else {
        long target = (long)gr[REG_RDI];
        int self = target == (long)getpid();
        fprintf(stderr, "handler: nr=%ld pid=%ld sig=%ld at %llx -- %s\n",
                nr, target,
                nr == __NR_tgkill ? (long)gr[REG_RDX] : (long)gr[REG_RSI],
                (unsigned long long)site, self ? "faked" : "passed");
        if (self)
            gr[REG_RAX] = 0;
        else
            gr[REG_RAX] = (greg_t)syscall(nr, gr[REG_RDI], gr[REG_RSI],
                                          gr[REG_RDX]);
    }
}

static void install(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL)) { perror("sigaction"); exit(1); }

    enum {
        I_ARCHLD = 0, I_ARCH, I_NRLD, I_EG, I_EX, I_PR, I_TK, I_KL,
        I_ALLOW1, I_EGLD, I_EGJ, I_EGA, I_PRLD, I_PRJ, I_PRA,
        I_PR1LD, I_PR1J, I_PR1A, I_TKLD, I_TKJ, I_TKA,
        I_KLLD, I_KLJ, I_KLA, I_TRAP, I_ALLOW2
    };
    struct sock_filter ins[] = {
        [I_ARCHLD] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        [I_ARCH]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, I_ALLOW2 - (I_ARCH + 1)),
        [I_NRLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        [I_EG]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit_group, I_TRAP - (I_EG + 1), 0),
        [I_EX]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_exit, I_EGLD - (I_EX + 1), 0),
        [I_PR]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl, I_PRLD - (I_PR + 1), 0),
        [I_TK]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill, I_TKLD - (I_TK + 1), 0),
        [I_KL]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kill, I_KLLD - (I_KL + 1), 0),
        [I_ALLOW1] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_EGLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        [I_EGJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0xc0000005u, I_TRAP - (I_EGJ + 1), 0),
        [I_EGA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_PRLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        [I_PRJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE, I_PR1LD - (I_PRJ + 1), 0),
        [I_PRA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_PR1LD]  = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        [I_PR1J]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, I_TRAP - (I_PR1J + 1), 0),
        [I_PR1A]   = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_TKLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        [I_TKJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9, I_TRAP - (I_TKJ + 1), 0),
        [I_TKA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_KLLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        [I_KLJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9, I_TRAP - (I_KLJ + 1), 0),
        [I_KLA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_TRAP]   = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        [I_ALLOW2] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(ins) / sizeof(ins[0])),
        .filter = ins,
    };
    if (syscall(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL)) {
        perror("NNP"); exit(1);
    }
    if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog)) {
        perror("seccomp"); exit(1);
    }
    fprintf(stderr, "filter armed (%zu insns)\n", sizeof(ins) / sizeof(ins[0]));
}

int main(void)
{
    install();

    /* 1. exit_group(0xc0000005) must be blocked */
    {
        pid_t p = fork();
        if (p == 0) {
            syscall(__NR_exit_group, (long)(int)0xc0000005);
            fprintf(stderr, "child1: SURVIVED the blocked exit_group\n");
            _exit(42);
        }
        int st = 0; waitpid(p, &st, 0);
        fprintf(stderr, "test1 exit_group(c0000005): child exit=%d (want 42), sig=%d\n",
                WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    }

    /* 2. exit_group(7) must pass through */
    {
        pid_t p = fork();
        if (p == 0) {
            syscall(__NR_exit_group, 7L);
            _exit(44);            /* blocked now -- exit_group traps any code */
        }
        int st = 0; waitpid(p, &st, 0);
        fprintf(stderr, "test2 exit_group(7): child exit=%d (now BLOCKED, want 44), sig=%d\n",
                WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    }

    /* 3. prctl(PR_SET_DUMPABLE, 0) must be faked (return 0, still dumpable) */
    long r = prctl(PR_SET_DUMPABLE, 0, 0UL, 0UL, 0UL);
    int dumpable_now = 0;
    FILE *f = fopen("/proc/self/proc-not-here", "r");
    (void)f;
    {
        char buf[64];
        FILE *sf = fopen("/proc/self/status", "r");
        while (sf && fgets(buf, sizeof(buf), sf))
            if (!strncmp(buf, "Dumpable:", 9))
                dumpable_now = atoi(buf + 9);
        if (sf) fclose(sf);
    }
    fprintf(stderr, "test3 prctl(DUMPABLE,0): ret=%ld (want 0), dumpable now=%d (want 1)\n",
            r, dumpable_now);

    /* 4. prctl with another option must pass through */
    r = prctl(PR_SET_NAME, "tripwire-test", 0UL, 0UL, 0UL);
    fprintf(stderr, "test4 prctl(SET_NAME): ret=%ld errno_ok (want 0)\n", r);

    /* 5. self SIGKILL via tgkill must be faked */
    g_sigsys_cnt = 0;
    r = syscall(__NR_tgkill, getpid(), gettid(), 9L);
    fprintf(stderr, "test5 tgkill(self,9): ret=%ld (want 0, still alive)\n", r);

    /* 6. kill with sig 0 (probe) must pass through untouched */
    r = syscall(__NR_kill, getpid(), 0L);
    fprintf(stderr, "test6 kill(self,0): ret=%ld (want 0)\n", r);

    /* 7. exit(0xc0000005) blocked too */
    {
        pid_t p = fork();
        if (p == 0) {
            syscall(__NR_exit, (long)(int)0xc0000005);
            _exit(43);
        }
        int st = 0; waitpid(p, &st, 0);
        fprintf(stderr, "test7 exit(c0000005): child exit=%d (want 43), sig=%d\n",
                WIFEXITED(st) ? WEXITSTATUS(st) : -1,
                WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    }

    fprintf(stderr, "ALL DONE, sigsys fired %llu times\n",
            (unsigned long long)g_sigsys_cnt);
    return 0;
}
