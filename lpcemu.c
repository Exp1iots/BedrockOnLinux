/*
 * lpcemu.c — minimal legacy-LPC emulation for Dungeons II under Wine.
 *
 * LD_PRELOADed into the game process. A background hook thread waits for
 * ntdll.so to appear, locates the syscall table's dispatch thunks, finds the
 * C stub behind each thunk, and patches a `movabs rax,<emu>; jmp rax` over
 * the C stub entry. The emu_* functions implement enough legacy LPC over
 * abstract UNIX sockets for the game's protection handshake.
 *
 * Build: gcc -shared -fPIC -O2 -pthread -o lpcemu.so lpcemu.c
 * Activate: D2_LPCEMU=1 in the environment of the game process only.
 * Log:      D2_LPCEMU_LOG=<path>
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
#include <pthread.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/mman.h>
#include <poll.h>
#include <dirent.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/syscall.h>
#include <signal.h>
#include <setjmp.h>
#include <ucontext.h>
#include <time.h>
#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <pty.h>
#include <sys/wait.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int32_t  s32;
typedef int64_t  s64;
typedef intptr_t LONG_PTR;

#define NTSTATUS int
#define STATUS_SUCCESS              0
#define STATUS_NOT_IMPLEMENTED      ((NTSTATUS)0xC0000001u)
#define STATUS_INVALID_PARAMETER    ((NTSTATUS)0xC000000Du)
#define STATUS_INVALID_HANDLE       ((NTSTATUS)0xC0000008u)
#define STATUS_TIMEOUT              ((NTSTATUS)0x00000102u)
#define STATUS_PENDING              ((NTSTATUS)0x00000103u)

/* ---- Windows types (x64, SysV ABI as used by wine's ntdll.so C fns) ---- */
typedef void *HANDLE;
typedef u32   ACCESS_MASK;
typedef u32   ULONG;

typedef struct { u32 UniqueProcess; u32 UniqueThread; } CLIENT_ID;

/* Windows x64 PORT_MESSAGE header: 24 bytes, data at +0x18 */
typedef struct {
    u16 DataSize;
    u16 MessageSize;
    u16 MessageType;
    u16 VirtualRangesOffset;
    CLIENT_ID ClientId;
    u32 MessageId;
    u32 SectionSize;
    /* UCHAR Data[] at +0x18 */
} PORT_MSG;

typedef struct {
    u16 Length;         /* bytes */
    u16 MaximumLength;
    u32 pad;
    wchar_t *Buffer;
} UNICODE_STRING;

typedef struct {
    u32 Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    u32 Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct { u32 Length; HANDLE SectionHandle; u32 SectionOffset; ULONG ViewSize; void *ViewBase; void *TargetViewBase; } LPC_SECTION_WRITE;
typedef struct { u32 Length; ULONG ViewSize; void *ViewBase; } LPC_SECTION_READ;

/* ---- logging ---- */
static FILE *g_log;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;
static void L(const char *fmt, ...)
{
    if (!g_log) return;
    pthread_mutex_lock(&g_log_mtx);
    /* boot-relative monotonic ms: comparable across processes and with
     * the watcher's time.monotonic() — forensics need the flip->death
     * gap, which the old timestamp-free format could not give */
    {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long long ms = now.tv_sec * 1000LL + now.tv_nsec / 1000000LL;
        fprintf(g_log, "[%d][+%lldms] ", (int)getpid(), ms);
    }
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    fputc('\n', g_log);
    fflush(g_log);
    va_end(ap);
    pthread_mutex_unlock(&g_log_mtx);
}
#define LOGF(...) do { if (g_log) L(__VA_ARGS__); } while (0)

/* ---- prctl interpose ----
 * Only a process itself can flip its dumpable flag, and run 84 showed
 * /proc/pid/mem going EACCES (dumpable=0) before every silent death —
 * the tamper sweep hides from /proc tools before killing.  Fake success
 * for PR_SET_DUMPABLE(0) so visibility is kept; pass everything else
 * straight through.  Raw syscalls that skip libc are caught by the
 * seccomp tripwire (gate_tripwire_install). */
static volatile u64 g_dumpable_fakes;

int prctl(int option, ...)
{
    va_list ap;
    va_start(ap, option);
    unsigned long a1 = va_arg(ap, unsigned long);
    unsigned long a2 = va_arg(ap, unsigned long);
    unsigned long a3 = va_arg(ap, unsigned long);
    unsigned long a4 = va_arg(ap, unsigned long);
    va_end(ap);
    if (option == PR_SET_DUMPABLE && a1 == 0) {
        u64 n = __sync_fetch_and_add(&g_dumpable_fakes, 1);
        if (n < 8)
            LOGF("prctl: PR_SET_DUMPABLE(0) faked from %p",
                 __builtin_return_address(0));
        return 0;
    }
    return (int)syscall(__NR_prctl, option, a1, a2, a3, a4);
}

/* 1 once the preinstall loop has seen the game image mapped: scopes the
 * terminate interpose (deny-all in the game, suicide-pattern-only
 * elsewhere) */
static volatile int g_game_image;
/* reduced hook mode for helper/service wine processes: only the
 * anti-debug + terminate wrappers install (see hook_thread) */
static volatile int g_reduced_hooks;
static volatile int g_tripwire_armed;   /* seccomp tripwire filter live */

/* ---------------- handle table ---------------- */
#define HT_SIZE 256
#define HANDLE_MAGIC 0x1c000000u
enum { HT_SERVER_PORT = 1, HT_COMM_PORT = 2, HT_CLIENT_PORT = 3 };

typedef struct {
    int  used;
    u32  type;
    int  fd;              /* socket fd */
    char name[128];       /* abstract socket name (server ports) */
    u32  conn_id;         /* pending-connection id (comm ports) */
} HENTRY;

static HENTRY g_ht[HT_SIZE];
static u32    g_next_handle = 1;
static pthread_mutex_t g_ht_mtx = PTHREAD_MUTEX_INITIALIZER;

static u32 ht_alloc(int type, int fd, const char *name)
{
    pthread_mutex_lock(&g_ht_mtx);
    u32 idx = 0;
    for (u32 i = 0; i < HT_SIZE; i++) {
        u32 cand = g_next_handle++;
        if (!g_ht[cand % HT_SIZE].used) { idx = cand % HT_SIZE; break; }
    }
    if (!g_ht[idx].used) {
        g_ht[idx].used = 1;
        g_ht[idx].type = type;
        g_ht[idx].fd = fd;
        g_ht[idx].conn_id = 0;
        if (name) { strncpy(g_ht[idx].name, name, sizeof(g_ht[idx].name) - 1); g_ht[idx].name[sizeof(g_ht[idx].name)-1] = 0; }
        else g_ht[idx].name[0] = 0;
    }
    pthread_mutex_unlock(&g_ht_mtx);
    return HANDLE_MAGIC + idx;
}

static HENTRY *ht_get(HANDLE h)
{
    u64 v = (u64)(uintptr_t)h;
    if ((v & 0xFFFFFFFFu) < HANDLE_MAGIC) return NULL;
    u32 idx = (u32)v - HANDLE_MAGIC;
    if (idx >= HT_SIZE || !g_ht[idx].used) return NULL;
    return &g_ht[idx];
}

static void ht_put(HANDLE h) { HENTRY *e = ht_get(h); if (e) e->used = 0; }

/* ---------------- wire protocol ---------------- */
/* Every frame: u32 tag, u32 len, payload (len bytes). */
#define TAG_CONN  0x434e4f43u  /* 'CONC' connection request  */
#define TAG_ACPT  0x54504341u  /* 'ACPT' accept reply        */
#define TAG_REJ   0x4a455250u  /* 'PREJ' reject reply        */
#define TAG_MSG   0x0047534du  /* 'MSG\0' data message       */

static int send_frame(int fd, u32 tag, const void *payload, u32 len)
{
    u32 hdr[2] = { tag, len };
    size_t off = 0;
    while (off < sizeof(hdr)) {
        ssize_t n = send(fd, (char *)hdr + off, sizeof(hdr) - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    off = 0;
    while (off < len) {
        ssize_t n = send(fd, (const char *)payload + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_full(int fd, void *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = recv(fd, (char *)buf + off, len - off, 0);
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int recv_frame(int fd, u32 *tag, void *payload, u32 max, u32 *len)
{
    u32 hdr[2];
    if (recv_full(fd, hdr, sizeof(hdr)) < 0) return -1;
    *tag = hdr[0];
    u32 n = hdr[1];
    if (n > max) return -1;
    if (n && recv_full(fd, payload, n) < 0) return -1;
    if (len) *len = n;
    return 0;
}

/* ---------------- port name handling ---------------- */
#define PORT_NS_PREFIX "LPCEMU:"

static void us_to_utf8(const UNICODE_STRING *us, char *out, size_t outsz)
{
    if (!us || !us->Buffer || !us->Length) { out[0] = 0; return; }
    size_t o = 0;
    for (u32 i = 0; i < us->Length / 2 && o + 4 < outsz; i++) {
        wchar_t c = us->Buffer[i];
        if (c >= 0x20 && c < 0x7f) out[o++] = (char)c;
        else out[o++] = '?';
    }
    out[o] = 0;
}

/* fill a game-side PORT_MESSAGE header (Windows x64 layout, data at +0x18) */
static void fill_port_msg(PORT_MSG *m, u16 msg_type, u32 pid, u32 tid, u32 msg_id, const void *data, u32 dlen)
{
    memset(m, 0, 0x18);
    m->DataSize = (u16)dlen;
    m->MessageSize = (u16)(0x18 + dlen);
    m->MessageType = msg_type;
    m->VirtualRangesOffset = 0;
    m->ClientId.UniqueProcess = pid;
    m->ClientId.UniqueThread = tid;
    m->MessageId = msg_id;
    m->SectionSize = 0;
    if (dlen && data) memcpy((char *)m + 0x18, data, dlen);
}

/* ---------------- pending connections ---------------- */
#define MAX_PENDING 16
typedef struct {
    int used;
    int fd;
    u32 conn_id;      /* MessageId shown to the game */
    u32 data_len;
    u8  data[2048];
    u32 pid, tid;
} PENDING;

static PENDING g_pending[MAX_PENDING];
static u32     g_next_conn = 1;
static char    g_last_port[128];
static int     g_last_server_fd = -1;   /* last emulated server port socket */
static pthread_mutex_t g_pend_mtx = PTHREAD_MUTEX_INITIALIZER;

/* accepted (server-side comm) connections: fd kept in handle table */

/* ---------------- emulated NT functions (SysV, same sigs as wine's) ---- */

/* SIGSEGV-safe peek via /proc/self/mem.  The LPC fn_array slots we hijack
 * are ALSO raw-syscall entry points for wine's own DLLs (slot 0x22 is
 * wine's ZwResetEvent, 0xa0 ZwLoadDriver, 0xb8 ZwOpenThreadToken, ...):
 * when the arriving call is not an lpcemu port call, every emu must
 * forward to the original wine handler instead of guessing. */
static int mem_peek(u64 addr, void *buf, size_t len);
static int mem_poke(u64 addr, const void *buf, size_t len);
static void engine_maintain(void);
static int direct_peek(u64 addr, void *buf, size_t len);
static int direct_poke(u64 addr, const void *buf, size_t len);
static int mem_peek(u64 addr, void *buf, size_t len)
{
    int fd = open("/proc/self/mem", O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = pread(fd, buf, len, (off_t)addr);
    close(fd);
    return n == (ssize_t)len;
}
static u64 hook_orig_by_ssn(u32 ssn);   /* defined with the hook table */
static void try_early_console(void);    /* defined with the console hooks */

/* positional forward: reproduces the caller's rcx/rdx/r8/r9 (+2 stack
 * args) into the original wine handler at that slot */
static int g_fwd_logged;
#define FWD_LOG(...) do { if (g_fwd_logged < 300) { g_fwd_logged++; LOGF(__VA_ARGS__); } } while (0)

static NTSTATUS fwd4(u32 ssn, u64 a, u64 b, u64 c, u64 d)
{
    u64 f = hook_orig_by_ssn(ssn);
    FWD_LOG("fwd4 ENTER slot %x orig=%lx (%lx,%lx,%lx,%lx)", ssn, f, a, b, c, d);
    if (!f) return STATUS_INVALID_HANDLE;
    NTSTATUS st = ((NTSTATUS (*)(u64, u64, u64, u64))f)(a, b, c, d);
    FWD_LOG("fwd4 slot %x -> %x", ssn, st);
    return st;
}

static NTSTATUS fwd5(u32 ssn, u64 a, u64 b, u64 c, u64 d, u64 e)
{
    u64 f = hook_orig_by_ssn(ssn);
    FWD_LOG("fwd5 ENTER slot %x orig=%lx (%lx,%lx,%lx,%lx,%lx)", ssn, f, a, b, c, d, e);
    if (!f) return STATUS_INVALID_HANDLE;
    NTSTATUS st = ((NTSTATUS (*)(u64, u64, u64, u64, u64))f)(a, b, c, d, e);
    FWD_LOG("fwd5 slot %x -> %x", ssn, st);
    return st;
}

static NTSTATUS fwd6(u32 ssn, u64 a, u64 b, u64 c, u64 d, u64 e, u64 g)
{
    u64 f = hook_orig_by_ssn(ssn);
    FWD_LOG("fwd6 ENTER slot %x orig=%lx (%lx,%lx,%lx,%lx,%lx,%lx)", ssn, f, a, b, c, d, e, g);
    if (!f) return STATUS_INVALID_HANDLE;
    NTSTATUS st = ((NTSTATUS (*)(u64, u64, u64, u64, u64, u64))f)(a, b, c, d, e, g);
    FWD_LOG("fwd6 slot %x -> %x", ssn, st);
    return st;
}

/* NtCreatePort(PHANDLE, OBJECT_ATTRIBUTES*, ULONG info_len, ULONG data_len, ULONG *reserved) */
static NTSTATUS emu_NtCreatePort(HANDLE *handle, OBJECT_ATTRIBUTES *attr, ULONG info_len, ULONG data_len, ULONG *reserved)
{
    /* diagnostic: dump the raw call shape once per process — the game's
     * slot-0xb8 calls didn't match the expected NtCreatePort shape, so
     * capture everything (args 1-5 + pointed-to memory) to learn it. */
    static int b8_shape_logged = 0;
    if (!b8_shape_logged) {
        b8_shape_logged = 1;
        u64 a5 = 0;
        __asm__ volatile ("movq 0x28(%%rbp), %0" : "=r"(a5) :: "memory");
        LOGF("b8 shape: a1=%llx a2=%llx a3=%llx a4=%llx a5=%llx",
             (u64)(uintptr_t)handle, (u64)(uintptr_t)attr,
             (u64)(uintptr_t)info_len, (u64)(uintptr_t)data_len, a5);
        u64 ptrs[4] = { (u64)(uintptr_t)handle, (u64)(uintptr_t)attr,
                        (u64)(uintptr_t)info_len, (u64)(uintptr_t)data_len };
        for (int i = 0; i < 4; i++) {
            if (ptrs[i] > 0x10000) {
                u8 buf[32];
                if (mem_peek(ptrs[i], buf, sizeof(buf))) {
                    LOGF("b8 shape: [%llx] %02x %02x %02x %02x %02x %02x %02x %02x "
                         "%02x %02x %02x %02x %02x %02x %02x %02x",
                         ptrs[i], buf[0], buf[1], buf[2], buf[3],
                         buf[4], buf[5], buf[6], buf[7],
                         buf[8], buf[9], buf[10], buf[11],
                         buf[12], buf[13], buf[14], buf[15]);
                } else {
                    LOGF("b8 shape: [%llx] unreadable", ptrs[i]);
                }
            }
        }
    }
    /* wine collision (slot 0xb8 = ZwOpenThreadToken): a real CreatePort
     * has a proper OBJECT_ATTRIBUTES with Length 24 or 48; an
     * OpenThreadToken call has a raw ACCESS_MASK in rdx instead. */
    u32 oa_len = 0;
    if ((u64)(uintptr_t)attr < 0x10000 ||
        !mem_peek((u64)(uintptr_t)attr, &oa_len, 4) ||
        (oa_len != 24 && oa_len != 48))
        return fwd4(0x0b8, (u64)handle, (u64)attr, (u64)info_len, (u64)data_len);
    char name_utf8[128] = {0};
    us_to_utf8(attr ? attr->ObjectName : NULL, name_utf8, sizeof(name_utf8));
    LOGF("emu_NtCreatePort(name='%s' info=%u data=%u)", name_utf8, info_len, data_len);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return STATUS_NOT_IMPLEMENTED;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    /* abstract namespace: prefix + game-supplied name (or fixed fallback) */
    char absname[108];
    if (name_utf8[0])
        snprintf(absname, sizeof(absname), "%s%s", PORT_NS_PREFIX, name_utf8);
    else
        snprintf(absname, sizeof(absname), "%sfixed", PORT_NS_PREFIX);
    sa.sun_path[0] = 0; /* abstract */
    memcpy(sa.sun_path + 1, absname, sizeof(absname) - 1 < 107 ? sizeof(absname) - 1 : 107);
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(absname);
    if (bind(fd, (struct sockaddr *)&sa, alen) < 0 || listen(fd, 16) < 0) {
        LOGF("emu_NtCreatePort: bind/listen failed errno=%d", errno);
        close(fd);
        return STATUS_NOT_IMPLEMENTED;
    }
    *handle = (HANDLE)(uintptr_t)ht_alloc(HT_SERVER_PORT, fd, absname);
    /* record for the fake helper client */
    pthread_mutex_lock(&g_pend_mtx);
    snprintf(g_last_port, sizeof(g_last_port), "%s", absname);
    g_last_server_fd = fd;
    pthread_mutex_unlock(&g_pend_mtx);
    LOGF("emu_NtCreatePort -> handle=%p fd=%d", handle ? *handle : 0, fd);
    return STATUS_SUCCESS;
}

/* Shared server-port accept: one client connection -> PENDING + conn-request
 * message.  Used by NtListenPort AND by NtReplyWaitReceivePort on a server
 * port (the game cannot call NtListenPort: 22H2 SSN 0x105 is outside the
 * gate's 0..258 tree, so its listen loop uses RWRP). */
static NTSTATUS accept_one_client(HENTRY *e, PORT_MSG *msg)
{
    int cfd = accept4(e->fd, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) return STATUS_NOT_IMPLEMENTED;

    u32 tag, len;
    static u8 buf[4096];
    if (recv_frame(cfd, &tag, buf, sizeof(buf), &len) < 0 || tag != TAG_CONN) {
        LOGF("port accept: bad connect frame tag=%08x", tag);
        close(cfd);
        return STATUS_NOT_IMPLEMENTED;
    }
    pthread_mutex_lock(&g_pend_mtx);
    PENDING *p = NULL;
    for (int i = 0; i < MAX_PENDING; i++) if (!g_pending[i].used) { p = &g_pending[i]; break; }
    if (!p) { pthread_mutex_unlock(&g_pend_mtx); close(cfd); return STATUS_NOT_IMPLEMENTED; }
    memset(p, 0, sizeof(*p));
    p->used = 1;
    p->fd = cfd;
    p->conn_id = g_next_conn++;
    p->pid = getpid();      /* will be overwritten by client-provided ids */
    p->tid = (u32)syscall(SYS_gettid);
    p->data_len = len > sizeof(p->data) ? sizeof(p->data) : len;
    memcpy(p->data, buf, p->data_len);
    /* client sends its (pid,tid) inside the connect payload header (8 bytes) */
    if (p->data_len >= 8) {
        memcpy(&p->pid, buf, 4);
        memcpy(&p->tid, buf + 4, 4);
    }
    u32 cid = p->conn_id;
    u32 pid = p->pid, tid = p->tid, dl = p->data_len >= 8 ? p->data_len - 8 : 0;
    pthread_mutex_unlock(&g_pend_mtx);

    if (msg) {
        fill_port_msg(msg, 10 /*LPC_CONNECTION_REQUEST*/, pid, tid, cid,
                      dl ? buf + 8 : NULL, dl);
        LOGF("port accept: conn_id=%u pid=%u tid=%u dlen=%u", cid, pid, tid, dl);
    }
    return STATUS_SUCCESS;
}

/* NtListenPort(HANDLE, LPC_MESSAGE*) — accept one connection, deliver its
 * connection-request message. Blocks until a client connects. */
static NTSTATUS emu_NtListenPort(HANDLE h, PORT_MSG *msg)
{
    HENTRY *e = ht_get(h);
    LOGF("emu_NtListenPort(h=%p)", h);
    if (!e || e->type != HT_SERVER_PORT) return STATUS_INVALID_HANDLE;
    return accept_one_client(e, msg);
}

/* NtAcceptConnectPort(PHANDLE, ULONG id, LPC_MESSAGE*, BOOLEAN accept, LPC_SECTION_WRITE*, LPC_SECTION_READ*) */
static NTSTATUS emu_NtAcceptConnectPort(HANDLE *handle, ULONG id, PORT_MSG *msg, u8 accept,
                                        LPC_SECTION_WRITE *write_view, LPC_SECTION_READ *read_view)
{
    engine_maintain();
    /* driver-channel poll: ACP(0x1, 0, NULL, 0, <channel page>, 4).  The
     * game hot-polls for the anti-cheat helper's connection request; wine
     * fixme-spams a stub here (7GB logs).  Pace the poll, and when the
     * emulated helper client has connected to the game's emulated port,
     * surface the connection through the channel page. */
    if ((u64)(uintptr_t)msg < 0x10000) {
        u32 st = 0x00000102u;                       /* STATUS_PENDING */
        const char *e;
        if ((e = getenv("D2_ACP_PROBE_ST")))
            st = (u32)strtoul(e, NULL, 16);
        int ms = 20;
        if ((e = getenv("D2_ACP_PROBE_MS")))
            ms = atoi(e);
        if (ms > 0) usleep(ms * 1000);
        static int g_surfaced = 0;
        if (!g_surfaced && g_last_server_fd >= 0) {
            int cfd = accept4(g_last_server_fd, NULL, NULL, SOCK_CLOEXEC);
            if (cfd >= 0) {
                u32 tag, len;
                static u8 buf[4096];
                if (recv_frame(cfd, &tag, buf, sizeof(buf), &len) >= 0 &&
                    tag == TAG_CONN) {
                    u32 cid = g_next_conn++;
                    /* record the comm port so later calls find the client */
                    pthread_mutex_lock(&g_pend_mtx);
                    for (int i = 0; i < MAX_PENDING; i++) {
                        if (!g_pending[i].used) {
                            memset(&g_pending[i], 0, sizeof(g_pending[i]));
                            g_pending[i].used = 1;
                            g_pending[i].fd = cfd;
                            g_pending[i].conn_id = cid;
                            g_pending[i].pid = len >= 8 ? *(u32 *)buf : 0;
                            g_pending[i].tid = len >= 8 ? *(u32 *)(buf + 4) : 0;
                            g_pending[i].data_len =
                                len > sizeof(g_pending[i].data)
                                    ? sizeof(g_pending[i].data) : len;
                            memcpy(g_pending[i].data, buf, g_pending[i].data_len);
                            break;
                        }
                    }
                    pthread_mutex_unlock(&g_pend_mtx);
                    /* publish into the driver channel page: u32 cid, u32
                     * dlen, payload (format TBD — iterate on the game's
                     * reaction) */
                    if (len > 2048) len = 2048;
                    volatile u32 *pg = (volatile u32 *)0x7fff00003000;
                    pg[0] = cid;
                    pg[1] = len;
                    u8 *pb = (u8 *)(pg + 2);
                    for (u32 k = 0; k < len; k++) pb[k] = buf[k];
                    LOGF("probe ACP: surfaced helper conn_id=%u dlen=%u", cid, len);
                    g_surfaced = 1;
                } else {
                    close(cfd);
                }
            }
        }
        return (NTSTATUS)st;
    }
    /* wine collision (slot 0x2 = ZwAccessCheck): a real ACP has a
     * readable LPC_MESSAGE in r8; an AccessCheck call has an
     * ACCESS_MASK (small integer, unmapped as a pointer) there. */
    u8 msg_probe[8];
    if ((u64)(uintptr_t)msg < 0x10000 ||
        !mem_peek((u64)(uintptr_t)msg, msg_probe, 8))
        return fwd6(0x002, (u64)handle, (u64)id, (u64)msg, (u64)accept,
                    (u64)write_view, (u64)read_view);
    /* one-shot: when the game's poll loop calls ACP with out-ptr==0x1,
     * scan the stack upward for return addresses inside the game image
     * to locate the loop call site. */
    static int g_stack_scanned = 0;
    if (!g_stack_scanned && (uintptr_t)handle <= 0x10000) {
        g_stack_scanned = 1;
        /* the syscall dispatcher runs on its own stack - find the mapping
         * that actually contains our sp via /proc/self/maps */
        uintptr_t spv = (uintptr_t)__builtin_frame_address(0);
        uintptr_t lo = 0, hi = 0;
        {
            FILE *fm = fopen("/proc/self/maps", "r");
            char line[512];
            while (fm && fgets(line, sizeof(line), fm)) {
                uintptr_t a, b;
                if (sscanf(line, "%lx-%lx", &a, &b) == 2 && spv >= a && spv < b) {
                    lo = a; hi = b; break;
                }
            }
            if (fm) fclose(fm);
        }
        uintptr_t *sp = (uintptr_t *)spv;
        int found = 0;
        char out[2048];
        int n = snprintf(out, sizeof(out), "ACP stack scan (sp=%p lo=%#lx hi=%#lx):",
                         (void *)sp, (unsigned long)lo, (unsigned long)hi);
        if (lo && hi > lo) {
            for (uintptr_t p = (uintptr_t)sp; p + 8 <= hi && found < 12; p += 8) {
                uintptr_t v = *(uintptr_t *)p;
                if (v >= 0x140000000 && v < 0x14c000000) {
                    n += snprintf(out + n, sizeof(out) - n, " [+%#lx]=%#lx",
                                  (unsigned long)(p - (uintptr_t)sp), (unsigned long)v);
                    found++;
                }
            }
        }
        LOGF("%s", out);
    }
    {
        static int acp_logs = 0;
        if (acp_logs++ < 20)
            LOGF("emu_NtAcceptConnectPort(id=%u accept=%u msgid=%u)", id, accept, msg ? msg->MessageId : 0);
    }
    if (!accept) {
        pthread_mutex_lock(&g_pend_mtx);
        for (int i = 0; i < MAX_PENDING; i++) {
            if (g_pending[i].used && g_pending[i].conn_id == msg->MessageId) {
                send_frame(g_pending[i].fd, TAG_REJ, NULL, 0);
                close(g_pending[i].fd);
                g_pending[i].used = 0;
            }
        }
        pthread_mutex_unlock(&g_pend_mtx);
        if (handle) *handle = NULL;
        return STATUS_SUCCESS;
    }
    /* find pending connection by msg->MessageId */
    pthread_mutex_lock(&g_pend_mtx);
    PENDING *p = NULL;
    for (int i = 0; i < MAX_PENDING; i++)
        if (g_pending[i].used && g_pending[i].conn_id == msg->MessageId) { p = &g_pending[i]; break; }
    if (!p) { pthread_mutex_unlock(&g_pend_mtx); return STATUS_INVALID_HANDLE; }
    int cfd = p->fd;
    p->used = 0;
    pthread_mutex_unlock(&g_pend_mtx);

    /* accept reply: send accepted + the (possibly game-modified) connect data back */
    u32 dlen = msg ? msg->DataSize : 0;
    if (dlen > 2048) dlen = 2048;
    u8 out[2056];
    memcpy(out, &id, 4);   /* server port context id */
    if (dlen) memcpy(out + 4, (char *)msg + 0x18, dlen);
    send_frame(cfd, TAG_ACPT, out, 4 + dlen);

    if (handle) *handle = (HANDLE)(uintptr_t)ht_alloc(HT_COMM_PORT, cfd, NULL);
    if (read_view) { read_view->ViewSize = 0; read_view->ViewBase = NULL; }
    if (write_view) { write_view->ViewSize = 0; write_view->ViewBase = NULL; write_view->TargetViewBase = NULL; }
    LOGF("emu_NtAcceptConnectPort -> handle=%p fd=%d", handle ? *handle : 0, cfd);
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtCompleteConnectPort(HANDLE h)
{
    /* NOTE: no forward — wine raw-calls this slot (wine SSN 0x9e =
     * ZwInitiatePowerAction) with (stackptr,0,0,0) during loader init and
     * the forwarded call crashes; SUCCESS (old behaviour) is tolerated. */
    LOGF("emu_NtCompleteConnectPort(h=%p)", h);
    return STATUS_SUCCESS;
}

/* NtReplyWaitReceivePort(HANDLE, ULONG *id, LPC_MESSAGE *reply, LPC_MESSAGE *msg) */
typedef struct { u32 LowPart; s32 HighPart; } LI;

static NTSTATUS emu_NtReplyWaitReceivePort_impl(HANDLE h, ULONG *id, PORT_MSG *reply, PORT_MSG *msg, const LI *timeout)
{
    HENTRY *e = ht_get(h);
    if (!e) {
        LOGF("emu_NtReplyWaitReceivePort: bad handle %p", h);
        return STATUS_INVALID_HANDLE;
    }
    if (e->type == HT_SERVER_PORT) {
        /* server-side listen: block until a client connects, then deliver
         * the connection request (NtListenPort semantics) */
        (void)timeout;   /* connection accept is unbounded */
        return accept_one_client(e, msg);
    }
    if (e->type != HT_COMM_PORT) {
        LOGF("emu_NtReplyWaitReceivePort: unhandled handle type %d", e->type);
        return STATUS_INVALID_HANDLE;
    }
    if (reply) {
        u32 dlen = reply->DataSize;
        if (dlen > 4096) dlen = 4096;
        u8 out[4104];
        memcpy(out, &reply->MessageId, 4);
        if (dlen) memcpy(out + 4, (char *)reply + 0x18, dlen);
        send_frame(e->fd, TAG_MSG, out, 4 + dlen);
    }
    /* wait for next message (with optional timeout) */
    int pollms = -1;
    if (timeout && (timeout->HighPart || timeout->LowPart)) {
        s64 t100 = (s64)(((u64)(u32)timeout->HighPart << 32) | timeout->LowPart);
        if (t100 > 0) pollms = (int)(t100 / 10000);
        else pollms = -1;
    }
    struct pollfd pfd = { .fd = e->fd, .events = POLLIN, .revents = 0 };
    int pr = poll(&pfd, 1, pollms);
    if (pr == 0) return STATUS_TIMEOUT;
    if (pr < 0) return STATUS_NOT_IMPLEMENTED;

    u32 tag, len;
    static u8 buf[8192];
    if (recv_frame(e->fd, &tag, buf, sizeof(buf), &len) < 0 || tag != TAG_MSG) {
        LOGF("emu_NtReplyWaitReceivePort: recv tag=%08x len=%u (client gone?)", tag, len);
        return STATUS_NOT_IMPLEMENTED;
    }
    if (msg) {
        u32 mid = 0;
        memcpy(&mid, buf, 4);
        fill_port_msg(msg, 1 /*LPC_REQUEST*/, 0, 0, mid, len > 4 ? buf + 4 : NULL, len > 4 ? len - 4 : 0);
        msg->ClientId.UniqueProcess = getpid();  /* client id unknown; use ours */
    }
    if (id) *id = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtReplyWaitReceivePort(HANDLE h, ULONG *id, PORT_MSG *reply, PORT_MSG *msg)
{
    if (!ht_get(h))
        return fwd5(0x00b, (u64)h, (u64)id, (u64)reply, (u64)msg,
                    0);  /* wine slot = RWRPEx; timeout NULL = RWRP semantics */
    LOGF("emu_NtReplyWaitReceivePort(h=%p reply=%p)", h, reply);
    return emu_NtReplyWaitReceivePort_impl(h, id, reply, msg, NULL);
}

static NTSTATUS emu_NtReplyWaitReceivePortEx(HANDLE h, ULONG *id, PORT_MSG *reply, PORT_MSG *msg, const LI *timeout)
{
    if (!ht_get(h))
        return fwd6(0x02b, (u64)h, (u64)id, (u64)reply, (u64)msg,
                    (u64)timeout, 0);  /* wine: ZwRequestWaitReplyPort */
    LOGF("emu_NtReplyWaitReceivePortEx(h=%p timeout=%p)", h, timeout);
    return emu_NtReplyWaitReceivePort_impl(h, id, reply, msg, timeout);
}

/* NtConnectPort(PHANDLE, UNICODE_STRING*, SEC_QOS*, LPC_SECTION_WRITE*, LPC_SECTION_READ*, ULONG*, void *info, ULONG *info_len) */
static NTSTATUS emu_NtConnectPort_impl(HANDLE *handle, UNICODE_STRING *name, void *qos,
                                       LPC_SECTION_WRITE *write_view, LPC_SECTION_READ *read_view,
                                       ULONG *max_len, void *info, ULONG *info_len, u8 secure)
{
    /* wine collision (slot 0xa0 = ZwLoadDriver, 1 arg): a real connect
     * has a sane UNICODE_STRING in rdx; a LoadDriver call has garbage. */
    u16 us[4];
    if ((u64)(uintptr_t)name < 0x10000 ||
        !mem_peek((u64)(uintptr_t)name, us, 8) ||
        us[0] > 520 || (us[0] & 1))
        return fwd4(0x0a0, (u64)handle, (u64)name, (u64)qos, (u64)write_view);
    char name_utf8[128] = {0};
    us_to_utf8(name, name_utf8, sizeof(name_utf8));
    LOGF("emu_NtConnectPort(name='%s' secure=%u)", name_utf8, secure);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return STATUS_NOT_IMPLEMENTED;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    char absname[108];
    if (name_utf8[0])
        snprintf(absname, sizeof(absname), "%s%s", PORT_NS_PREFIX, name_utf8);
    else
        snprintf(absname, sizeof(absname), "%sfixed", PORT_NS_PREFIX);
    sa.sun_path[0] = 0;
    memcpy(sa.sun_path + 1, absname, sizeof(absname) - 1 < 107 ? sizeof(absname) - 1 : 107);
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(absname);
    if (connect(fd, (struct sockaddr *)&sa, alen) < 0) {
        LOGF("emu_NtConnectPort: connect failed errno=%d", errno);
        close(fd);
        return STATUS_NOT_IMPLEMENTED;
    }
    /* send connection request: [pid][tid][connect data] */
    u8 out[4200];
    u32 pid = getpid(), tid = (u32)syscall(SYS_gettid);
    memcpy(out, &pid, 4);
    memcpy(out + 4, &tid, 4);
    u32 dlen = (info && info_len) ? *info_len : 0;
    if (dlen > 4096) dlen = 4096;
    if (dlen) memcpy(out + 8, info, dlen);
    send_frame(fd, TAG_CONN, out, 8 + dlen);

    /* wait for accept/reject */
    u32 tag, rlen;
    static u8 rbuf[4200];
    if (recv_frame(fd, &tag, rbuf, sizeof(rbuf), &rlen) < 0 || tag != TAG_ACPT) {
        LOGF("emu_NtConnectPort: rejected/closed (tag=%08x)", tag);
        close(fd);
        return STATUS_NOT_IMPLEMENTED;
    }
    if (info_len) *info_len = rlen > 4 ? rlen - 4 : 0;
    if (info && rlen > 4) memcpy(info, rbuf + 4, rlen - 4 > 4096 ? 4096 : rlen - 4);
    if (read_view) { read_view->ViewSize = 0; read_view->ViewBase = NULL; }
    if (handle) *handle = (HANDLE)(uintptr_t)ht_alloc(HT_CLIENT_PORT, fd, NULL);
    LOGF("emu_NtConnectPort -> handle=%p fd=%d", handle ? *handle : 0, fd);
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtConnectPort(HANDLE *handle, UNICODE_STRING *name, void *qos,
                                  LPC_SECTION_WRITE *w, LPC_SECTION_READ *r, ULONG *max_len, void *info, ULONG *info_len)
{
    return emu_NtConnectPort_impl(handle, name, qos, w, r, max_len, info, info_len, 0);
}

static NTSTATUS emu_NtSecureConnectPort(HANDLE *handle, UNICODE_STRING *name, void *qos,
                                        LPC_SECTION_WRITE *w, void *sid, LPC_SECTION_READ *r,
                                        ULONG *max_len, void *info, ULONG *info_len)
{
    return emu_NtConnectPort_impl(handle, name, qos, w, r, max_len, info, info_len, 1);
}

/* NtRequestWaitReplyPort(HANDLE, LPC_MESSAGE *in, LPC_MESSAGE *out) */
static NTSTATUS emu_NtRequestWaitReplyPort(HANDLE h, PORT_MSG *in, PORT_MSG *out)
{
    /* runs on a game thread during the driver-handshake phase, which the
     * task list orders BEFORE the CRT console-init task: allocate the
     * process console here so \??\CONOUT$ resolves when the CRT opens it
     * (kernel32 special-cases CONOUT$ inside CreateFileW - no NT open
     * reaches the syscall hooks - runs 142/143: console-less CRT spin). */
    /* runs 146/147: AllocConsole from a wrapper/dispatch context is
     * lethal (derail storm).  The dispatch trampoline — ntdll-origin
     * dispatches only, gated on the arm flag — owns console creation. */
    HENTRY *e = ht_get(h);
    if (!e)
        return fwd4(0x022, (u64)h, (u64)in, (u64)out, 0);  /* wine: ZwResetEvent */
    LOGF("emu_NtRequestWaitReplyPort(h=%p dlen=%u)", h, in ? in->DataSize : 0);
    u32 dlen = in ? in->DataSize : 0;
    if (dlen > 4096) dlen = 4096;
    u8 outb[4104];
    u32 mid = in ? in->MessageId : 0;
    memcpy(outb, &mid, 4);
    if (dlen) memcpy(outb + 4, (char *)in + 0x18, dlen);
    if (send_frame(e->fd, TAG_MSG, outb, 4 + dlen) < 0) return STATUS_NOT_IMPLEMENTED;
    u32 tag, rlen;
    static u8 rbuf[8192];
    if (recv_frame(e->fd, &tag, rbuf, sizeof(rbuf), &rlen) < 0 || tag != TAG_MSG)
        return STATUS_NOT_IMPLEMENTED;
    if (out) {
        u32 rmid = 0;
        memcpy(&rmid, rbuf, 4);
        fill_port_msg(out, 2 /*LPC_REPLY*/, 0, 0, rmid, rlen > 4 ? rbuf + 4 : NULL, rlen > 4 ? rlen - 4 : 0);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtReplyPort(HANDLE h, PORT_MSG *reply)
{
    HENTRY *e = ht_get(h);
    if (!e)
        return fwd4(0x00c, (u64)h, (u64)reply, 0, 0);  /* wine: ZwReplyWaitReceivePort */
    LOGF("emu_NtReplyPort(h=%p)", h);
    if (reply) {
        u32 dlen = reply->DataSize; if (dlen > 4096) dlen = 4096;
        u8 outb[4104];
        memcpy(outb, &reply->MessageId, 4);
        if (dlen) memcpy(outb + 4, (char *)reply + 0x18, dlen);
        send_frame(e->fd, TAG_MSG, outb, 4 + dlen);
    }
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtImpersonateClientOfPort(HANDLE h, PORT_MSG *req)
{
    if (!ht_get(h))
        return fwd4(0x01f, (u64)h, (u64)req, 0, 0);  /* wine: ZwInitializeNlsFiles */
    LOGF("emu_NtImpersonateClientOfPort(h=%p)", h);
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtReadRequestData(HANDLE h, PORT_MSG *req, u32 id, void *buf, u32 len, ULONG *retlen)
{
    if (!ht_get(h))
        return fwd6(0x054, (u64)h, (u64)req, id, (u64)buf, len, (u64)retlen);  /* wine: ZwReadVirtualMemory */
    LOGF("emu_NtReadRequestData(h=%p id=%u)", h, id);
    if (retlen) *retlen = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtWriteRequestData(HANDLE h, PORT_MSG *req, u32 id, void *buf, u32 len, ULONG *retlen)
{
    if (!ht_get(h))
        return fwd6(0x057, (u64)h, (u64)req, id, (u64)buf, len, (u64)retlen);  /* wine: ZwWriteVirtualMemory */
    LOGF("emu_NtWriteRequestData(h=%p id=%u len=%u)", h, id, len);
    if (retlen) *retlen = len;
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtRegisterThreadTerminatePort(HANDLE h)
{
    LOGF("emu_NtRegisterThreadTerminatePort(h=%p)", h);
    return STATUS_SUCCESS;
}

/* ---------------- fake helper client ---------------- */
/* After the game creates a port, connect to it as the "lsass.exe" helper so
 * the game's NtListenPort unblocks. Data payload is zeros; iterate later. */
/* lpcemu threads must NEVER return from their start routine: the glibc
 * thread-exit path issues SYS_exit(0), which any present or future exit
 * tripwire would turn into a process kill (this killed runs 92-98). */
static void park_thread(void)
{
    LOGF("thread parked (start routine end)");
    for (;;)
        syscall(SYS_pause);
}
static void *fake_client_thread(void *arg)
{
    (void)arg;
    sleep(1);
    pthread_mutex_lock(&g_pend_mtx);
    char absname[128];
    snprintf(absname, sizeof(absname), "%s", g_last_port[0] ? g_last_port : PORT_NS_PREFIX "fixed");
    pthread_mutex_unlock(&g_pend_mtx);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) park_thread();
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    sa.sun_path[0] = 0;
    memcpy(sa.sun_path + 1, absname, strlen(absname));
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(absname);
    if (connect(fd, (struct sockaddr *)&sa, alen) < 0) {
        LOGF("fake_client: connect failed errno=%d", errno);
        close(fd);
        park_thread();
    }
    u8 out[128];
    u32 pid = 0x51514949u, tid = 0x51514950u;  /* fake helper ids */
    memset(out, 0, sizeof(out));
    memcpy(out, &pid, 4);
    memcpy(out + 4, &tid, 4);
    send_frame(fd, TAG_CONN, out, sizeof(out));
    LOGF("fake_client: connected, connect data sent");
    /* stay connected; do not send anything else for now */
    for (;;) pause();
    return NULL;
}

/* ---------------- syscall table hooking ---------------- */
struct syscall_entry { const char *name; u32 ssn; void *emu; u64 orig; int is_lpc; };
/* ---------------- logging pass-through hooks --------------------------- */
static u64 hook_orig_by_ssn(u32 ssn);

#define LOG_WRAP(name, ssn_fmt, ...) 
static NTSTATUS wrap_NtOpenProcess(HANDLE *ph, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, CLIENT_ID *cid)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, CLIENT_ID *))
                   hook_orig_by_ssn(0x26))(ph, am, attr, cid);
    LOGF("wrap_NtOpenProcess(am=%x cid=%p/%p -> %x)", am,
         cid ? (void*)(uintptr_t)cid->UniqueProcess : 0, cid ? (void*)(uintptr_t)cid->UniqueThread : 0, st);
    return st;
}
static NTSTATUS wrap_NtQuerySystemInformation(u32 cls, void *buf, u32 len, u32 *retlen)
{
    NTSTATUS st = ((NTSTATUS (*)(u32, void *, u32, u32 *))
                   hook_orig_by_ssn(0x36))(cls, buf, len, retlen);
    LOGF("wrap_NtQuerySystemInformation(cls=%x buf=%p len=%x -> %x outlen=%u)", cls, buf, len, st, retlen ? *retlen : 0);
    return st;
}
static NTSTATUS wrap_NtMapViewOfSection(HANDLE h, HANDLE p, void **base, u64 *zero_bits, u64 commit, void **ss, s32 *vs, u32 inherit, u32 alloc, u32 prot)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, HANDLE, void **, u64 *, u64, void **, s32 *, u32, u32, u32))
                   hook_orig_by_ssn(0x28))(h, p, base, zero_bits, commit, ss, vs, inherit, alloc, prot);
    LOGF("wrap_NtMapViewOfSection(h=%p base=%p -> %x)", h, base ? *base : 0, st);
    return st;
}
static NTSTATUS wrap_NtCreateSection(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, s64 *maxsz, u32 prot, u32 attrs, HANDLE file)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, s64 *, u32, u32, HANDLE))
                   hook_orig_by_ssn(0x4a))(h, am, attr, maxsz, prot, attrs, file);
    LOGF("wrap_NtCreateSection(am=%x attr=%p prot=%x -> %x h=%p)", am, (void*)attr, prot, st, h ? *h : 0);
    return st;
}
static NTSTATUS wrap_NtDuplicateObject(HANDLE sp, HANDLE sh, HANDLE dp, HANDLE *dh, ACCESS_MASK am, u32 attr, u32 opt)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, HANDLE, HANDLE, HANDLE *, ACCESS_MASK, u32, u32))
                   hook_orig_by_ssn(0x3c))(sp, sh, dp, dh, am, attr, opt);
    LOGF("wrap_NtDuplicateObject(src=%p h=%p dst=%p -> %x newh=%p)", sp, sh, dp, st, dh ? *dh : 0);
    return st;
}
static NTSTATUS wrap_NtSetInformationProcess(HANDLE h, u32 cls, void *buf, u32 len)
{
    /* the game's poll probe: SIP(NULL, 0, 0x7fff00003000, 4) — fake success */
    if (!h && cls == 0 && len == 4) {
        static int probe_logged = 0;
        if (!probe_logged) { probe_logged = 1; LOGF("wrap_NtSetInformationProcess PROBE -> faked SUCCESS"); }
        return 0;
    }
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, u32, void *, u32))
                   hook_orig_by_ssn(0x1c))(h, cls, buf, len);
    LOGF("wrap_NtSetInformationProcess(h=%p cls=%x len=%x -> %x)", h, cls, len, st);
    return st;
}
static NTSTATUS wrap_NtOpenSection(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *))
                   hook_orig_by_ssn(0x37))(h, am, attr);
    LOGF("wrap_NtOpenSection(am=%x -> %x h=%p)", am, st, h ? *h : 0);
    return st;
}
static NTSTATUS wrap_NtCreateFile(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, void *iosb, void *alloc, u32 fa, u32 sh, u32 disp, u32 opt, void *ea, u32 ealen);

/* ---- PE export lookup + no-arg PE call ----------------------------------
 * Runs on game threads only (a valid wine TEB is required for PE calls).
 * Wine maps PE sections at their RVAs, so VA = image_base + RVA. */
static void *pe_export(const char *dllpath_suffix, const char *func, int depth)
{
    char path[512] = {0};
    u64 base = 0;
    FILE *fm = fopen("/proc/self/maps", "r");
    if (!fm) return NULL;
    char line[512];
    while (fgets(line, sizeof(line), fm)) {
        if (!strstr(line, dllpath_suffix)) continue;
        char *sp = strchr(line, '/');
        if (!sp) continue;
        base = strtoull(line, NULL, 16);
        size_t L = strlen(sp);
        while (L && (sp[L - 1] == '\n' || sp[L - 1] == '\r' || sp[L - 1] == ' '))
            sp[--L] = 0;
        snprintf(path, sizeof(path), "%s", sp);
        break;
    }
    fclose(fm);
    if (!base) return NULL;
    u8 *img = (u8 *)base;
    u32 e_lfanew = *(u32 *)(img + 0x3c);
    u8 *pe = img + e_lfanew;
    u32 exp_rva = *(u32 *)(pe + 24 + 112);   /* PE32+ DataDirectory[0].VA */
    u32 exp_sz  = *(u32 *)(pe + 24 + 116);
    if (!exp_rva || !exp_sz) return NULL;
    u8 *ed = img + exp_rva;
    u32 nnames = *(u32 *)(ed + 24);
    u32 *funcs = (u32 *)(img + *(u32 *)(ed + 28));
    u32 *names = (u32 *)(img + *(u32 *)(ed + 32));
    u16 *ords  = (u16 *)(img + *(u32 *)(ed + 36));
    for (u32 i = 0; i < nnames; i++) {
        char *nm = (char *)(img + names[i]);
        if (strcmp(nm, func)) continue;
        u32 rva = funcs[ords[i]];
        if (rva >= exp_rva && rva < exp_rva + exp_sz) {
            /* forwarder "DLL.Function" - follow it once */
            if (depth > 0) return NULL;
            char fwd[96];
            snprintf(fwd, sizeof(fwd), "%s", (char *)(img + rva));
            char *dot = strchr(fwd, '.');
            if (!dot) return NULL;
            *dot = 0;
            char dll2[120];
            snprintf(dll2, sizeof(dll2), "/%s.dll", fwd);
            return pe_export(dll2, dot + 1, depth + 1);
        }
        return img + rva;
    }
    return NULL;
}

static int call_pe_noarg(void *fn)
{
    int ret;
    /* SysV caller must provide the MS x64 shadow space and 16-alignment */
    __asm__ volatile(
        "movq %%rsp, %%rbx\n\t"
        "andq $-16, %%rsp\n\t"
        "subq $32, %%rsp\n\t"
        "call *%%rax\n\t"
        "movq %%rbx, %%rsp"
        : "=a"(ret)
        : "a"(fn)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "rbx", "memory");
    return ret;
}

static volatile int g_console_alloc = -1;   /* -1 untried, 0 failed, 1 ok */
static volatile int g_in_console_alloc;
static volatile int g_console_open_logged;  /* one-shot: a console-name
                             * open reached the file wrappers (run 147) */

/* One-shot AllocConsole on a game thread (valid TEB).  kernel32's
 * CreateFileW resolves CONIN$/CONOUT$ inside its own console helper and
 * never issues an NT open, so the NtCreateFile hook alone cannot supply
 * the console the game's CRT demands at startup. */
static void try_early_console(void)
{
    /* D2_NOCONSALLOC: run 260/261 — after the fail-gate patch unblocks
     * the CRT console spin, the FIRST ntdll-origin dispatch belongs to
     * the DRM init's dat-open tail, not the console task (run 260: first
     * d4 GATESKIPMISS #0 within 1ms of the AllocConsole log line; run
     * 261: derailed with the \??\...Splitmap-Shipping.dat chunk as r10).
     * The re-entrant AllocConsole inside that window corrupts the dat
     * open that feeds trap registration.  This gate suspends console
     * allocation entirely; the CRT console task survives via the patched
     * fail gate.  Revisit for the console milestone once the dat open
     * and registration are proven. */
    if (getenv("D2_NOCONSOLE") || getenv("D2_NOCONSALLOC")) return;
    int expected = -1;
    if (!__atomic_compare_exchange_n(&g_console_alloc, &expected, -2, 0,
                                     __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return;                              /* tried / in progress */
    g_in_console_alloc = 1;
    void *fn = pe_export("kernel32.dll", "AllocConsole", 0);
    int ok = fn ? call_pe_noarg(fn) : 0;
    g_in_console_alloc = 0;
    /* fn==0: kernel32 not resolvable yet — go back to -1 so a later
     * dispatch retries; ok==0 with a resolved fn means AllocConsole
     * refused (already has a console etc.) — permanent, stop retrying. */
    g_console_alloc = ok ? 1 : (fn ? 0 : -1);
    LOGF("console: early kernel32!AllocConsole=%p -> %d", fn, ok);
}

/* Detects a CONIN$/CONOUT$ open reaching the NtCreateFile/NtOpenFile
 * wrappers.  Run 147: alloc- or band-aid actions from this context are
 * lethal (re-entrant syscall context — derail storm, process death), so
 * this now only LOGS the first such open and returns 0 (the open passes
 * through unchanged and fails naturally; the dispatch trampoline owns
 * console creation).  Name logic shared by both hooks. */
static int console_name_fix(OBJECT_ATTRIBUTES *attr)
{
    if (!attr || !attr->ObjectName || attr->ObjectName->Length < 12) return 0;
    u16 *b = (u16 *)attr->ObjectName->Buffer;
    int n = attr->ObjectName->Length / 2;
    u16 *t = b + n - 7;
    int is_out = n >= 7 && (t[0] | 0x20) == 'c' && (t[1] | 0x20) == 'o' &&
                 (t[2] | 0x20) == 'n' && (t[3] | 0x20) == 'o' &&
                 (t[4] | 0x20) == 'u' && (t[5] | 0x20) == 't' && t[6] == '$';
    int is_in = 0;
    if (!is_out && n >= 6) {
        u16 *c = b + n - 6;
        is_in = (c[0] | 0x20) == 'c' && (c[1] | 0x20) == 'o' &&
                (c[2] | 0x20) == 'n' && (c[3] | 0x20) == 'i' &&
                (c[4] | 0x20) == 'n' && c[5] == '$';
    }
    if (!is_out && !is_in) return 0;
    /* Run 147: calling AllocConsole from INSIDE the NtCreateFile wrapper
     * (re-entrant syscall context) killed the process with the same
     * derail storm as run 146's gate-context call.  The trampoline
     * (ntdll-origin dispatches only) owns console creation now.  Here we
     * only LOG the mystery open once — in run 145 no console-name open
     * ever reached these wrappers — and pass it through untouched; it
     * fails naturally and the CRT's retry loop tries again until the
     * trampoline's AllocConsole lands. */
    if (!g_console_open_logged) {
        g_console_open_logged = 1;
        LOGF("console-name open reached wrapper (is_out=%d n=%d) caller=%llx "
             "— no action, trampoline owns console alloc",
             is_out, n, (unsigned long long)(uintptr_t)__builtin_return_address(1));
    }
    return 0;
}

/* Run 312d dat-open probe statics: snapshot of the first 8 am==0x80100080
 * NtCreateFile dispatches (the DRM's dat-open access mask), read by the
 * inspector from /proc/pid/mem — no logging from the dispatch context.
 * Run 313: slots are per-index (g_dat[8][12]) so earlier dispatches
 * survive; g_dat2* additionally catches ANY dispatch whose object name
 * contains "Split" (the dat-open, whatever its access mask), and
 * g_dat_all counts every wrap entry. */
volatile u64 g_dat_seq, g_dat[96], g_dat_res[24], g_dat_all;
volatile u64 g_dat2_seq, g_dat2[12], g_dat2_res[3];

static NTSTATUS wrap_NtCreateFile(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, void *iosb, void *alloc, u32 fa, u32 sh, u32 disp, u32 opt, void *ea, u32 ealen)
{
    /* CONOUT$/CONIN$: the game's CRT opens \??\CONOUT$ (console output)
     * and dies when it fails.  Wine resolves those names only for
     * processes that OWN a console (the symlinks are added to the owning
     * process's \??; runs 99-113).  The early AllocConsole (LPC-wrapper
     * trigger) should have run by now; if the first console-name open
     * still arrives without one, allocate here on the game's thread. */
    if (attr && attr->ObjectName && attr->ObjectName->Length >= 12 &&
        !g_in_console_alloc)
        console_name_fix(attr);
    NTSTATUS st = 0xC000001C;
    /* Run 312d: the dat-open dispatch provably reaches fn[0x55] (tables
     * limit 0x102 > 0x55, impl = this wrap, orig saved at hook time) yet
     * AFSTAT sees a clean c000001c with the iosb untouched.  Probe the
     * DRM dispatch (am==0x80100080, its exact DesiredAccess) WITHOUT any
     * logging: run 312/312b showed a LOGF here kills the wine chain at
     * startup (-11 before the game ever registers with lpcemu — this is
     * the only logging wrapper active under the remap, so the dispatch
     * context evidently cannot survive fprintf).  The first 8 dispatches
     * snapshot their args into g_dat_* statics; the inspector reads them
     * from /proc/pid/mem after the fact.  g_dat_st/g_dat_iosb0/1/*h come
     * from AFTER the orig call. */
    {
        static volatile int n_dat;
        int dat = (am == 0x80100080);
        u64 origf = hook_orig_by_ssn(0x55);
        __sync_add_and_fetch(&g_dat_all, 1);
        /* name-based dat-open trigger: scan the first 64 u16s for "Split" */
        int is_split = 0;
        if (attr && attr->ObjectName && attr->ObjectName->Buffer &&
            attr->ObjectName->Length >= 10 && attr->ObjectName->Length <= 0x800) {
            const u16 *b = (const u16 *)attr->ObjectName->Buffer;
            int nb = attr->ObjectName->Length / 2;
            /* run 346: the dat path is ~119 wchars and "Split" sits at
             * ~93 — the old 64-wchar cap never matched. Scan the whole
             * name (cap 512 wchars). */
            if (nb > 512) nb = 512;
            for (int i = 0; i + 4 < nb; i++) {
                if (b[i] == 'S' && b[i+1] == 'p' && b[i+2] == 'l' &&
                    b[i+3] == 'i' && b[i+4] == 't') { is_split = 1; break; }
            }
        }
        if (is_split) {
            volatile u64 *S = g_dat2;
            __sync_add_and_fetch(&g_dat2_seq, 1);
            S[0] = (u64)(uintptr_t)h;
            S[1] = am;
            S[2] = (u64)(uintptr_t)attr;
            S[3] = attr ? attr->Length : 0;
            S[4] = (attr && attr->ObjectName) ?
                   (u64)(uintptr_t)attr->ObjectName : 0;
            S[5] = (attr && attr->ObjectName) ? attr->ObjectName->Length : 0;
            S[6] = (attr && attr->ObjectName) ?
                   (u64)(uintptr_t)attr->ObjectName->Buffer : 0;
            S[7] = (u64)(uintptr_t)iosb;
            S[8] = (u64)(uintptr_t)alloc;
            S[9] = ((u64)fa << 32) | sh;
            S[10] = ((u64)disp << 32) | opt;
            S[11] = (u64)(uintptr_t)origf;
            st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, void *, u32, u32, u32, u32, void *, u32))
                  origf)(h, am, attr, iosb, alloc, fa, sh, disp, opt, ea, ealen);
            g_dat2_res[0] = (u32)st;
            g_dat2_res[1] = iosb ? *(volatile u32 *)iosb : 0;
            g_dat2_res[2] = h ? *(volatile u64 *)h : 0;
            return st;
        }
        if (dat && n_dat < 8) {
            int w = __sync_add_and_fetch(&n_dat, 1);
            if (w >= 1 && w <= 8) {
                volatile u64 *S = g_dat + (u64)(w - 1) * 12;
                S[0] = (u64)(uintptr_t)h;
                S[1] = am;
                S[2] = (u64)(uintptr_t)attr;
                S[3] = attr ? attr->Length : 0;
                S[4] = (attr && attr->ObjectName) ?
                       (u64)(uintptr_t)attr->ObjectName : 0;
                S[5] = (attr && attr->ObjectName) ?
                       attr->ObjectName->Length : 0;
                S[6] = (attr && attr->ObjectName) ?
                       (u64)(uintptr_t)attr->ObjectName->Buffer : 0;
                S[7] = (u64)(uintptr_t)iosb;
                S[8] = (u64)(uintptr_t)alloc;
                S[9] = ((u64)fa << 32) | sh;
                S[10] = ((u64)disp << 32) | opt;
                S[11] = (u64)(uintptr_t)origf;
                st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, void *, u32, u32, u32, u32, void *, u32))
                      origf)(h, am, attr, iosb, alloc, fa, sh, disp, opt, ea, ealen);
                volatile u64 *R = g_dat_res + (u64)(w - 1) * 3;
                R[0] = (u32)st;
                R[1] = iosb ? *(volatile u32 *)iosb : 0;
                R[2] = h ? *(volatile u64 *)h : 0;
                return st;
            }
        }
    }
    st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, void *, u32, u32, u32, u32, void *, u32))
          hook_orig_by_ssn(0x55))(h, am, attr, iosb, alloc, fa, sh, disp, opt, ea, ealen);
    return st;
}
static NTSTATUS wrap_NtOpenFile(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, void *iosb, u32 sh, u32 opt)
{
    if (attr && attr->ObjectName && attr->ObjectName->Length >= 12 &&
        !g_in_console_alloc)
        console_name_fix(attr);
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, u32, u32))
                   hook_orig_by_ssn(0x33))(h, am, attr, iosb, sh, opt);
    return st;
}
static NTSTATUS wrap_NtAllocateVirtualMemory(HANDLE proc, void **base, u64 zero_bits, u64 *size, u32 type, u32 prot)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, void **, u64, u64 *, u32, u32))
                   hook_orig_by_ssn(0x18))(proc, base, zero_bits, size, type, prot);
    LOGF("wrap_NtAllocVM(proc=%p base=%p *base=%p sz=%lx type=%x prot=%x -> %x)%s",
         proc, base, base ? *base : 0, size ? *size : 0, type, prot, st,
         (base && *base && (u64)*base >= 0x7fff00000000ULL && (u64)*base < 0x800000000000ULL) ? " *** HIGH BASE ***" : "");
    if (type == 0x3000 && prot == 4 && size && *size == 0x1000 && base) {
        u64 *q = (u64 *)base;
        LOGF("gate-alloc-frame: base_ptr=%p [%-2]=%lx [-1]=%lx [+1]=%lx [+2]=%lx [+3]=%lx",
             base,
             (unsigned long)((q - 2) ? *(q - 2) : 0),
             (q - 1) ? *(q - 1) : 0,
             (q + 1) ? *(q + 1) : 0,
             (q + 2) ? *(q + 2) : 0,
             (q + 3) ? *(q + 3) : 0);
    }
    return st;
}

/* ------------------------------------------------------------------
 * Gate pre-install.
 *
 * The game's VEH syscall gate needs [0x14ae76fe0] (gate_ptr) to point
 * at a qword whose high word passes the integrity check
 * (hi16 | 0x1725) == 0xd77f, and the trampolines `jmp [0x14ae76fe0]`
 * dispatch through it.  The game's own init only stores it ~11-15s
 * after launch (and under wine its alloc wrapper's out-param read is
 * unreliable), while dynamic dispatches happen earlier: the re-dispatch
 * check `mov r10,[gate_ptr]; mov r10,[r10]` NULL-derefs in that window
 * and the game storms in its VEH (or dies at +0x80d82da).
 *
 * The wine dispatcher derives its stack-args pointer from its own rsp
 * (ntdll.so+0x40f0c: lea r15,[rsp+0x28] after popping the return), so
 * an 8-byte stub `call [0x7ffe1000]; ret` entered via the patched
 * dynamic site is ABI-exact for args 5/6 ([retslot+0x28], standard
 * layout) as long as the trampoline xchg is NOPed (d2_combo V1 mode,
 * which is also the only mode compatible with the init's own 8-byte
 * stub).  We pre-install that stub on our own RWX page as soon as
 * d2_combo's patched integrity constant (49 81 fa 7f d7 00 00) is
 * visible at the known re-dispatch check site, so every dynamic
 * dispatch is valid from the earliest moment.  If the game's own init
 * later completes it simply re-points gate_ptr at its own page.
 * Writes to game globals go through /proc/self/mem so a read-only or
 * not-yet-decrypted page can't fault the host process. */
#define GATE_PTR_ADDR   0x14AE76FE0ULL
#define GATE_BASE_ADDR  0x14AE76FE8ULL
#define GATE_FLAG_ADDR  0x14B319ACCULL
#define CHK_SITE        (0x140000000ULL + 0x80D82E8) /* cmp r10,0xd77f */
static const u8 GATE_CHK_PATCHED[7] = {0x49,0x81,0xFA,0x7F,0xD7,0x00,0x00};
/* The stub must satisfy BOTH integrity constants: the original one
 * (hi16 0x90c3 | 0x1725 == 0x97e7, sites d2_combo doesn't patch) and
 * the patched one (0xd77f, for the D2_IMM_CALL GATE_CALL build).  The
 * 20-byte stub's first qword hi16 is 0xca5a: 0xca5a|0x1725 == 0xd77f
 * == 0x97e7 ✓✓.  Its leading `xchg [rsp],r15` undoes the dispatch
 * trampoline's parking xchg (d2_combo VC mode keeps those), so the
 * wine gate sees [rsp]=return, and stack args land at the standard
 * [retslot+0x28] it derives from its own rsp.  Layout:
 *   +00 4c 87 3c 24     xchg [rsp],r15      ; restore return/args
 *   +04 eb 06           jmp +6              ; over the magic bytes
 *   +06 5a ca           (integrity magic)
 *   +08 90 90 90 90
 *   +0c ff 14 25 00 10 fe 7f  call [0x7ffe1000]
 *   +13 c3              ret                 ; r15 invariant restored */
static const u8 GATE_STUB[20] = {
    0x4C,0x87,0x3C,0x24, 0xEB,0x06, 0x5A,0xCA,
    0x90,0x90,0x90,0x90,
    0xFF,0x14,0x25,0x00,0x10,0xFE,0x7F,
    0xC3,
};

/* V3 stub: un-parks the tail's xchg, remaps the 22H2 SSN through the
 * 512-entry table and calls wine's dispatcher.  Out-of-range (>= 0x1d9)
 * and unmapped (0xffff) SSNs return STATUS_INVALID_SYSTEM_SERVICE
 * instead of reaching fn_array with a wild index.  Bytes +6/+7 are the
 * integrity magic and are selected at install time to match the LIVE
 * check constant at the re-dispatch site:
 *   cmp 0xd77f (d2_combo IMM_CALL-patched) -> hi16 0xc37f (bytes 7f c3)
 *   cmp 0x97e7 (original syscall-gadget)   -> hi16 0x90c3 (bytes c3 90)
 * (hi16 | 0x1725 must equal the cmp constant; 0xca5a -> 0xdf7f passes
 * NEITHER — the old V2 stub sank every dispatch.)
 * Layout (the entry xchg is UNCONDITIONAL — run 289 proved it is
 * load-bearing on the error path, see install_engine):
 *   +00 4c 87 3c 24          xchg [rsp],r15        (un-park tail's xchg)
 *   +04 eb 10                jmp +0x10              (over magic/pad)
 *   +06 <magic b6> <magic b7>
 *   +08 .. +15               pad
 *   +16 3d 00 08 00 00       cmp eax,0x800          (table capacity)
 *   +1b 73 2b                jae error              (+0x48)
 *   +1d 0f b7 04 45 <t32>    movzx eax,word [TDT_REMAP + eax*2]
 *   +25 66 3d ff ff          cmp ax,0xffff
 *   +29 74 1d                je error               (+0x48)
 *   +2b ff 14 25 00 10 fe 7f call [0x7ffe1000]
 *   +32 c3                   ret
 *   +48 b8 1c 00 00 c0       mov eax,0xc000001c     (error)
 *   +4d c3                   ret
 * The 2048-entry word table lives at page+TDT_REMAP (imm32 at stub+0x21). */
static const u8 GATE_STUB_V3[0x4e] = {
    0x4C,0x87,0x3C,0x24, 0xEB,0x10, 0x5A,0xCA,
    0x90,0x90,0x90,0x90, 0x90,0x90,0x90,0x90, 0x90,0x90,0x90,0x90, 0x90,0x90,
    0x3D,0x00,0x08,0x00,0x00,
    0x73,0x2B,
    0x0F,0xB7,0x04,0x45, 0x00,0x00,0x00,0x00,   /* imm32 patched at runtime */
    0x66,0x3D,0xFF,0xFF,
    0x74,0x1D,
    0xFF,0x14,0x25,0x00,0x10,0xFE,0x7F,
    0xC3,
    /* +0x33 refuse logger (run 434): stash the refusing entry index
     * at pg+0x3a8 and bump the refuse counter at pg+0x3b0, then raise
     * c000001c.  Reached only via the +0x48 jmp; the success path
     * (+0x2b call / +0x32 ret) never executes this space.  disp32s
     * patched at install (base-dependent; defaults assume 0x70000000). */
    0x89,0x04,0x25,0xA8,0x03,0x00,0x70,          /* mov %eax,[pg+0x3a8] */
    0xFF,0x05,0xB0,0x03,0x00,0x70,               /* incl [pg+0x3b0] */
    0xB8,0x1C,0x00,0x00,0xC0,                    /* mov eax,0xc000001c */
    0xC3,                                        /* ret */
    0x90,0x90,                                   /* pad to +0x48 */
    0xEB,0xE9,                                   /* jmp +0x33 */
    0x90,0x90,0x90,0x90,                         /* old stub pad */
};

/* Win10 22H2 (build 19045) SSN -> wine stub SSN. Generated from j00ru
 * windows-syscalls x64/nt.csv (22H2 column) against wine PE ntdll stub
 * order (mov r10,rcx; mov eax,N at stub+3, export-mapped). 0xFFFF = no
 * wine stub.  NOTE: install_engine() fills the engine-page table at
 * TDT_REMAP with an IDENTITY map as a fallback, and build_remap_table()
 * overwrites it with the TRUE {alphabetical ntdll export index -> live
 * wine SSN} map parsed from the running ntdll PE (the game's tree values
 * are the builder's alphabetical walk counter — NtAllocateVirtualMemory
 * is index 123 but its wine stub SSN is 0x18; identity dispatched the
 * wrong syscall on every unit).  The table below is kept only as the
 * reference 19045->wine map
 * (0x9e->0x73 NtCompleteConnectPort, 0xa0->0x74 NtConnectPort,
 * 0xb8->0x81 NtCreatePort). */
static const unsigned short GATE_REMAP[512] = {
    0x0000,0x0001,0x0002,0x0003,0x0004,0x0005,0x0006,0x0007,
    0x0008,0x0009,0x000A,0x000B,0x000C,0x000D,0x000E,0x000F,
    0x0010,0x0011,0x0012,0x0013,0x0014,0x0015,0x0016,0x0017,
    0x0018,0x0019,0x001A,0x001B,0x001C,0x001D,0x001E,0x001F,
    0x0020,0x0021,0x0022,0x0023,0x0024,0x0025,0x0026,0x0027,
    0x0028,0x0029,0x002A,0x002B,0x002C,0x002D,0x002E,0x002F,
    0x0030,0x0031,0x0032,0x0033,0x0034,0x0035,0x0036,0x0037,
    0x0038,0x0039,0x003A,0x003B,0x003C,0x003D,0x003E,0x003F,
    0x0040,0x0041,0x0042,0x0043,0x0044,0x0045,0x0046,0x0047,
    0x0048,0x0049,0x004A,0x004B,0x004C,0x004D,0x004E,0x004F,
    0x0050,0x0051,0x0052,0x0053,0x0054,0x0055,0x0056,0x0057,
    0x0058,0x0059,0x005A,0x005B,0x005C,0x005D,0x005E,0x005F,
    0x0060,0x0061,0x0062,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0063,0xFFFF,0x0065,0x0066,
    0x0067,0x0068,0x0069,0xFFFF,0xFFFF,0x006A,0x006B,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x006C,0x006D,
    0xFFFF,0xFFFF,0x006E,0x006F,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0x0070,0xFFFF,0x0071,0xFFFF,0x0072,0x0073,0xFFFF,
    0x0074,0x0075,0x0076,0xFFFF,0xFFFF,0xFFFF,0x00A6,0x0077,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0078,0x0079,0xFFFF,
    0x007A,0x007B,0x007C,0x007D,0x007E,0x007F,0x0080,0xFFFF,
    0x0081,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0082,
    0x0083,0x0084,0x0085,0x0086,0xFFFF,0x0087,0xFFFF,0x0088,
    0xFFFF,0x0089,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x008A,0x008B,
    0x008C,0xFFFF,0xFFFF,0x008D,0x008E,0xFFFF,0xFFFF,0x008F,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0090,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x0091,0xFFFF,0x0092,
    0xFFFF,0x0093,0x0094,0x0095,0x0096,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0x0097,0x0098,0xFFFF,0xFFFF,0xFFFF,
    0x0099,0x009A,0x009B,0xFFFF,0x009C,0x009D,0xFFFF,0xFFFF,
    0x009E,0xFFFF,0x009F,0xFFFF,0xFFFF,0x00A0,0x00A1,0xFFFF,
    0x00A2,0x00A3,0x00A4,0x00A5,0xFFFF,0xFFFF,0x00A7,0x00A8,
    0x00A9,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00AA,0xFFFF,0xFFFF,
    0x00AB,0xFFFF,0x00AC,0x00AD,0xFFFF,0xFFFF,0xFFFF,0x00AE,
    0x00AF,0x00B0,0x00B1,0x00B2,0x00B3,0x00B4,0xFFFF,0xFFFF,
    0xFFFF,0x00B5,0xFFFF,0xFFFF,0x00B6,0xFFFF,0x00B7,0x00B8,
    0x00B9,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0x00BA,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00BB,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00BC,0xFFFF,0x00BD,0x00BE,
    0x00BF,0xFFFF,0xFFFF,0x00C0,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0x00C1,0xFFFF,0x00C2,0x00C3,0x00C4,0x00C5,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00C6,0xFFFF,0x00C7,0x00C8,
    0x00C9,0x00CA,0x00CB,0x00CC,0xFFFF,0xFFFF,0x00CD,0x00CE,
    0x00CF,0x00D0,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00D1,
    0x00D2,0xFFFF,0x00D3,0x00D4,0x00D5,0xFFFF,0x00D6,0xFFFF,
    0xFFFF,0xFFFF,0x00D7,0x00D8,0x00D9,0x00DA,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0x00DB,0xFFFF,0x00DC,0xFFFF,0xFFFF,0x00DD,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00DE,0x00DF,0xFFFF,
    0x00E0,0x00E1,0xFFFF,0x00E2,0xFFFF,0xFFFF,0xFFFF,0x00E3,
    0xFFFF,0x00E4,0x00E5,0xFFFF,0xFFFF,0x00E6,0xFFFF,0xFFFF,
    0x00E7,0xFFFF,0x00E8,0x00E9,0x00EA,0x00EB,0xFFFF,0xFFFF,
    0xFFFF,0x00EC,0xFFFF,0xFFFF,0x00ED,0xFFFF,0x00EE,0x00EF,
    0xFFFF,0xFFFF,0x00F0,0xFFFF,0x00F1,0xFFFF,0x00F2,0xFFFF,
    0x00F3,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0x00F4,0x00F5,0x00F6,
    0xFFFF,0x00F7,0x00F8,0xFFFF,0xFFFF,0x00F9,0xFFFF,0xFFFF,
    0x00FA,0x00FB,0xFFFF,0xFFFF,0x00FC,0x00FD,0x00FE,0xFFFF,
    0xFFFF,0xFFFF,0x00FF,0x0100,0x0101,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
    0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,0xFFFF,
};

static int mem_poke(u64 addr, const void *buf, size_t len)
{
    char p[64];
    snprintf(p, sizeof(p), "/proc/self/mem");
    int fd = open(p, O_RDWR);
    if (fd < 0) return -1;
    ssize_t n = pwrite(fd, buf, len, (off_t)addr);
    close(fd);
    return n == (ssize_t)len ? 0 : -1;
}

/* ---- engine slot maintenance (see install_engine) ----
 * KUSD in the game process is a READ-ONLY SHARED mapping of a wineserver
 * tmpfs file (7ffe0000-7ffe1000 r--s tmpmap-*): /proc/self/mem pwrite
 * fails EIO on it, and wine replaces the preloader's initial writable
 * placeholder with this shared page after our constructor runs — wiping
 * any early install.  Writes must escalate in-process:
 *   1. direct memcpy (works if the mapping is writable)
 *   2. mprotect RW + direct memcpy (works if VM_MAYWRITE is set)
 *   3. MAP_FIXED private anon replacement, contents preserved (always
 *      works; freezes wineserver's KUSD time updates in this process) */
#define ENGINE_SLOT     0x7ffe0100ULL
static volatile u64 g_engine_page;   /* page base; 0 = not installed */
static u64 g_ssn_tbl;                /* SSN-seed table (mmap'd next to the
                                      * engine page); 0 = not available */

/* Protection of the region containing addr, from /proc/self/maps, as a
 * PROT_* bitset (-1 if unknown).  Used by slot_write to restore the EXEC
 * bit its escalation strips: the console-task fail-gate patch at
 * 0x148072178 lives on a game code page (0x148072000) that the DRM's
 * unpacker maps r-x; mprotect-RW left it rw-p and the re-running CRT
 * console path died on the now-non-exec page (run 260: FWD/STUCKPARK
 * rip=14807257c right after the state-var reset). */
static int maps_prot_of(u64 addr)
{
    char line[512];
    FILE *f = fopen("/proc/self/maps", "r");
    int got = -1;
    if (!f) return -1;
    while (fgets(line, sizeof(line), f)) {
        u64 a, b; char perms[8];
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3) continue;
        if (addr < a || addr >= b) continue;
        got = 0;
        if (strchr(perms, 'r')) got |= PROT_READ;
        if (strchr(perms, 'w')) got |= PROT_WRITE;
        if (strchr(perms, 'x')) got |= PROT_EXEC;
        break;
    }
    fclose(f);
    return got;
}

static int slot_write(u64 addr, u64 val)
{
    volatile u64 *p = (volatile u64 *)(uintptr_t)addr;
    /* 1. direct (SIGSEGV-guarded: r--s shared page faults -> -1) */
    if (direct_poke(addr, &val, 8) == 0 && *p == val) return 0;
    /* 2. mprotect + direct (restore EXEC afterwards when the original
     * region had it; non-exec originals — the r--s KUSD engine slot,
     * game data — keep today's leave-RW behavior: lpcemu threads hold
     * raw pointers into the engine page) */
    u64 base = addr & ~0xfffULL;
    int orig_prot = maps_prot_of(addr);
    if (mprotect((void *)(uintptr_t)base, 0x1000,
                 PROT_READ | PROT_WRITE) == 0) {
        int ok = direct_poke(addr, &val, 8) == 0 && *p == val;
        if (orig_prot > 0 && (orig_prot & PROT_EXEC))
            mprotect((void *)(uintptr_t)base, 0x1000, orig_prot);
        if (ok) return 0;
    }
    /* 3. MAP_FIXED private replacement, contents preserved */
    u8 saved[0x1000];
    if (direct_peek(base, saved, sizeof(saved)) != 0) return -1;
    if (mmap((void *)(uintptr_t)base, 0x1000,
             PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED)
        return -1;
    memcpy((void *)(uintptr_t)base, saved, sizeof(saved));
    *(volatile u64 *)(uintptr_t)addr = val;
    {
        int ok = (*(volatile u64 *)(uintptr_t)addr == val);
        if (orig_prot > 0 && (orig_prot & PROT_EXEC))
            mprotect((void *)(uintptr_t)base, 0x1000, orig_prot);
        return ok ? 0 : -1;
    }
}

static int engine_slot_write(u64 val)
{
    return slot_write(ENGINE_SLOT, val);
}

/* ---- dispatcher thunk at [0x7ffe1000] ----
 * Wine's PE ntdll syscall stubs end in `call QWORD [0x7ffe1000]`
 * (KUSD+0x1000, per-process anon rw page; the stub fast path tests
 * KUSD+0x308 bit0 first).  The game's engine occupies this same slot
 * on Windows: its gadget chains do `mov r10,rcx; call [0x7ffe1000]`
 * with eax = 22H2 SSN and Windows args — ABI-identical to wine's stub
 * slow path.  Under wine the slot holds wine's own dispatcher, which
 * misreads game SSNs; the game's alloc wrapper then fails (eax<0 ->
 * rax=0), gate_ptr never stores, and the first dynamic dispatch
 * NULL-derefs at +0x80D82DA (the crash.txt signature).
 *
 * The thunk: save wine's dispatcher, remap eax through GATE_REMAP and
 * tail-jmp to it.  Callers are separated by RETURN ADDRESS: inside the
 * PE ntdll.dll mapping -> wine's own stub (pass unremapped); inside
 * the engine page -> the V3 stub's internal call, already remapped
 * (pass unremapped — else double remap); anything else -> game code
 * (gate-page trampolines, gadget chains, dynamic dispatch) -> remap.
 * Out-of-range (>= 0x1d9) and unmapped (0xffff) SSNs return
 * STATUS_INVALID_SYSTEM_SERVICE without touching wine's dispatcher. */
#define TDT_SLOT     0x7ffe1000ULL
/* 0x500 — the run-124..128-proven layout.  (Run 131's "storm at +4"
 * was NOT the game churning the slot: it was the logger's replay jmp
 * computing rip-after as lg+n+5 with n = the index AFTER the E9 — one
 * too many — landing every replay at TDT_CODE+4.  Fixed below; the
 * layout stays as proven.) */
#define TDT_CODE     0x500
#define TDT_ORIG     0x6a0
static u64 g_orig_known;   /* install-time wine dispatcher (run 366: the
                            * 0x6a0 qguard's fallback seed — the builder's
                            * template trashes TDT_ORIG before any beat can
                            * snapshot a plausible value) */
#define TDT_NLO      0x6a8
#define TDT_NHI      0x6b0
#define TDT_WLO      0x6b8   /* win32u.dll PE extent (win32k syscall stubs) */
#define TDT_WHI      0x6c0
#define TDT_OKCNT    0x6c8
#define TDT_FAILCNT  0x6d0
#define TDT_LASTSSN  0x6d8
#define TDT_FAKECNT  0x6e0
#define TDT_SPINOK   0x6e8   /* 64-byte bitmap, 512 SSN bits (D2_SPINOK) */
#define TDT_FWDCNT   0x730   /* dispatches forwarded unchanged (SSN>=0x800) */
#define TDT_DENYCNT  0x738   /* sweep self-destruct denies (0x2c/0x2d c0000005) */
#define TDT_BADSSNCNT 0x740  /* gate calls with garbage eax (>=0x10000) refused */
#define TDT_FWDSTUB  0x748   /* qword POINTER to the dthunk stub at pg+0xa80.
                              * Run 356: the dthunk's OK/FWD exits are
                              * `jmp [rip+disp]` — INDIRECT through memory —
                              * but run 299 computed the disp as if the
                              * instruction were a direct jmp, so the CPU
                              * read the STUB'S OWN FIRST CODE BYTES
                              * (65 4c 8b 1c 25.. = qword 0x251c8b4c65) as
                              * the jump target: non-canonical -> SIGSEGV
                              * si_addr=0 at rip=TDT_CODE+0xc9 -> STUBHEAL
                              * fabricated c000001c for EVERY dispatch that
                              * survived the remap (live proof run 355:
                              * fwd=41 == 41 STUBHEAL fixes at rip=700005c9
                              * addr=0; OKCNT stuck at 0 since run 299).
                              * This slot holds the real stub address and
                              * the disps now read it. */
#define TDT_BRET      0x760  /* last BADSSN caller return address (run 124: identify the 43 garbage-eax callers) */
#define TDT_BRCX      0x768  /* last BADSSN rcx */
#define TDT_BRDX      0x770  /* last BADSSN rdx */
#define TDT_DLSEQ     0xbf8  /* dispatch-logger sequence counter (run 128) */
#define TDT_DLRING    0xc00  /* 8 x 32B: {seq, trampoline ret, caller, SSN} */
#define TDT_DLCODE    0xd00  /* dispatch logger stub (entry-patched, ~100B) */
/* CODE sits at 0x500: the thunk grew to 0x11f bytes (terminate guard +
 * BADSSN garbage-eax check + BADSSN caller telemetry) and 0x500+0x11f =
 * 0x61f stays below the TDT slots at 0x6a0 and the FAKECNT/SPINOK
 * memset at 0x6e0 (run 82: an overlap zeroed the FAIL path's ret ->
 * silent death). */
/* diagnostics (engine mapping is 16 pages; all sub-4GB abs32-reachable):
 * per-orig-SSN dispatch counters, fail-path counters and last rcx/rdx —
 * written by the thunk itself at build time (never hot-patched).
 * The game's tree values are ALPHABETICAL ntdll export indexes (run
 * 133/27: the builder stores its in-order walk counter, up to 1462 for
 * wine's 1463 named exports), so every array is sized u32/u64[2048] and
 * the remap table is 2048 words at TDT_REMAP. */
#define TDT_DIAGCNT  0x1000  /* u32[2048]: shift-path dispatches per index */
#define TDT_DIAGFAIL 0x3000  /* u32[2048]: .fail entries per index */
#define TDT_DIAGRCX  0x5000  /* u64[2048]: last rcx per index */
#define TDT_DIAGRDX  0x9000  /* u64[2048]: last rdx per index */
#define TDT_REMAP    0xd000  /* u16[2048]: alphabetical export index -> live wine SSN
                              * (kuser-thunk .shift domain — the init's direct
                              * gate calls dispatch wine-alpha indices, run 133
                              * canary REMAP[123]=0x18) */
#define TDT_REMAP2   0xf000  /* u16[2048]: GAME service index -> live wine SSN.
                              * The ENGINE tail's table (session 43): the DRM
                              * trampolines pass their cookie-tree val (0..258,
                              * the game's OWN 259-name list — game 25 =
                              * NtQueryInformationProcess by ABI, NOT wine alpha
                              * idx 25 = a non-stub export) in eax; the old
                              * wine-alpha table at +0x21 read 0xffff for every
                              * tree val <= 108 -> the desc query failed every
                              * run -> registration built nothing -> the d4 deny
                              * storm.  Unknown services stay 0xffff -> the tail
                              * errors with 0xc000001c (loud, never a wrong
                              * syscall). */
#define TDT_ZERO     0xe000  /* 4KB zero region: the SPINOK bt reads here for
                              * indexes >= 512 (bit offset is unbounded in bt
                              * [abs],r11d and used to run into TDT slots);
                              * REMAP2 took the second half (0xf000) */
/* console-arm trampoline (session 30): the game's CRT console task spins
 * forever in CreateFileW(L"\\.\CONOUT$") because the detached game process
 * owns no console, and kernel32 resolves CONIN$/CONOUT$ inside its own
 * console helper (string-compare branch) so no NtCreateFile/NtOpenFile ever
 * reaches our hooks.  The trampoline sits IN FRONT of the dispatch path:
 * every [0x7ffe1000] entry first runs it; while the hook thread has armed
 * the flag (game process only, after hook_all() — kernel32 mapped, game
 * CRT not yet run) it calls try_early_console() once (AllocConsole), then
 * jmps to TDT_CODE with rsp, every GPR and rflags byte-identical.
 * Layout in the 0xd88-0xfff gap after the DLCODE logger: code 0xf00-0xf55,
 * enable flag byte 0xf80, original-dispatch qword 0xf88 (= pg+TDT_CODE). */
#define TDT_CONS      0xf00
#define TDT_CONS_FLAG 0xf80
#define TDT_CONS_ORIG 0xf88
/* raw-tail dispatch heal (session 31): the protection's Windows raw-syscall
 * stubs end in an 18-byte tail `48f71424 4c873c24 0f05 49f7d7 4c873c24 c3`
 * (notq/xchg/syscall/not/xchg/ret — pure obfuscation + r15 preservation, so
 * skipping it leaves [rsp]=ret, args 5/6 at +0x28/+0x30 exactly as wine's
 * dispatcher wants).  Once the SSN tree builds, these tails execute raw
 * `syscall` with a WINE SSN — which against the Linux table is a completely
 * different syscall (0x18 = sched_yield: the run-148 register-only spin).
 * Run 153's manual per-stub patch broke the spin and AllocConsole fired,
 * but the alloc kept returning c000001c: the dispatcher validates
 * (ssn & 0xfff) against a limit at tables+0x10 with the tables pointer in
 * TEB+0x370, and that pointer had been sabotaged (limit 0 rejects every
 * SSN — a clean c000001c with no fault).  The beat loop now installs a
 * heal stub on the engine page that verifies TEB+0x370 against the value
 * derived from the live dispatcher entry (ORIG - 0x40e1c + 0x9c280, both
 * offsets fixed in this ntdll.so build), repairs it, counts both events,
 * then jmps [TDT_TAILJMP] — and rewrites every matching raw tail to
 * `ff 24 25 <abs32>` = jmp qword [engine+TDT_TAILENTRY], a slot holding
 * the stub's address (7 bytes, self-contained; see tail_scan_patch).
 * Only r11 + flags are clobbered (both
 * dead at dispatcher entry); no pushes (the stack layout is ABI).  Stub +
 * data live in the free 0x80-0x47f window (guard at 0x480, the thunk
 * installer's memset starts at 0x1000). */
#define TDT_TAILHEAL 0x100   /* heal stub code (entered via patched tail) */
#define TDT_TAILABI  0x3d0   /* synthetic raw-tail dispatcher entry */
#define TDT_TAILRESTORE 0x3f0 /* raw-tail return restoration */
#define TDT_TAILPARK 0x1d0   /* 2-byte spin loop: fatal-fault parking.
                              * Run 167: was 0x178 — INSIDE the stub's
                              * 0x100..0x195 span, so the stub build
                              * overwrote the EB FE with stub bytes
                              * (sim: 98 49 = cwde;cmp r10,-2...) and a
                              * "parked" thread re-entered the stub and
                              * re-dispatched with fault-time registers —
                              * the run-165/166 FWD/park spirals.  0x1d0
                              * is in the free gap (stub ends 0x196,
                              * TAILDENY starts 0x1dc). */
#define TDT_TAILDENY 0x1dc   /* u32: wine SSN of the last tail deny */
#define TDT_TAILCNT  0x1e0   /* u32: tables-pointer repairs by the stub */
#define TDT_TAILN    0x1e4   /* u32: dispatches through patched tails */
#define TDT_TAILEXP  0x1e8   /* u64: expected TEB+0x370 (from ORIG) */
#define TDT_ARENA_LO 0x748   /* u64 mirror of g_arena_lo for the stub */
#define TDT_ARENA_HI 0x750   /* u64 mirror of g_arena_hi for the stub */
#define TDT_TAILJMP  0x1f0   /* u64: dispatcher entry (copied from ORIG) */
#define TDT_TAILENTRY 0x1f8  /* u64: patched-tail target = the heal stub */
#define TDT_PARKREG  0x200   /* u64[7]: stuck-park snapshot rip/addr/rax/
                              * rbx/rcx/rdx/rsp (free window to 0x47f) */
#define TDT_GLOG     0x2b0   /* u64[7]: gate-entry dispatch snapshot:
                              * ret, arg5, rdx, r9, r10, r8, ssn (glog) */
#define TDT_G2LOG    0x370   /* u64[7]: pre-remap dispatch snapshot (glog2):
                              * rsp, r10, rdx, r9, r8, raw tree val, r15 */
/* Run 295 SSNFIX: the DRM's SSN cookie tree (root [0x14b319ad8]) starts
 * with ONE seed node (the builder 0x1480adeec inserts exactly one
 * special export, key 0x00d2a3bf63f6b086 -> val 0x6f); the rest is
 * supposed to be populated by the registration reading the
 * Splitmap-Shipping.dat -- but the dat open's own thunk needs a tree
 * lookup that MISSES (key 0xb8afdc9c5b9995c3 absent), eax=-1 reaches
 * the wine dispatcher as SSN 0xffffffff -> c000001c for every DRM
 * syscall.  Fully circular on wine.  Fix: patch the lookup's miss path
 * 0x1480b177f (7-byte movb $1,[0x14b319acd]; the HIT path at 0x1480b177a
 * jumps straight to the epilogue 0x1480b178b, so hits never see this)
 * with `ff 24 25 <abs32>` -> jmp [pg+TDT_SSNSLOT]; the slot points at
 * a 67-byte stub at pg+TDT_SSNSTUB that scans a {u64 key; u32 ssn}
 * table in a dedicated mmap (g_ssn_tbl; run 306: 253 pairs outgrew the
 * page's 0x900-0x1000 window).  Hit -> eax = wine SSN, miss flag
 * = 0; miss -> eax = -1, flag = 1 (unchanged semantics).  Exit:
 * movabs r11,<epilogue>; push; ret (the image is 3.6GB above the
 * engine page: no rel32).  Clobbers r11/rdx/flags only; rbx (the key),
 * r10 and the stack are preserved. */
#define TDT_SSNSTUB  0x800   /* stub code (97B, entered via patched miss) */
#define TDT_SSNSLOT  0x8f8   /* u64: stub address (the patch's jmp target) */
#define TDT_SSNCNT   0x8f0   /* u32: stub fire counter (watcher-visible) */
/* Run 306: the seed table outgrew the page's 0x900-0x1000 free window
 * (253 {cookie -> wine SSN} pairs = 4048B), so it lives in its own mmap
 * right after the engine page (g_ssn_tbl, 0x2000 bytes = 512 entries).
 * The stub reaches it via movabs (abs64), so the address is free. */
#define SSN_TBLN     512
/* Run 154: with the tails patched, the game survived AllocConsole (->1)
 * but died silently 11.4s later — a SENT SIGSEGV (no dmesg, no wine
 * unhandled-exception printout, DENYCNT untouched, no NOTERM log), right
 * after the DHEALW cascade's last heal resumed game code with a corrupt
 * context.  Wine maps STATUS_ACCESS_VIOLATION terminations to a real
 * raise(SIGSEGV), so the killer is NtTerminateProcess(self, c0000005) —
 * and the raw-tail path is the ONE terminate route left unguarded (the
 * V3 thunk guard covers [0x7ffe1000] entries, D2_NOTERM covers the
 * fn_array hooks; the tails jmp straight to the dispatcher past both).
 * Run 155: the first deny attempt read the SSNs from TDT_REMAP — wrong
 * domain (that table is keyed by ALPHABETICAL EXPORT INDEX, not game
 * SSN) — read 0xffff and the deny never armed; the game died again.
 * The tail path carries WINE SSNs (the descrambler's node+0x28); the
 * wine SSNs are measured from the PE ntdll stubs themselves:
 * NtTerminateProcess = 0x2c, NtTerminateThread = 0x53 (same values as
 * the game's 22H2 SSNs and the D2_LPCH_ONLY hook list, by coincidence).
 * The stub denies NtTerminateProcess(r10=-1) and NtTerminateThread
 * (r10=-2) with eax=c0000022 + ret, counted in the same TDT_DENYCNT the
 * watcher already reads.  Wine never calls its own Nt functions through
 * the protection's stub thicket, so this cannot block legitimate wine
 * terminates. */
static volatile int g_thunk_installed;
static volatile int g_remap_built;   /* true {index -> wine SSN} table in place */
static volatile int g_gp_nop_done;   /* builder GP1/GP2 stores NOPed */
static volatile int g_seedp_done;    /* desc-query fail branch uses rdi */
static volatile int g_lpad_done;     /* 0xe0000a00 syscall proxy mapped */
static volatile int g_lowmap_done;   /* low 8KB mapped RW (run 414) */
static volatile int g_lpad_stash_seen; /* proxy result logged once */
static volatile int g_tail_heal;     /* raw-tail heal stub installed */
static volatile u32 g_tail_patched;  /* raw tails rewritten so far */
/* Slot addresses (P+10) of every tail we patched.  The patch is a
 * slot-write then a jmp-write, so a dispatching thread can be caught
 * between them (run 157): the tripwire ENOSYSes its raw syscall, rcx is
 * left at P+10 (the syscall's return-address side effect), and the slot
 * bytes then execute as `add [rcx],al` against the r-x code page — a
 * SIGSEGV with rip == addr == rcx at a registered slot.  The handler
 * uses this registry to complete the half-done dance exactly instead of
 * walking the stack (the walk resumed at rip=1 and cascaded to death). */
#define TAIL_NSLOT 64
static volatile u64 g_tail_slot[TAIL_NSLOT];
static volatile int g_tail_nslot;
static volatile int g_cons_arm;      /* hook thread wants the console
                                      * trampoline flag set once the engine
                                      * page exists (game process only) */

/* RUN 384: install-time body snapshot.  The builder replaced the thunk
 * body (0x505+) WITHIN the pre-first-beat window — the beat-time
 * sig-gated snapshot in stub_reseed never saw our bytes, so no restore
 * ever fired and the builder's body ran the whole boot: it fake-succeeds
 * the dat-open dispatch (its own deny table) leaving iosb/handle
 * untouched (AFSTAT datslot st=0/iosb garbage/h=0), the L1res
 * check-open reads -1, the nameobjs keep len=0, FIND1 looks up an
 * empty name, and the registration starves into the 0x15cb
 * crash-retry sweep.  Snapshot the body HERE (entry patch in place,
 * logger live) and let stub_reseed region 4 restore from it. */
static u8 g_body_snap[0x120];
static int g_body_have;
static u64 g_body_snap_seq;

static int install_dispatcher_thunk(u8 *pg)
{
    u64 orig = 0;
    if (g_orig_known) {
        /* run 367: this function re-runs (beat retries, wine re-init);
         * a previous pass already rewrote TDT_SLOT to our cons
         * trampoline, so re-peeking the slot yields pg+0xf00 — planting
         * it into TDT_ORIG closed the dispatch loop
         * 0x500 -> logger -> 0x55d -> cons -> 0x500 at 42M/s.  Keep the
         * first-resolved dispatcher for the process lifetime. */
        orig = g_orig_known;
    } else if (!mem_peek(TDT_SLOT, &orig, 8) || !orig ||
               ((u64)(uintptr_t)pg <= orig &&
                orig < (u64)(uintptr_t)pg + 0x2000000)) {
        LOGF("dthunk: [0x7ffe1000] not ready (peek fail or 0)");
        return -1;
    }
    if ((u64)(uintptr_t)pg <= orig &&
        orig < (u64)(uintptr_t)pg + 0x2000000) {
        /* slot holds an in-page pointer (our cons or builder trash):
         * recover the true wine dispatcher from the unix ntdll.so
         * mapping (dispatcher head = ntdll.so base + 0x40e1c) */
        u64 nbase = 0;
        FILE *fm2 = fopen("/proc/self/maps", "r");
        char line2[512];
        while (fm2 && fgets(line2, sizeof(line2), fm2)) {
            u64 a, b;
            if (sscanf(line2, "%lx-%lx", &a, &b) != 2) continue;
            if (strstr(line2, "x86_64-unix/ntdll.so") &&
                strstr(line2, "r--p") && (a & 0xfff) == 0) {
                nbase = a;
                break;
            }
        }
        if (fm2) fclose(fm2);
        if (!nbase) {
            LOGF("dthunk: slot in-page and no ntdll.so base — retrying");
            return -1;
        }
        orig = nbase + 0x40e1c;
        LOGF("dthunk: slot in-page (%lx) — recovered dispatcher %lx "
             "from ntdll.so base %lx", (u64)(uintptr_t)pg + TDT_CONS,
             orig, nbase);
    }
    /* PE ntdll.dll extent (stub slow-path return addresses).  Wine maps
     * the PE headers file-backed but the TEXT as a contiguous ANON r-x
     * segment right after (no path in maps), so extend hi across
     * contiguous pathless mappings. */
    u64 nlo = ~0ULL, nhi = 0;
    FILE *fm = fopen("/proc/self/maps", "r");
    char line[512];
    int seen_ntdll_pe = 0;
    while (fm && fgets(line, sizeof(line), fm)) {
        u64 a, b;
        if (sscanf(line, "%lx-%lx", &a, &b) != 2) continue;
        if (!seen_ntdll_pe) {
            if (!strstr(line, "/ntdll.dll")) continue;
            nlo = a; nhi = b; seen_ntdll_pe = 1;
            continue;
        }
        /* extend across contiguous pathless (anon) mappings */
        if (a == nhi && !strchr(line, '/')) { nhi = b; continue; }
        if (a > nhi) break;   /* gap: PE region fully covered */
    }
    if (fm) fclose(fm);
    if (nlo >= nhi) {
        LOGF("dthunk: no PE ntdll.dll mapping found");
        return -1;
    }
    /* win32u.dll PE extent: its syscall stubs (win32k SSNs 0x1000+,
     * e.g. 0x147a during user32 init) take the SAME [0x7ffe1000] slow
     * path, and their return addresses are inside win32u — run 74
     * crashed user32 init because only ntdll rets were accepted. */
    u64 wlo = ~0ULL, whi = 0;
    fm = fopen("/proc/self/maps", "r");
    int seen_win32u_pe = 0;
    while (fm && fgets(line, sizeof(line), fm)) {
        u64 a, b;
        if (sscanf(line, "%lx-%lx", &a, &b) != 2) continue;
        if (!seen_win32u_pe) {
            if (!strstr(line, "/win32u.dll")) continue;
            wlo = a; whi = b; seen_win32u_pe = 1;
            continue;
        }
        if (a == whi && !strchr(line, '/')) { whi = b; continue; }
        if (a > whi) break;
    }
    if (fm) fclose(fm);
    if (wlo >= whi)
        LOGF("dthunk: no PE win32u.dll mapping found (win32k rets will fwd)");
    u8 *t = pg + TDT_CODE;
    {
        /* Filter by return address: inside the PE ntdll = wine's own
         * stub slow path, standard ABI, dispatch untouched.  Anything
         * else (gadget direct call, gate trampoline) = game origin: the
         * game's engine pops one stack slot before reading args 5/6
         * (its wrappers store type/protect one slot low, e.g. the gate
         * alloc keeps type at [wr_rsp-0x38], protect at -0x30), so drop
         * our return address — wine's dispatcher then reads arg5 at
         * entry+0x28 exactly where the game's engine would.  Without
         * the drop every 5/6-arg game syscall reads shifted garbage:
         * the gate-page alloc got protect=0x3000 (INVALID_PARAMETER),
         * the RX protect a garbage &oldprot -> AV -> terminate storm.
         *
         * Shift path also records per-SSN diagnostics (attempt counter,
         * last rcx/rdx, fail counter — see TDT_DIAG*), and consults the
         * D2_SPINOK bitmap: a listed SSN returns STATUS_SUCCESS without
         * dispatching (experiment: unstick the 0x6c/0x0 wait loops).
         * r11d holds the orig SSN (volatile, syscall clobbers it anyway);
         * rax is scratch until the remap re-derives it; r10 (syscall
         * arg1) and all callee-saved regs are untouched. */
        /* Encoding verified against the PE ntdll stub: `call qword
         * ds:0x7ffe1000` (slow path) — entered by CALL with the stub's
         * ret on top, eax=SSN, r10=arg0.  The .pass path restores
         * eax=SSN and jmps [ORIG] with the stub's ret back on top —
         * byte-identical to the stub calling the dispatcher directly.
         * .pass fires when the ret is inside PE ntdll OR PE win32u
         * (win32k SSNs 0x1000+ dispatch through the same slot; run 74
         * killed user32 init rejecting SSN 0x147a).  .shift (any other
         * caller = game engine) records diagnostics and consults the
         * D2_SPINOK bitmap (listed SSN -> fake STATUS_SUCCESS); indexes
         * under 0x800 go through the TDT_REMAP table ({alphabetical
         * ntdll export index -> live wine SSN}); 0x800..0xffff is
         * FORWARDED UNCHANGED to [ORIG] (.fwd, counted in
         * FWDCNT) — never fabricate errors for plausible win32k SSNs
         * (run 74: .fail indexed DIAGFAIL with SSN 0x147a past the
         * mapping).  Garbage eax (>= 0x10000 — a stale NTSTATUS the
         * game carries into a non-syscall gate call) is REFUSED via
         * .badssn: STATUS_INVALID_SYSTEM_SERVICE without dispatching
         * (run 118: forwarding 0xc0000027 sent wine's dispatcher wild,
         * infinite rip=page+0x53 fault storm).
         * .fail only fires for unmapped game indexes (<0x800, table says
         * 0xffff) and returns STATUS_INVALID_SYSTEM_SERVICE.
         * r11 is scratch on the syscall ABI; r10 untouched.  Every
         * rip-relative disp below is patched at its exact position
         * (disp = start + opcode bytes; rel end = insn end). */
                static const u8 code[] = {
            0x3D, 0x2C, 0, 0, 0,              /* 0x00 cmp eax,0x2c */
            0x74, 0x0F,                       /* 0x05 je TERMP */
            0x3D, 0x2D, 0, 0, 0,              /* 0x07 cmp eax,0x2d */
            0x75, 0x23,                       /* 0x0c jne OK0 */
            0x49, 0x83, 0xFA, 0xFE,           /* 0x0e cmp r10,-2 */
            0x75, 0x1D,                       /* 0x12 jne OK0 */
            0xEB, 0x06,                       /* 0x14 jmp CODECHK */
            0x49, 0x83, 0xFA, 0xFF,           /* 0x16 TERMP: cmp r10,-1 */
            0x75, 0x15,                       /* 0x1a jne OK0 */
            0x90, 0x90, 0x90, 0x90,           /* 0x1c CODECHK: (code check
                                                 removed — deny any code) */
            0x90, 0x90, 0x90, 0x90,           /* 0x20 */
            0xF0, 0xFF, 0x05, 0, 0, 0, 0,     /* 0x24 DENY: lock inc dword [rip+DENYCNT] */
            0xB8, 0x22, 0, 0, 0xC0,           /* 0x2b mov eax,0xc0000022 */
            0xC3,                             /* 0x30 ret (deny sweep terminate) */
            0x50,                             /* 0x31 OK0: push rax */
            0x4C, 0x8B, 0x5C, 0x24, 0x08,     /* 0x32 mov r11,[rsp+8] */
            0x4D, 0x3B, 0x1D, 0, 0, 0, 0,     /* 0x37 cmp r11,[rip+NLO] */
            0x72, 0x0B,                       /* 0x3e jb WCHK */
            0x4D, 0x3B, 0x1D, 0, 0, 0, 0,     /* 0x40 cmp r11,[rip+NHI] */
            0x72, 0x14,                       /* 0x47 jb PASS (in ntdll:
                                                 r11 < NHI — run 135: this
                                                 byte was 0x73/jae BY TYPO,
                                                 inverting the check: every
                                                 caller shifted, and the
                                                 true index table failed
                                                 wine's own SSNs; the old
                                                 identity table masked it
                                                 by remapping 1:1) */
            0xEB, 0x19,                       /* 0x49 jmp SHIFT */
            0x4D, 0x3B, 0x1D, 0, 0, 0, 0,     /* 0x4b WCHK: cmp r11,[rip+WLO] */
            0x72, 0x10,                       /* 0x52 jb SHIFT */
            0x4D, 0x3B, 0x1D, 0, 0, 0, 0,     /* 0x54 cmp r11,[rip+WHI] */
            0x73, 0x07,                       /* 0x5b jae SHIFT */
            0x58,                             /* 0x5d PASS: pop rax */
            0xFF, 0x25, 0, 0, 0, 0,           /* 0x5e jmp [rip+ORIG] */
            0x58,                             /* 0x64 SHIFT: pop rax */
            0x89, 0x05, 0, 0, 0, 0,           /* 0x65 mov [rip+LASTSSN],eax */
            0x41, 0x89, 0xC3,                 /* 0x6b mov r11d,eax */
            0x3D, 0x00, 0x08, 0, 0,           /* 0x6e cmp eax,0x800 */
            0x73, 0x7B,                       /* 0x73 jae BADSSN (0xf0) */
            0x42, 0xFF, 0x04, 0x9D, 0, 0, 0, 0,/* 0x75 inc dword [DIAGCNT+r11*4] */
            0xB8, 0, 0, 0, 0,                 /* 0x7d mov eax,DIAGRCX */
            0x4A, 0x89, 0x0C, 0xD8,           /* 0x82 mov [rax+r11*8],rcx */
            0xB8, 0, 0, 0, 0,                 /* 0x86 mov eax,DIAGRDX */
            0x4A, 0x89, 0x14, 0xD8,           /* 0x8b mov [rax+r11*8],rdx */
            0x44, 0x0F, 0xA3, 0x1C, 0x25, 0, 0, 0, 0,/* 0x8f bt dword [SPINOK],r11d */
            0x73, 0x0A,                       /* 0x98 jae REM (not in spinok) */
            0xF0, 0xFF, 0x05, 0, 0, 0, 0,     /* 0x9a FAKEOK: lock inc dword [rip+FAKECNT] */
            0x31, 0xC0,                       /* 0xa1 xor eax,eax */
            0xC3,                             /* 0xa3 ret (fake STATUS_SUCCESS) */
            0x42, 0x0F, 0xB7, 0x04, 0x5D, 0, 0, 0, 0,/* 0xa4 REM: movzx eax,word[TAB+r11*2] */
            0x66, 0x3D, 0xFF, 0xFF,           /* 0xad cmp ax,0xffff */
            0x74, 0x1C,                       /* 0xb1 je FAIL (unmapped game ssn) */
            0xF0, 0x48, 0xFF, 0x05, 0, 0, 0, 0,/* 0xb3 lock inc qword [rip+OKCNT] */
            0xFF, 0x25, 0, 0, 0, 0,           /* 0xbb jmp [rip+ORIG] */
            0xF0, 0x48, 0xFF, 0x05, 0, 0, 0, 0,/* 0xc1 FWD: lock inc qword [rip+FWDCNT] */
            0xFF, 0x25, 0, 0, 0, 0,           /* 0xc9 jmp [rip+ORIG] */
            0xF0, 0x48, 0xFF, 0x05, 0, 0, 0, 0,/* 0xcf FAIL: lock inc qword [rip+FAILCNT] */
            0x42, 0xFF, 0x04, 0x9D, 0, 0, 0, 0,/* 0xd7 inc dword [DIAGFAIL+r11*4] */
            0xB8, 0x1C, 0, 0, 0xC0,           /* 0xdf mov eax,0xc000001c */
            0xC3,                             /* 0xe4 ret */
            0x90, 0x90, 0x90, 0x90, 0x90,     /* 0xe5 pad to 0xf0 (run 119:
                                                 block appended at 0xe5 while
                                                 jae/disp targeted 0xf0 — the
                                                 jae landed on the lock-inc's
                                                 zero disp32 = add [rax],al
                                                 with the SSN in rax -> 100M
                                                 faults/s at addr=ssn) */
            0x90, 0x90, 0x90, 0x90, 0x90,
            0x90,
            0x3D, 0, 0, 0x01, 0,              /* 0xf0 BADSSN: cmp eax,0x10000
                                                 (run 246 lab: the immediate was
                                                 mis-encoded 0x100 — 0,0x01,0,0 —
                                                 so every game-origin SSN
                                                 >= 0x800 hit the refuse path
                                                 with c000001c; win32u 0x15cb
                                                 among them, BADSSN=41, and the
                                                 DRM answered with its 100000-
                                                 attempt self-destruct sweep.
                                                 With 0x10000, 0x800..0xffff
                                                 reaches FWD and wine's
                                                 dispatcher routes 0x1000-0x1fff
                                                 through the win32u table
                                                 (TEB+0x370 tables, selector
                                                 (ssn>>8)&0x30); live limit
                                                 0x604 > 0x5cb.) */
            0x72, 0xCA,                       /* 0xf5 jb FWD (plausible win32k) */
            0xF0, 0x48, 0xFF, 0x05, 0, 0, 0, 0,/* 0xf7 lock inc qword [rip+BADSSNCNT] */
            0x48, 0x8B, 0x44, 0x24, 0x08,     /* 0xff mov rax,[rsp+8] (game caller ret;
                                                 entry state: [rsp]=0x57 trampoline ret,
                                                 [rsp+8]=caller — SHIFT already popped) */
            0x48, 0x89, 0x05, 0, 0, 0, 0,     /* 0x104 mov [rip+BRET],rax */
            0x48, 0x89, 0x0D, 0, 0, 0, 0,     /* 0x10b mov [rip+BRCX],rcx */
            0x48, 0x89, 0x15, 0, 0, 0, 0,     /* 0x112 mov [rip+BRDX],rdx */
            0xB8, 0x1C, 0, 0, 0xC0,           /* 0x119 mov eax,0xc000001c */
            0xC3,                             /* 0x11e ret (garbage eax -> clean error) */
        };

        memcpy(t, code, sizeof(code));
        /* dispatch logger (run 128): the derailed dispatch never
         * completes (ok frozen at 2188), so the dthunk entry must
         * record EVERY gate dispatch — seq + caller + SSN in a 64-slot
         * ring at TDT_DLRING; derail_heal dumps the tail at DHEAL0.
         * Entry patch: cmp eax,0x2c (5B) -> jmp logger; logger replays
         * the displaced cmp and jmps back to TDT_CODE+5. */
        {
            u8 *lg = pg + TDT_DLCODE;
            u8 *ring = pg + TDT_DLRING;
            u64 seq_addr = (u64)(pg + TDT_DLSEQ);
            u8 c[136];
            int n = 0;
            /* ring zeroing BEFORE the logger write: 0xc00+0x100 ends at
             * 0xd00 where the logger lives (run 129: memset 0x200 wiped
             * the logger and every dispatch died at rip=0xd00 zeros) */
            memset(ring, 0, 0x100);
            *(volatile u64 *)(pg + TDT_DLSEQ) = 0;
            c[n++] = 0x9C;                          /* pushfq */
            c[n++] = 0x50;                          /* push rax */
            c[n++] = 0x51;                          /* push rcx */
            c[n++] = 0x52;                          /* push rdx */
            c[n++] = 0x56;                          /* push rsi */
            c[n++] = 0x57;                          /* push rdi */
            c[n++] = 0x41; c[n++] = 0x52;           /* push r10 */
            c[n++] = 0x41; c[n++] = 0x53;           /* push r11 */
            c[n++] = 0x48; c[n++] = 0xA1;           /* mov rax,[seq] */
            memcpy(c + n, &seq_addr, 8); n += 8;
            c[n++] = 0x48; c[n++] = 0xFF; c[n++] = 0xC0;   /* inc rax */
            c[n++] = 0x48; c[n++] = 0xA3;           /* mov [seq],rax */
            memcpy(c + n, &seq_addr, 8); n += 8;
            c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0xC1;   /* mov rcx,rax */
            c[n++] = 0x48; c[n++] = 0x83; c[n++] = 0xE0; c[n++] = 0x07; /* and rax,7 */
            c[n++] = 0x48; c[n++] = 0xC1; c[n++] = 0xE0; c[n++] = 0x05; /* shl rax,5 */
            c[n++] = 0x48; c[n++] = 0x05;           /* add rax,ring */
            { u32 lo = (u32)(u64)ring; memcpy(c + n, &lo, 4); n += 4; }
            c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x08;   /* [slot]=seq */
            /* entry frame: [rsp]=trampoline ret, [rsp+8]=caller;
             * saved rax (SSN) at [rsp+0x30] (flags + 7 regs below) */
            c[n++] = 0x48; c[n++] = 0x8B; c[n++] = 0x54; c[n++] = 0x24; c[n++] = 0x40; /* rdx=[rsp+0x40] tramp ret */
            c[n++] = 0x48; c[n++] = 0x8B; c[n++] = 0x74; c[n++] = 0x24; c[n++] = 0x48; /* rsi=[rsp+0x48] caller */
            c[n++] = 0x48; c[n++] = 0x8B; c[n++] = 0x7C; c[n++] = 0x24; c[n++] = 0x30; /* rdi=[rsp+0x30] SSN */
            c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x50; c[n++] = 0x08;   /* [slot+8]=tret */
            c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x70; c[n++] = 0x10;   /* [slot+16]=caller */
            c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x78; c[n++] = 0x18;   /* [slot+24]=ssn */
            c[n++] = 0x41; c[n++] = 0x5B;           /* pop r11 */
            c[n++] = 0x41; c[n++] = 0x5A;           /* pop r10 */
            c[n++] = 0x5F;                          /* pop rdi */
            c[n++] = 0x5E;                          /* pop rsi */
            c[n++] = 0x5A;                          /* pop rdx */
            c[n++] = 0x59;                          /* pop rcx */
            c[n++] = 0x58;                          /* pop rax */
            c[n++] = 0x9D;                          /* popfq */
            c[n++] = 0x3D; c[n++] = 0x2C; c[n++] = 0; c[n++] = 0; c[n++] = 0; /* cmp eax,0x2c */
            c[n++] = 0xE9;                          /* jmp TDT_CODE+5 */
            /* n = the index AFTER the E9 here; the E9 sits at lg+(n-1),
             * so rip-after = lg+(n-1)+5 = lg+n+4.  (Run 131: "+5" here
             * landed every replay one byte short, at TDT_CODE+4 — the
             * displaced cmp's last byte — and the resulting fault storm
             * made the loader's syscalls fail -> IAT-write fault ->
             * wine handler spin -> freeze.) */
            { s32 rr = (s32)((u64)(pg + TDT_CODE + 5) - ((u64)lg + n + 4));
              memcpy(c + n, &rr, 4); n += 4; }
            memcpy(lg, c, n);
            /* entry patch over the body's first 5 bytes */
            { u8 ent[5] = {0xE9, 0, 0, 0, 0};
              s32 rr = (s32)((u64)lg - ((u64)(pg + TDT_CODE) + 5));
              memcpy(ent + 1, &rr, 4);
              memcpy(t, ent, 5);
              /* body snapshot deferred to post-fixup (run 412): this
               * point sits BEFORE the rip-relative disp/abs32 fixup
               * block, so the run-384 snapshot held disp32=0 for every
               * rip-relative slot — each region-4 restore then wrote a
               * poisoned body back (PASS jmp [rip+0] -> #GP si_addr=0
               * at TDT_CODE+0x5e, STUBHEAL c000001c, the 0x1480b1bc3
               * C5DELIVER cascade). */
              LOGF("dthunk: dispatch logger at %lx ring=%lx entry->%lx (%dB)",
                   (u64)lg, (u64)ring, (u64)lg, n); }
        }
        /* RUN 304 ROOT CAUSE (the d4 storm): this movzx read TDT_REMAP -
         * the run-133 ALPHABETICAL export domain - while the kuser traffic
         * carries SSN-domain vals.  Proof (run 303, all live): the DLRING
         * frames are wine-SSN semantics (raw 0x19 = NtQueryInformation-
         * Process basic-info frame r10=-1/rdx=0/r9=0x30; raw 0x2c = the
         * terminate the guard denies by SSN); all 6 ABI seeds match SSN
         * identity (val 25->0x19, 63->0x3f, 54->0x36, 17->0x11, 39->0x27,
         * 85->0x55); and REMAP[0x55] = LdrRegisterDllNotification (alpha
         * 85, non-stub -> 0xffff).  So EVERY SSN-val dispatch died
         * c000001c: the Splitmap-Shipping.dat open (0x55, the AFSTAT
         * site), the 0x18 allocs, 0x6/0xf.  The .dat never opened, its
         * registry record never filled, FIND1('Splitmap-Shipping.dat')
         * missed (live rax=0, nameobj len=0), REGB/ITER/INS2 never fired,
         * and the registered-traps set/opmap stayed empty sentinels - the
         * empty registration behind the 100k d4 c000001d storm.  Read
         * TDT_REMAP2 (the SSN-domain table: NOIDENT2 posture + env seeds,
         * refreshed by the same build_remap_table beat) instead.  The
         * alphabetical REMAP stays built but is now unreferenced; the
         * run-133 canary (alpha 123 -> 0x18) was a coincidental hit from
         * the superseded model. */
        u32 tab = (u32)(u64)(pg + TDT_REMAP2);
        memcpy(t + 0xa9, &tab, 4);
        /* rip-relative data slots: disp at start+opcode bytes; rel end = insn end */
        u32 r;
        r = (u32)((u64)pg + TDT_DENYCNT - ((u64)pg + TDT_CODE + 0x2b));
        memcpy(t + 0x27, &r, 4);
        r = (u32)((u64)pg + TDT_NLO - ((u64)pg + TDT_CODE + 0x3e));
        memcpy(t + 0x3a, &r, 4);
        r = (u32)((u64)pg + TDT_NHI - ((u64)pg + TDT_CODE + 0x47));
        memcpy(t + 0x43, &r, 4);
        r = (u32)((u64)pg + TDT_WLO - ((u64)pg + TDT_CODE + 0x52));
        memcpy(t + 0x4e, &r, 4);
        r = (u32)((u64)pg + TDT_WHI - ((u64)pg + TDT_CODE + 0x5b));
        memcpy(t + 0x57, &r, 4);
        r = (u32)((u64)pg + TDT_ORIG - ((u64)pg + TDT_CODE + 0x64));
        memcpy(t + 0x60, &r, 4);
        r = (u32)((u64)pg + TDT_LASTSSN - ((u64)pg + TDT_CODE + 0x6b));
        memcpy(t + 0x67, &r, 4);
        r = (u32)((u64)pg + TDT_FAKECNT - ((u64)pg + TDT_CODE + 0xa1));
        memcpy(t + 0x9d, &r, 4);
        r = (u32)((u64)pg + TDT_OKCNT - ((u64)pg + TDT_CODE + 0xbb));
        memcpy(t + 0xb7, &r, 4);
        r = (u32)((u64)pg + TDT_ORIG - ((u64)pg + TDT_CODE + 0xc1));
        memcpy(t + 0xbd, &r, 4);
        r = (u32)((u64)pg + TDT_FWDCNT - ((u64)pg + TDT_CODE + 0xc9));
        memcpy(t + 0xc5, &r, 4);
        r = (u32)((u64)pg + TDT_ORIG - ((u64)pg + TDT_CODE + 0xcf));
        memcpy(t + 0xcb, &r, 4);
        /* run 299/356: OK/FWD jmps -> the dispatch stub at pg+0xa80 (built
         * by install_engine).  `jmp [rip+disp]` is INDIRECT: it reads the
         * QWORD at the effective address and jumps there.  Run 299 pointed
         * the disps straight at 0xa80 — the stub's code bytes — so every
         * OK/FWD dispatch jumped through its own first instruction bytes
         * (non-canonical 0x251c8b4c65) and died in STUBHEAL with a
         * fabricated c000001c.  Fixed: both disps now read TDT_FWDSTUB
         * (pg+0x748), which holds the stub's ADDRESS.  arg2 = r11 = rdx
         * (wine's KUSD+0x1000 trampoline used to set r11; our slot
         * replacement dropped that) + the TEB+0x370 tables repair.  No ret
         * contract fix needed here: the wine stub's `call *KUSD+0x1000`
         * leaves [rsp] = stub+31, so the dispatcher's ret-0xb lands on the
         * stub's own final `ret`. */
        *(volatile u64 *)(pg + TDT_FWDSTUB) = (u64)(uintptr_t)pg + 0xa80;
        r = (u32)((u64)(uintptr_t)pg + TDT_FWDSTUB -
                  ((u64)(uintptr_t)pg + TDT_CODE + 0xc1));
        memcpy(t + 0xbd, &r, 4);
        r = (u32)((u64)(uintptr_t)pg + TDT_FWDSTUB -
                  ((u64)(uintptr_t)pg + TDT_CODE + 0xcf));
        memcpy(t + 0xcb, &r, 4);
        r = (u32)((u64)pg + TDT_FAILCNT - ((u64)pg + TDT_CODE + 0xd7));
        memcpy(t + 0xd3, &r, 4);
        r = (u32)((u64)pg + TDT_BADSSNCNT - ((u64)pg + TDT_CODE + 0xff));
        memcpy(t + 0xfb, &r, 4);
        /* BADSSN telemetry stores (run 124): who calls the gate with a
         * stale NTSTATUS in eax — the derailment's upstream disease */
        r = (u32)((u64)pg + TDT_BRET - ((u64)pg + TDT_CODE + 0x10a));
        memcpy(t + 0x107, &r, 4);
        r = (u32)((u64)pg + TDT_BRCX - ((u64)pg + TDT_CODE + 0x111));
        memcpy(t + 0x10e, &r, 4);
        r = (u32)((u64)pg + TDT_BRDX - ((u64)pg + TDT_CODE + 0x118));
        memcpy(t + 0x115, &r, 4);
        /* abs32 data bases (sub-4GB engine mapping) */
        u32 a;
        a = (u32)(u64)(pg + TDT_DIAGCNT);
        memcpy(t + 0x79, &a, 4);
        a = (u32)(u64)(pg + TDT_DIAGRCX);
        memcpy(t + 0x7e, &a, 4);
        a = (u32)(u64)(pg + TDT_DIAGRDX);
        memcpy(t + 0x87, &a, 4);
        /* bt [abs],r11d reads unbounded past the 512-bit SPINOK bitmap
         * for game indexes >= 512 (they'd hit the TDT slot bytes); point
         * it at the always-zero TDT_ZERO region instead.  D2_SPINOK's
         * bitmap below is inert with the true-index table. */
        a = (u32)(u64)(pg + TDT_ZERO);
        memcpy(t + 0x94, &a, 4);
        a = (u32)(u64)(pg + TDT_DIAGFAIL);
        memcpy(t + 0xdb, &a, 4);
        /* D2_SPINOK=6c,0,...: comma list of game SSNs (hex) whose
         * game-origin dispatches return STATUS_SUCCESS un-dispatched. */
        {
            memset(pg + TDT_FAKECNT, 0, 0x60);   /* fakecnt + bitmap */
            const char *sk = getenv("D2_SPINOK");
            if (sk && sk[0]) {
                char sbuf[128];
                snprintf(sbuf, sizeof(sbuf), "%s", sk);
                int nb = 0;
                for (char *tok = strtok(sbuf, ","); tok && nb < 32;
                     tok = strtok(NULL, ",")) {
                    u32 v = (u32)strtoul(tok, NULL, 16);
                    if (v < 512) {
                        *(u32 *)(pg + TDT_SPINOK + 4 * (v >> 5)) |= 1u << (v & 31);
                        nb++;
                    }
                }
                LOGF("dthunk: D2_SPINOK='%s' -> %d SSNs fake-success", sk, nb);
            }
        }
        /* RUN 412: body snapshot AFTER the disp/abs32 fixups (replaces
         * the run-384 pre-fixup capture in the logger block — see the
         * comment there).  Still well ahead of the builder's first
         * body overwrite: this whole install runs at engine setup,
         * the builder only wakes once the game's init proceeds. */
        memcpy(g_body_snap, t, sizeof(g_body_snap));
        g_body_have = 1;
        g_body_snap_seq++;
        LOGF("dthunk: body snapshot post-fixup 0x120B (disps/abs32 live)");
    }
    *(u64 *)(pg + TDT_ORIG) = orig;
    g_orig_known = orig;   /* run 366: qguard 0x6a0 fallback seed */
    *(u64 *)(pg + TDT_NLO)  = nlo;
    *(u64 *)(pg + TDT_NHI)  = nhi;
    *(u64 *)(pg + TDT_WLO)  = wlo;
    *(u64 *)(pg + TDT_WHI)  = whi;
    memset(pg + 0x1000, 0, 0xc000);   /* TDT_DIAG* arrays (2048 entries each) */
    *(u64 *)(pg + TDT_OKCNT) = 0;
    *(u64 *)(pg + TDT_FAILCNT) = 0;
    *(u64 *)(pg + TDT_LASTSSN) = 0xffffffffffffffffULL;
    /* V3 stub ABI fix: its internal `call [0x7ffe1000]` (+0x2b) pushed a
     * second return, shifting stack args (5th/6th) by 8 for wine's
     * dispatcher — 6-arg syscalls (NtAllocateVirtualMemory, the gate
     * alloc!) read garbage.  Redirect the V3's tail through the saved
     * original dispatcher with a plain jmp (no push): tail-jmp keeps
     * eax=remapped SSN, r10=rcx and the caller's frame byte-exact. */
    {
        u8 *v3call = pg + 0x2b;
        static const u8 expect[7] = {0xFF,0x14,0x25,0x00,0x10,0xFE,0x7F};
        if (memcmp(v3call, expect, 7) == 0) {
            /* DIRECT jmp to the guard block at pg+0x480 (run 130: the
             * old FF 25 patch made rip-after+rel land ON 0x480, so the
             * cpu loaded the guard's CODE bytes as the jump target ->
             * non-canonical #GP on first V3-tail execution).  E9 rel32:
             * rip-after = 0x30, rel = 0x480-0x30 = 0x450. */
            u8 patch[7] = {0xE9,0,0,0,0, 0x90,0x90};
            u32 rel = (u32)(0x480 - 0x30);
            memcpy(patch + 1, &rel, 4);
            memcpy(v3call, patch, 7);
            LOGF("dthunk: V3+0x2b call [0x7ffe1000] -> jmp page+480 guard (deny 2c/2d c0000005)");
        } else {
            LOGF("dthunk: V3+0x2b bytes unexpected (%02x%02x%02x) — not patched",
                 v3call[0], v3call[1], v3call[2]);
        }
    }
    /* console-arm trampoline at TDT_CONS (see the define for why): saves
     * rflags + all 15 GPRs, aligns rsp for the C call (works for either
     * entry alignment — wine stubs call the slot so entry is 16-aligned,
     * but this must not depend on that), runs try_early_console() only
     * when BOTH the hook-thread flag is armed AND the dispatch came from
     * an ntdll syscall stub (return address within [TDT_NLO,TDT_NHI)) —
     * runs 146/147: calling AllocConsole from a game gate dispatch (V3
     * tail parked) or from inside the NtCreateFile wrapper is lethal
     * (derail storm, process death); ntdll-origin dispatches are clean
     * wine syscall contexts.  Then restores everything and jmps to
     * TDT_CODE.  The ret addr sits at [rbp+0x80] (= entry [rsp], pushed
     * by the stub's call) once the 16 pushes are done. */
    {
        u64 cfn = (u64)(uintptr_t)try_early_console;
        u8 *c = pg + TDT_CONS;
        int o = 0;
        c[o++] = 0x9C;                               /* pushfq */
        c[o++] = 0x50; c[o++] = 0x51; c[o++] = 0x52; /* rax rcx rdx */
        c[o++] = 0x56; c[o++] = 0x57;                /* rsi rdi */
        c[o++] = 0x41; c[o++] = 0x50;                /* r8  */
        c[o++] = 0x41; c[o++] = 0x51;                /* r9  */
        c[o++] = 0x41; c[o++] = 0x52;                /* r10 */
        c[o++] = 0x41; c[o++] = 0x53;                /* r11 */
        c[o++] = 0x53;                               /* rbx */
        c[o++] = 0x55;                               /* rbp */
        c[o++] = 0x41; c[o++] = 0x54;                /* r12 */
        c[o++] = 0x41; c[o++] = 0x55;                /* r13 */
        c[o++] = 0x41; c[o++] = 0x56;                /* r14 */
        c[o++] = 0x41; c[o++] = 0x57;                /* r15 */
        c[o++] = 0x48; c[o++] = 0x89; c[o++] = 0xE5; /* mov %rsp,%rbp */
        c[o++] = 0x48; c[o++] = 0x83; c[o++] = 0xE4; c[o++] = 0xF0;
                                                     /* and $-16,%rsp */
        c[o++] = 0x48; c[o++] = 0x8B; c[o++] = 0x85; c[o++] = 0x80;
        c[o++] = 0x00; c[o++] = 0x00; c[o++] = 0x00;
                                                     /* mov 0x80(%rbp),%rax */
        {
            int o_i = o;                             /* cmp rax,[rip+d32] */
            c[o++] = 0x48; c[o++] = 0x3B; c[o++] = 0x05;
            u32 d = (u32)(TDT_NLO - (TDT_CONS + o_i + 7));
            memcpy(c + o, &d, 4); o += 4;
        }
        {
            int o_j = o;
            c[o++] = 0x72; c[o++] = 0;               /* jb skip */
            {
                int o_i = o;                         /* cmp rax,[rip+d32] */
                c[o++] = 0x48; c[o++] = 0x3B; c[o++] = 0x05;
                u32 d = (u32)(TDT_NHI - (TDT_CONS + o_i + 7));
                memcpy(c + o, &d, 4); o += 4;
            }
            c[o++] = 0x73; c[o++] = 0;               /* jae skip */
            {
                int o_i = o;                         /* cmpb $0,[rip+d32] */
                c[o++] = 0x80; c[o++] = 0x3D;
                u32 d = (u32)(TDT_CONS_FLAG - (TDT_CONS + o_i + 7));
                memcpy(c + o, &d, 4); o += 4;
            }
            c[o++] = 0x00;                           /* cmpb imm8 */
            c[o++] = 0x74; c[o++] = 0;               /* je skip (run 148: 75
                                                     * was INVERTED — the call
                                                     * fired on every armed=0
                                                     * ntdll-origin dispatch,
                                                     * premature AllocConsole
                                                     * inside kernelbase init) */
            c[o++] = 0x48; c[o++] = 0xB8;            /* movabs $fn,%rax */
            memcpy(c + o, &cfn, 8); o += 8;
            c[o++] = 0xFF; c[o++] = 0xD0;            /* call *%rax */
            /* skip: patch all three rel8s (skip = current o):
             * jb   rel8 at o_j+1  (rip-after o_j+2)
             * jae  rel8 at o_j+10 (rip-after o_j+11)
             * jne  rel8 at o_j+19 (rip-after o_j+20) */
            c[o_j + 1]  = (u8)(o - (o_j + 2));
            c[o_j + 10] = (u8)(o - (o_j + 11));
            c[o_j + 19] = (u8)(o - (o_j + 20));
        }
        c[o++] = 0x48; c[o++] = 0x89; c[o++] = 0xEC; /* mov %rbp,%rsp */
        c[o++] = 0x41; c[o++] = 0x5F;                /* pop r15 */
        c[o++] = 0x41; c[o++] = 0x5E;                /* pop r14 */
        c[o++] = 0x41; c[o++] = 0x5D;                /* pop r13 */
        c[o++] = 0x41; c[o++] = 0x5C;                /* pop r12 */
        c[o++] = 0x5D;                               /* pop rbp */
        c[o++] = 0x5B;                               /* pop rbx */
        c[o++] = 0x41; c[o++] = 0x5B;                /* pop r11 */
        c[o++] = 0x41; c[o++] = 0x5A;                /* pop r10 */
        c[o++] = 0x41; c[o++] = 0x59;                /* pop r9 */
        c[o++] = 0x41; c[o++] = 0x58;                /* pop r8 */
        c[o++] = 0x5F;                               /* pop rdi */
        c[o++] = 0x5E;                               /* pop rsi */
        c[o++] = 0x5A;                               /* pop rdx */
        c[o++] = 0x59;                               /* pop rcx */
        c[o++] = 0x58;                               /* pop rax */
        c[o++] = 0x9D;                               /* popfq (9C is PUSHFQ —
                                                     * run 148: pushing flags
                                                     * again left rsp off by 8
                                                     * at the final jmp) */
        {
            int o_i = o;                             /* jmp *[rip+d32] */
            c[o++] = 0xFF; c[o++] = 0x25;
            u32 d = (u32)(TDT_CONS_ORIG - (TDT_CONS + o_i + 6));
            memcpy(c + o, &d, 4); o += 4;
        }
        *(u64 *)(pg + TDT_CONS_ORIG) = (u64)(pg + TDT_CODE);
        LOGF("dthunk: console trampoline at +%x len=%d flag@+%x orig=%lx fn=%lx",
             TDT_CONS, o, TDT_CONS_FLAG, (u64)(pg + TDT_CODE), cfn);
    }
    int rv = slot_write(TDT_SLOT, (u64)(pg + TDT_CONS));
    u64 back = 0;
    mem_peek(TDT_SLOT, &back, 8);
    LOGF("dthunk: orig=%lx ntdll=[%lx,%lx) win32u=[%lx,%lx) slot -> %lx (rv=%d back=%lx)",
         orig, nlo, nhi, wlo, whi, (u64)(pg + TDT_CONS), rv, back);
    return rv;
}

static void engine_maintain(void)
{
    u64 page = g_engine_page;
    if (!page) return;
    u64 now = 0;
    if (!mem_peek(ENGINE_SLOT, &now, 8)) return;
    if (now == page + 0x16) return;
    static volatile int churn;
    int n = __sync_add_and_fetch(&churn, 1);
    int rv = engine_slot_write(page + 0x16);
    if (n < 40 || (n & 1023) == 0)
        LOGF("engine_maintain #%d: slot %lx -> repoke rv=%d", n, now, rv);
}

/* ---- ntdll PE self-destruct neutering (D2_NOPBREAK=1) ----
 * The game's tamper response spawns a CreateRemoteThread-style thread at
 * ntdll!DbgUiRemoteBreakin (PE x86_64-windows/ntdll.dll RVA 0x10dcc).
 * That thread reads PEB->BeingDebugged — the game sets it to 0x1e itself
 * as a canary — and on nonzero calls DbgBreakPoint (int3, RVA 0x10df0):
 *   14010dd9  80 78 02 00        cmpb $0,0x2(%rax)   (PEB->BeingDebugged)
 *   14010ddd  74 05              je  +5
 *   14010ddf  e8 0c 00 00 00     call DbgBreakPoint  <-- NOP these 5
 *   14010de4  31 c9 / e8 ...    xor ecx,ecx; call RtlExitUserThread
 * NOPing the call lets the breakin thread exit harmlessly, so the tamper
 * sweep's OTHER effects (slot churn, thread kills) become observable. */
static void nopbreak_patch(void)
{
    if (!getenv("D2_NOPBREAK")) return;
    unsigned long bases[4];
    size_t nbases = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int seen;
    for (seen = 0; f && fgets(line, sizeof(line), f); ) {
        if (!strstr(line, "ntdll.dll")) continue;
        if (++seen <= 3) LOGF("nopbreak: maps ntdll line: %.*s", (int)strcspn(line, "\n"), line);
        if (nbases < sizeof(bases)/sizeof(bases[0])) {
            unsigned long b = strtoul(line, NULL, 16);
            u16 mz = 0;
            if (b && mem_peek(b, &mz, 2) && mz == 0x5A4D) bases[nbases++] = b;
        }
    }
    if (f) fclose(f);
    /* wine maps the builtin PE ntdll headers at a fixed page; add fixed
     * candidates in case the maps scan came up empty */
    {
        static const unsigned long cands[] = { 0x6ffffff30000UL, 0x6ffffff31000UL };
        for (size_t i = 0; i < sizeof(cands)/sizeof(cands[0]) && nbases < sizeof(bases)/sizeof(bases[0]); i++) {
            u16 mz = 0;
            if (mem_peek(cands[i], &mz, 2) && mz == 0x5A4D) {
                int dup = 0;
                for (size_t k = 0; k < nbases; k++) if (bases[k] == cands[i]) dup = 1;
                if (!dup) bases[nbases++] = cands[i];
            }
        }
    }
    if (!nbases) { LOGF("nopbreak: PE ntdll not found (no maps hit, fixed cands MZ-fail)"); return; }
    for (size_t bi = 0; bi < nbases; bi++) {
        unsigned long base = bases[bi];
        u64 site = base + 0x10ddf;
        u8 cur[5] = {0};
        /* /proc/self/mem reads fail EIO on disk-backed pages inside the
         * game process — verify and patch via guarded direct access */
        if (direct_peek(site, cur, 5) != 0) { LOGF("nopbreak: direct peek failed at %lx", site); continue; }
        static const u8 want[5] = { 0xE8, 0x0C, 0x00, 0x00, 0x00 };
        static const u8 nops[5] = { 0x90, 0x90, 0x90, 0x90, 0x90 };
        if (!memcmp(cur, nops, 5)) { LOGF("nopbreak: already NOPed at %lx", site); return; }
        /* verify the target is really the 64-bit DbgUiRemoteBreakin: int3;
         * ret must sit at +0x11 (DbgBreakPoint) */
        u8 bp[2] = {0};
        direct_peek(base + 0x10df0, bp, 2);
        if (bp[0] != 0xCC || bp[1] != 0xC3) {
            LOGF("nopbreak: candidate %lx rejected (DbgBreakPoint %02x %02x != cc c3)",
                 base, bp[0], bp[1]);
            continue;
        }
        if (memcmp(cur, want, 5)) {
            LOGF("nopbreak: unexpected bytes at %lx: %02x %02x %02x %02x %02x — skipping",
                 site, cur[0], cur[1], cur[2], cur[3], cur[4]);
            continue;
        }
        /* the site lives in the anon .text page (RVA 0x10000-0x11000);
         * make it writable, patch, restore execute */
        if (mprotect((void *)(base + 0x10000), 0x1000,
                     PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            LOGF("nopbreak: mprotect failed base=%lx (errno %d)", base, errno);
            continue;
        }
        if (direct_poke(site, nops, 5) != 0) {
            LOGF("nopbreak: direct poke FAILED at %lx", site);
            continue;
        }
        u8 back[5] = {0};
        direct_peek(site, back, 5);
        LOGF("nopbreak: call DbgBreakPoint at %lx -> NOP (readback %02x %02x %02x %02x %02x)",
             site, back[0], back[1], back[2], back[3], back[4]);
        return;
    }
}

/* ---- guarded direct access (the CPU's own view of the address) ----
 * /proc/self/mem can see a different view of the game's pages than the
 * executing threads (the protection re-maps code+data at its phase
 * transition; external pokes land on the external view only).  These
 * helpers read/write through the MMU like a game thread would, with a
 * SIGSEGV guard so a bad address can't kill the host. */
static __thread sigjmp_buf g_gate_env;
static volatile __thread int g_gate_armed;
static volatile __thread int g_guard_active;
static struct sigaction g_old_segv, g_old_bus;
static void gate_fault(int sig)
{
    if (g_guard_active)
        siglongjmp(g_gate_env, 1);
    /* foreign thread faulted inside our handler window: restore the real
     * handler and return — the faulting instruction re-executes and is
     * delivered to the original handler (wine's, for game threads). */
    sigaction(sig, sig == SIGSEGV ? &g_old_segv : &g_old_bus, NULL);
}
static int view_guard(int (*op)(void *), void *arg)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = gate_fault;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &g_old_segv);
    sigaction(SIGBUS, &sa, &g_old_bus);
    int rc;
    g_guard_active = 1;
    g_gate_armed = 1;
    if (sigsetjmp(g_gate_env, 1) == 0)
        rc = op(arg);
    else
        rc = -1;
    g_gate_armed = 0;
    g_guard_active = 0;
    sigaction(SIGSEGV, &g_old_segv, NULL);
    sigaction(SIGBUS, &g_old_bus, NULL);
    return rc;
}
struct view_arg { u64 addr; void *buf; size_t len; };
static int view_read_op(void *p)
{
    struct view_arg *a = p;
    memcpy(a->buf, (const void *)(uintptr_t)a->addr, a->len);
    return 0;
}
static int view_write_op(void *p)
{
    struct view_arg *a = p;
    memcpy((void *)(uintptr_t)a->addr, a->buf, a->len);
    return 0;
}
static int direct_peek(u64 addr, void *buf, size_t len)
{
    struct view_arg a = { addr, buf, len };
    return view_guard(view_read_op, &a);
}
static int direct_poke(u64 addr, const void *buf, size_t len)
{
    struct view_arg a = { addr, (void *)buf, len };
    return view_guard(view_write_op, &a);
}

/* game PEB base (captured after the hooks go in); used to keep
 * PEB->BeingDebugged zeroed from the preinstall loop */
static u64 g_peb;
static void scan_find_peb(void);
static void peb_housekeeping(void);
static void walk_ldr_notifications(void);
static void walk_ldr_modules(void);

static int g_gate_remap = 1;   /* D2_NOREMAP=1 disables the SSN remap */

/* Init store instructions that (re)zero gate_ptr — NOPed so the gate
 * init can never tear our dispatch down (the pre-alloc store at
 * +0x80AE466 writes rax unconditionally, the post-protect add at
 * +0x80AE55E re-biases it).  Keystream/trampoline writes go through
 * [gate_base], which we point at a sacrificial RW page instead. */
#define INIT_STORE_GP1  (0x140000000ULL + 0x80AE466) /* mov [gp],rax (8B) */
#define INIT_STORE_GP2  (0x140000000ULL + 0x80AE55E) /* add [gp],rbx (7B) */
#define TAIL1_ADDR      (0x140000000ULL + 0x80D827C) /* copy1 tail nops/xchg */
#define TAIL2_ADDR      (0x140000000ULL + 0x80D8AD8) /* copy2 tail nops/xchg */
static const u32 PARK_XCHG = 0x243C874CU;            /* 4c 87 3c 24 */
static const u64 NOP8 = 0x9090909090909090ULL;

/* ---- engine remap tables (run 133/27; session 43 correction;
 *      run 304: ONE dialect) ------------------------------------------ *
 * RUN 304: both entry paths (kuser thunk TDT_CODE and engine tail
 * GATE_STUB_V3) now read TDT_REMAP2 - the SSN-domain table.  There is
 * ONE dispatch dialect: every val the DRM passes is a wine SSN (6/6 ABI
 * seeds, DLRING frame semantics, the 2c guard firing correctly).  The
 * old split (TDT_REMAP alphabetical for the kuser, TDT_REMAP2 SSN for
 * the tail) was run 133's superseded model and silently denied every
 * kuser dispatch (c000001c) - the empty-registration root cause.  TDT-
 * _REMAP is still built each beat (the alpha walk is free and keeps the
 * export inventory) but nothing reads it.
 *
 * build_remap_table() parses the same PE the game's builder sees (the
 * engine lives in the game process) and fills both.  Returns 0 when the
 * tables are built, -1 when the image wasn't ready (call again from the
 * next beat — run 134: seen_mz can fire while only the exe header page is
 * mapped, with the PE ntdll not yet visible and .text reading as zeros).
 * Failure logs are throttled (1st + 64th). */
static int g_remap_failures;
/* RUN 359: env seeds captured by build_remap_table, re-applied per beat */
static struct { u16 val; u16 ssn; } g_reseed[32];
static int g_reseed_n;
static int build_remap_table(u8 *pg)
{
    u16 *rt = (u16 *)(pg + TDT_REMAP);
    u64 base = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int ntdll_lines = 0, scanned = 0;
    if (!f) {
        if (g_remap_failures++ % 64 == 0)
            LOGF("remap: /proc/self/maps fopen failed (errno %d)", errno);
        return -1;
    }
    while (fgets(line, sizeof(line), f)) {
        scanned++;
        if (!strstr(line, "/ntdll.dll")) continue;
        ntdll_lines++;
        u64 b = strtoul(line, NULL, 16);
        u16 mz = 0;
        /* direct MMU read: /proc/self/mem returns EIO on this game's
         * re-mapped pages even from inside the process (run 134) */
        if (b && direct_peek(b, &mz, 2) == 0 && mz == 0x5A4D) { base = b; break; }
    }
    fclose(f);
    if (!base) {
        static const u64 cands[] = { 0x6ffffff30000ULL, 0x6ffffff31000ULL };
        for (size_t i = 0; i < sizeof(cands)/sizeof(cands[0]); i++) {
            u16 mz = 0;
            if (direct_peek(cands[i], &mz, 2) == 0 && mz == 0x5A4D) { base = cands[i]; break; }
        }
    }
    if (!base) {
        if (g_remap_failures++ % 64 == 0)
            LOGF("remap: PE ntdll not found (%d lines, %d ntdll hits) — retrying", scanned, ntdll_lines);
        return -1;
    }
    const u8 *img = (const u8 *)(uintptr_t)base;
    u32 lfanew;
    memcpy(&lfanew, img + 0x3c, 4);
    if (lfanew < 0x40 || lfanew > 0x1000 || memcmp(img + lfanew, "PE\0\0", 4) != 0) {
        if (g_remap_failures++ % 64 == 0)
            LOGF("remap: ntdll PE header bad (lfanew=%x) — retrying", lfanew);
        return -1;
    }
    const u8 *nt = img + lfanew;
    u32 exp_rva;
    memcpy(&exp_rva, nt + 0x88, 4);          /* DataDirectory[0] = export */
    if (!exp_rva || exp_rva > 0x2000000) {
        if (g_remap_failures++ % 64 == 0)
            LOGF("remap: ntdll export dir rva bad (%x) — retrying", exp_rva);
        return -1;
    }
    const u8 *ed = img + exp_rva;
    u32 nfun, nnames, aof, aon, aoo;
    memcpy(&nfun,   ed + 0x14, 4);
    memcpy(&nnames, ed + 0x18, 4);
    memcpy(&aof,    ed + 0x1c, 4);
    memcpy(&aon,    ed + 0x20, 4);
    memcpy(&aoo,    ed + 0x24, 4);
    /* run 438: a transient zero-content ntdll mapping read nfun/nnames
     * as 0 — the old flow fell through, returned SUCCESS with an EMPTY
     * nstab (0/5 ABI seeds, no env seeds, g_reseed empty) and the beat
     * loop never retried: the gate then refused every DRM dispatch
     * (85/74/17/6/15 all denied) for the whole run.  Treat an empty
     * export dir as not-ready like every other transient state. */
    if (!nnames || !nfun) {
        if (g_remap_failures++ % 64 == 0)
            LOGF("remap: ntdll export dir empty (nfun=%u nnames=%u) — retrying",
                 nfun, nnames);
        return -1;
    }
    for (u32 i = 0; i < 2048; i++)
        rt[i] = 0xffff;
    u32 cap = nnames < 2048 ? nnames : 2048;
    int mapped = 0, nav_idx = -1;
    u32 nav_ssn = 0xffff;
    struct { char name[40]; u16 ssn; } nstab[512];
    u32 nn = 0;
    for (u32 i = 0; i < cap; i++) {
        u32 name_rva, frva;
        u16 ordv;
        memcpy(&name_rva, img + aon + (u64)i * 4, 4);
        memcpy(&ordv, img + aoo + (u64)i * 2, 2);
        if (ordv < nfun && name_rva > 0x1000 && name_rva < 0x10000000) {
            memcpy(&frva, img + aof + (u64)ordv * 4, 4);
            if (frva > 0x1000 && frva < 0x10000000) {
                const u8 *stub = img + frva;
                /* wine syscall stub: 4c 8b d1 b8 <ssn32>
                 *                  = mov r10,rcx; mov eax,ssn */
                if (stub[0] == 0x4c && stub[1] == 0x8b &&
                    stub[2] == 0xd1 && stub[3] == 0xb8) {
                    u32 ssn;
                    memcpy(&ssn, stub + 4, 4);
                    if (ssn < 0x8000) {
                        rt[i] = (u16)ssn; mapped++;
                        if (nn < 512) {
                            snprintf(nstab[nn].name, sizeof(nstab[nn].name),
                                     "%s", (const char *)(img + name_rva));
                            nstab[nn].ssn = (u16)ssn;
                            nn++;
                        }
                    }
                }
            }
            if (strcmp((const char *)(img + name_rva),
                       "NtAllocateVirtualMemory") == 0) {
                nav_idx = (int)i;
                nav_ssn = rt[i];
            }
        }
    }
    LOGF("remap: ntdll=%lx names=%u mapped=%d NtAllocateVirtualMemory idx=%d ssn=%#x%s",
         base, nnames, mapped, nav_idx, nav_ssn,
         (nav_idx == 123 && nav_ssn != 0xffff) ? "" :
         "  (LAYOUT UNEXPECTED — expect idx 123, stub ssn 0x18)");

    /* ENGINE tail table (TDT_REMAP2): {game service index -> wine SSN}.
     * IDENTITY seeding: the cookie tree's service indices ARE the SSN
     * domain.  Proven live (run 266): val 24 -> NtAllocateVirtualMemory
     * (arena alloc 0x1480b08c4; the SSN tail at 0x700001f8 even
     * special-cases eax==0x18 to round the base), val 25 ->
     * NtQueryInformationProcess (desc query 0x1480aef30), val 54 ->
     * NtQuerySystemInformation (module walk), val 80 -> NtProtectVirtual-
     * Memory (the init's exec-restore loop at 0x147ebda8c passes
     * PAGE_EXECUTE_READWRITE + &old_protect).  On Windows these dispatches
     * are plain syscall numbers, so every wine-implemented SSN routes to
     * itself; indices beyond wine's table stay 0xffff and error loudly.
     * The named seeds below are kept as a domain cross-check (a mismatch
     * would disprove the identity model); D2_REMAP2="val=NtName,..."
     * still overrides individual entries. */
    {
        static const struct { u16 val; const char *name; } seed[] = {
            { 25, "NtQueryInformationProcess" },  /* desc query 0x1480aef30 */
            { 63, "NtReadVirtualMemory" },        /* PEB/Ldr walker 0x1480d9572 */
            { 54, "NtQuerySystemInformation" },   /* SystemModuleInformation walk */
            { 17, "NtQueryInformationFile" },     /* classes 5/4/14 */
            { 39, "NtSetInformationFile" },       /* FilePositionInformation */
        };
        u16 *rt2 = (u16 *)(pg + TDT_REMAP2);
        for (int i = 0; i < 2048; i++)
            rt2[i] = 0xffff;
        /* D2_NOIDENT2 (run 277): keep the table ALL-DENIED — the runs
         * 270-276 matrix proved every DRM info call that succeeds with
         * wine-shaped data poisons the cascade (system module walk val 54
         * -> dispatch trampoline 0x1480caf4e c0000005 storm; Ldr walk
         * val 63 -> wine-garbage desc cells -> no arena; suspend val 245
         * -> frozen desc).  The DRM only progresses when its queries
         * FAIL and it falls back to internal defaults — the old
         * all-0xffff table's accidental behavior. */
        int ident = 0;
        if (!getenv("D2_NOIDENT2"))
        for (u32 j = 0; j < nn; j++) {
            if (nstab[j].ssn < 2048) {
                rt2[nstab[j].ssn] = nstab[j].ssn;
                ident++;
            }
        }
        int seeded = 0;
        for (size_t s = 0; s < sizeof(seed)/sizeof(seed[0]); s++) {
            for (u32 j = 0; j < nn; j++) {
                if (strcmp(nstab[j].name, seed[s].name) == 0) {
                    if (rt2[seed[s].val] != nstab[j].ssn)
                        LOGF("remap2: DOMAIN MISMATCH val=%u (%s) "
                             "abi ssn %#x != identity %#x",
                             seed[s].val, seed[s].name,
                             nstab[j].ssn, rt2[seed[s].val]);
                    seeded++;
                    break;
                }
            }
        }
        const char *ext = getenv("D2_REMAP2");
        int envn = 0;
        if (ext && ext[0]) {
            char sbuf[256];
            snprintf(sbuf, sizeof(sbuf), "%s", ext);
            for (char *tok = strtok(sbuf, ","); tok && envn < 32;
                 tok = strtok(NULL, ",")) {
                char *eq = strchr(tok, '=');
                if (!eq) continue;
                *eq = 0;
                u32 v = (u32)strtoul(tok, NULL, 0);
                if (v >= 2048) continue;
                for (u32 j = 0; j < nn; j++) {
                    if (strcmp(nstab[j].name, eq + 1) == 0) {
                        rt2[v] = nstab[j].ssn;
                        envn++;
                        if (g_reseed_n < 32) {
                            g_reseed[g_reseed_n].val = (u16)v;
                            g_reseed[g_reseed_n].ssn = nstab[j].ssn;
                            g_reseed_n++;
                        }
                        LOGF("remap2: env seed val=%u -> %s (ssn %#x)",
                             v, eq + 1, nstab[j].ssn);
                        break;
                    }
                }
            }
        }
        LOGF("remap2: identity-seeded %d SSNs, %d/%zu ABI seeds checked%s "
             "(val 25 -> %#x)", ident, seeded,
             sizeof(seed)/sizeof(seed[0]), envn ? " +env" : "", rt2[25]);
    }
    return 0;
}

/* RUN 359: the DRM's gate-page builder (now alive — see install_engine)
 * rebuilds TDT_REMAP2 with ITS OWN table content: remap2[0x55] read live
 * at the dat-open glog was 0xaf55 (not our seeded 0x55), so the dispatch
 * carried rax=0xaf55 into the wine dispatcher whose limit (0x102) rejects
 * it with a clean c000001c.  The env {val -> wine SSN} pairs captured
 * here are re-applied to the table from every beat (remap2_reseed) so
 * the seeds survive the builder's rewrites. */
static int g_reseed_n;
static void remap2_reseed(u8 *pg)
{
    u16 *rt2 = (u16 *)(pg + TDT_REMAP2);
    for (int i = 0; i < g_reseed_n; i++)
        rt2[g_reseed[i].val] = g_reseed[i].ssn;
    /* RUN 383: the builder's build also fills the 4KB true-index deny
     * table at TDT_ZERO (0xe000) — 993 bits observed live — with ITS
     * fake-success policy.  Our thunk's SPINOK bt reads that table, so
     * every seeded SSN with a builder-set bit (0x55 NtCreateFile among
     * them) was fake-succeeded by OUR OWN body: the dat-open "succeeded"
     * with st=0, iosb untouched, h=0 — the L1res check-open then read
     * -1 (LFAIL), the nameobjs kept len=0, FIND1 looked up an empty
     * name, and the whole registration starved into the 0x15cb
     * crash-retry + sweep death.  An env seed means "dispatch this SSN
     * for real" — clear its builder bit from every beat so the seed
     * wins over the builder's deny policy. */
    {
        static u32 bm_scrubbed;
        u8 *bm = pg + TDT_ZERO;
        for (int i = 0; i < g_reseed_n; i++) {
            u32 ssn = g_reseed[i].val;
            if (ssn < 2048) {
                u8 *b = bm + (ssn >> 3);
                u8 m = (u8)(1u << (ssn & 7));
                if (*b & m) {
                    *b &= (u8)~m;
                    if (bm_scrubbed < 8 || (bm_scrubbed & 255) == 0)
                        LOGF("remap2-reseed: bitmap bit %x cleared "
                             "(builder deny, #%u)", ssn, bm_scrubbed + 1);
                    bm_scrubbed++;
                }
            }
        }
    }
}

/* ---- stub reseed (runs 361-363) ------------------------------------ *
 * The DRM's gate-page builder trashes OUR dispatch plumbing during its
 * boot build: the dthunk dispatch stub (pg+0xa80), the console
 * trampoline (pg+0xf00) with its flag/orig words, and (observed in the
 * 356-360 landscape) the logging rings and diag arrays.  TDT_SLOT
 * (0x7ffe1000) routes wine-stub dispatches through 0xf00 -> TDT_CODE,
 * so once 0xf00/0xa80 hold builder bytes every such dispatch executes
 * garbage: rip=pg+0xf06 SIGSEGVs, STUBHEAL fabricates a return, the
 * caller retries — a heal spin at ~100 fixes/s with fwd frozen at 237
 * (deterministic: 361, 362, 363 all froze at the same count; 361 and
 * 363 then died on the terminate guard).
 * Snapshot each stub region the first beat its build signature reads
 * correct, re-apply every beat, and keep the slot pointer aimed at the
 * cons trampoline. */
static u8 g_stub_snap[7][0x120];
static int g_stub_have[7];
static u32 g_stub_restored, g_stub_zeroed;
/* qword guards (run 365): the builder's template memcpy also rewrites
 * TDT_ORIG (0x6a0) — observed holding pg+0xf00 (its own cons stub
 * pointer) — which turns every ntdll-caller forward (dthunk 0x55d
 * `jmp [TDT_ORIG]`, the 0xa00/0xa80 stubs' final hop, the cons exit)
 * into a jump back INTO the gate: 0x500 -> logger -> 0x55d -> cons ->
 * 0x500, a 42M/s dlseq-only spin (OKCNT/FWDCNT/lastssn/DIAGCNT all
 * frozen, DLRING tail constant: wine stub 0x6ffffff79245, ssn 0x51
 * NtQuerySection, runs 361-365 stalls).  Snapshot each guard qword the
 * first beat it reads plausible, re-apply every beat. */
static struct { u32 off; u64 val; int have; } g_qguards[] = {
    { 0x6a0, 0, 0 },   /* TDT_ORIG: wine dispatcher */
    { 0x6a8, 0, 0 },   /* caller range lo1 (ntdll PE base) */
    { 0x6b0, 0, 0 },   /* caller range hi1 */
    { 0x6b8, 0, 0 },   /* caller range lo2 (-1 sentinel) */
    { 0x6c0, 0, 0 },   /* caller range hi2 (0 sentinel) */
    { 0x748, 0, 0 },   /* TDT_FWDSTUB -> pg+0xa80 */
    { 0x8f8, 0, 0 },   /* TDT_SSNSLOT -> pg+0x800 (ssnfix stub; run 411:
                        * the patched miss path jmps [0x8f8] — trash here
                        * sends every tree-miss lookup to garbage) */
};
static u32 g_qg_restored;static int qguard_plausible(u32 off, u64 v, u64 pgv)
{
    switch (off) {
    case 0x6a0: return v && !(v >= pgv && v < pgv + 0x2000000);
    case 0x6a8: case 0x6b0: return v != 0;
    case 0x6b8: return v == 0xffffffffffffffffULL;
    case 0x6c0: return v == 0;
    case 0x748: return v == pgv + 0xa80;
    case 0x8f8: return v == pgv + 0x800;
    }
    return 0;
}
static void stub_reseed(u8 *pg)
{
    /* DEFAULT ON.  A/B evidence across runs 361-374: with the regions
     * left to the builder (361-363, 374) every KUSD-routed call faults
     * inside the builder's cons bytes (rip=pg+0xf04, addr=0x19/0x2c) at
     * ~100 heals/s until the terminate guard wins; with our snapshots
     * restored (369/370) the dispatches FLOW (deny counter live, no
     * heal storm).  The one-time ring/diag zero below was REMOVED — it
     * wiped the builder's template data mid-build and correlates with
     * the instant _exit(0) boot deaths (368/371/372/373).  The real bug
     * behind the 361-367 42M/s dlseq loop was the TDT_ORIG poisoning in
     * install_dispatcher_thunk (re-run install read our cons out of the
     * slot); that recovery stays default-ON. */
    static const struct { u32 off; u32 len; u8 sig[5]; } regs[7] = {
        { 0xa00, 0x50, { 0x65, 0x4C, 0x8B, 0x1C, 0x25 } }, /* gate stub */
        { 0xa80, 0x50, { 0x65, 0x4C, 0x8B, 0x1C, 0x25 } }, /* dthunk stub */
        { 0xf00, 0x90, { 0x9C, 0x50, 0x51, 0x52, 0x56 } }, /* cons+flag+orig */
        { 0xd00, 0x70, { 0x9C, 0x50, 0x51, 0x52, 0x56 } }, /* dispatch logger
                     * (run 369: the builder trashed it too — every gate
                     * dispatch then SIGSEGVs at rip=pg+0xd01 inside the
                     * heal loop, fwd frozen at 237, terminate guard wins) */
        { 0x500, 0x120, { 0xE9, 0xFB, 0x07, 0x00, 0x00 } }, /* dthunk body
                     * (runs 370-381: the builder replaces 0x505+ with its
                     * own dispatch body while keeping our logger entry at
                     * 0x500; ITS body fake-succeeds win32u SSN 0x15cb via
                     * a bitmap deny — FAKECNT(0x6e0) climbs ~670/s, the
                     * game's call never executes, crash-retry loop, then
                     * the 0x2c/0x19 terminate/read-vm sweep and death at
                     * ~26s.  Our body FWDs 0x15cb to wine's real win32u
                     * dispatcher (0x800..0xffff -> FWD, run 246 fix;
                     * live win32u limit 0x604 > 0x5cb).  Sig = the entry
                     * jmp 0x500->0xd00: E9 + rel32 0x7fb (page base
                     * fixed at 0x70000000).) */
        { 0x11040, 9, { 0x48, 0x89, 0x04, 0x25, 0x00 } }, /* lpad stash blk
                     * (run 399: the builder trashed the 9-byte dispatcher
                     * ret target between install and dispatch — exec at
                     * 0x11047 faulted at [rdi]; LPADHEAL backstops races) */
        { 0x800, 0xf0, { 0x49, 0xBB, 0x00, 0x00, 0x00 } }, /* ssnfix stub
                     * (run 411: the C5DELIVER at 0x1480b1bc3 follows a
                     * dispatch that ran garbage rax; the patched miss
                     * path jmps [0x8f8] -> this stub — if the builder
                     * trashed it every tree-miss lookup goes feral.
                     * Sig = 49 BB + tbl imm low bytes (g_ssn_tbl is
                     * pg+0x2000000 = 0x72000000).  Len 0xf0 excludes
                     * TDT_SSNCNT 0x8f0 / TDT_SSNSLOT 0x8f8 so the
                     * counter/slot are not snapshotted.) */
    };
    u64 pgv = (u64)(uintptr_t)pg;
    /* D2_NOSTUBRESEED=1: leave the builder's own stub installs standing
     * (runs 356-360 posture — its plumbing carried the boot to the
     * dat-open; with orig fixed the trash looks like replacement, not
     * corruption).  Qguards + ring zero stay armed. */
    int do_regions = !getenv("D2_NOSTUBRESEED");
    for (int i = 0; do_regions &&
         i < (int)(sizeof(regs) / sizeof(regs[0])); i++) {
        u8 *p = pg + regs[i].off;
        /* region 4 (the body @0x500): the install-time snapshot beats
         * the builder's first overwrite — arm from it directly, the
         * beat-time sig gate never wins that race (run 384) */
        if (i == 4 && !g_stub_have[4] && g_body_have) {
            memcpy(g_stub_snap[4], g_body_snap, regs[4].len);
            g_stub_have[4] = 1;
        }
        if (!g_stub_have[i]) {
            if (memcmp(p, regs[i].sig, 5) == 0) {
                memcpy(g_stub_snap[i], p, regs[i].len);
                g_stub_have[i] = 1;
            }
            continue;
        }
        if (memcmp(p, g_stub_snap[i], regs[i].len) != 0) {
            /* region 4 (the body): restoring it mid-build DEADLOCKS the
             * builder — run 385: with our body back at 0x505 from ~14s
             * the builder spun forever (no game-origin dispatch, dlseq
             * frozen at wine-stub PASS calls, deny table 0xe000 never
             * filled, boot alive but inert at 85s+).  Its build-phase
             * self-checks need ITS body standing.  Restore ours only
             * once the build wrote its deny policy (0xe000 nonzero) —
             * the dat-open retries then route through OUR body where
             * the seeded remap2[0x55]=0x55 dispatches for real. */
            if (i == 4) {
                u64 bm0 = *(volatile u64 *)(pg + TDT_ZERO);
                if (!bm0)
                    continue;
            }
            memcpy(p, g_stub_snap[i], regs[i].len);
            if (g_stub_restored < 8 || (g_stub_restored & 255) == 0)
                LOGF("stub-reseed: region %d @%x restored (#%u)",
                     i, regs[i].off, g_stub_restored + 1);
            g_stub_restored++;
        }
    }
    for (int i = 0; i < (int)(sizeof(g_qguards) / sizeof(g_qguards[0]));
         i++) {
        u64 cur = *(volatile u64 *)(pg + g_qguards[i].off);
        if (!g_qguards[i].have) {
            if (qguard_plausible(g_qguards[i].off, cur, pgv)) {
                g_qguards[i].val = cur;
                g_qguards[i].have = 1;
            } else if (g_qguards[i].off == 0x6a0 && g_orig_known &&
                       (g_orig_known < (u64)(uintptr_t)pg ||
                        g_orig_known >= (u64)(uintptr_t)pg + 0x2000000)) {
                /* the builder's template memcpy trashed TDT_ORIG before
                 * any beat could snapshot it (run 366: no plausible
                 * value ever appears) — arm from the install-time
                 * dispatcher instead */
                g_qguards[i].val = g_orig_known;
                g_qguards[i].have = 1;
            }
            continue;
        }
        if (cur != g_qguards[i].val) {
            *(volatile u64 *)(pg + g_qguards[i].off) = g_qguards[i].val;
            if (g_qg_restored < 8 || (g_qg_restored & 255) == 0)
                LOGF("stub-reseed: qguard @%x %lx -> %lx (#%u)",
                     g_qguards[i].off, cur, g_qguards[i].val,
                     g_qg_restored + 1);
            g_qg_restored++;
        }
    }
    /* the KUSD slot must keep pointing at the cons trampoline — only
     * AFTER the thunk install (run 367: writing cons into the slot
     * before wine's dispatcher pointer appeared made the thunk install
     * read OUR cons as the wine dispatcher and plant it into TDT_ORIG —
     * the 42M/s dlseq self-loop).  Never touch a zero slot either. */
    if (g_thunk_installed && !getenv("D2_NOSTUBRESEED")) {
        u64 want = (u64)(uintptr_t)pg + TDT_CONS, cur = 0;
        mem_peek(TDT_SLOT, &cur, 8);
        if (cur && cur != want) {
            slot_write(TDT_SLOT, want);
            LOGF("stub-reseed: slot %lx -> %lx", cur, want);
        }
    }
    /* (run 374 decision: the one-time DLSEQ/DLRING/DIAG zero is GONE —
     * it wiped the builder's template data mid-build and correlates with
     * the instant _exit(0) boot deaths; the harness reads builder bytes
     * in those slots post-build, which is cosmetic only.) */
}

/* ---- builder gate_ptr store NOPs (run 133 addresses) --------------- *
 * The init's gate-page builder ends with two stores into gate_ptr:
 *   GP1 0x1480ae466  48 89 05 73 8b dc 02   mov [0x14ae76fe0],rax  (7B)
 *   GP2 0x1480ae55e  48 01 1d 7b 8a dc 02   add [0x14ae76fe0],rbx  (7B)
 * With the remap table fixed the builder's alloc SUCCEEDS, so GP1 would
 * re-point gate_ptr at the game's own thunk page whose single stub is a
 * raw `syscall` — eax there is the tree INDEX, meaningless to the Linux
 * kernel.  NOP both so gate_ptr stays on the engine trampoline forever;
 * GP2 is an `add`, so NOPing GP1 alone would leave GP2 biasing the
 * trampoline pointer by the stub offset.
 * Returns 0 when both stores are NOPed, -1 when the image wasn't ready
 * (call again from the next beat — run 134: seen_mz can fire while .text
 * still reads as zeros).  Failure logs are throttled (1st + 64th). */
static int g_gp_nop_failures;
static int builder_gp_nop(void)
{
    static const u8 want1[7] = { 0x48,0x89,0x05,0x73,0x8b,0xdc,0x02 };
    static const u8 want2[7] = { 0x48,0x01,0x1d,0x7b,0x8a,0xdc,0x02 };
    static const u8 nops[7]  = { 0x90,0x90,0x90,0x90,0x90,0x90,0x90 };
    u8 cur[7];
    if (getenv("D2_NOGPNOP")) {
        LOGF("builder-gp: D2_NOGPNOP set — stores left alone");
        return 0;
    }
    if (direct_peek(INIT_STORE_GP1, cur, 7) != 0 ||
        (memcmp(cur, want1, 7) && memcmp(cur, nops, 7))) {
        if (g_gp_nop_failures++ % 64 == 0) {
            if (direct_peek(INIT_STORE_GP1, cur, 7) != 0)
                LOGF("builder-gp: peek failed at %lx (retrying)", (u64)INIT_STORE_GP1);
            else
                LOGF("builder-gp: GP1 bytes %02x%02x%02x%02x%02x%02x%02x unexpected (retrying)",
                     cur[0],cur[1],cur[2],cur[3],cur[4],cur[5],cur[6]);
        }
        return -1;
    }
    if (!memcmp(cur, nops, 7)) { LOGF("builder-gp: already NOPed"); return 0; }
    if (direct_peek(INIT_STORE_GP2, cur, 7) != 0 || memcmp(cur, want2, 7)) {
        if (g_gp_nop_failures++ % 64 == 0)
            LOGF("builder-gp: GP2 bytes unexpected at %lx (retrying)", (u64)INIT_STORE_GP2);
        return -1;
    }
    if (mprotect((void *)0x1480ae000ULL, 0x1000,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGF("builder-gp: mprotect failed (errno %d)", errno);
        return -1;
    }
    if (direct_poke(INIT_STORE_GP1, nops, 7) != 0 ||
        direct_poke(INIT_STORE_GP2, nops, 7) != 0) {
        if (g_gp_nop_failures++ % 64 == 0)
            LOGF("builder-gp: direct poke FAILED (retrying)");
        return -1;
    }
    direct_peek(INIT_STORE_GP1, cur, 7);
    LOGF("builder-gp: GP1 %lx + GP2 %lx -> NOP (readback %02x%02x)",
         (u64)INIT_STORE_GP1, (u64)INIT_STORE_GP2, cur[0], cur[1]);
    return 0;
}

/* RUN 388: the desc-query caller's fail branch seeds the desc cells with
 * the DRM-blob base (r13) at 0x147ebdc1c (mov rax,r13), which the chain
 * writer propagates as {seed,0} -> the name objects get len=0 and every
 * dat-open unistr comes out truncated.  The DQFAIL-WIN handler fills the
 * out-struct at [rdi] with the Windows-shaped {ImageBase,SizeOfImage,
 * ImageBase}; swap the seed load for a load of that pointer so the fail
 * branch feeds the real descriptor downstream instead.
 *   0x147ebdc1c: 49 8b c5 (mov rax,r13) -> 48 89 f8 (mov rax,rdi)
 * Fail-branch only: the success path jmps over this site.  3-byte exact
 * fit; kill switch D2_NOSEEDFIX. */
#define SEEDP_SITE (0x140000000ULL + 0x7ebdc1c)
static volatile int g_seedp_failures;
static int seed_path_fix(void)
{
    static const u8 want[3] = { 0x49, 0x8b, 0xc5 };
    static const u8 repl[3] = { 0x48, 0x89, 0xf8 };
    u8 cur[3];
    if (getenv("D2_NOSEEDFIX")) {
        LOGF("seedp: D2_NOSEEDFIX set — fail branch left alone");
        return 0;
    }
    if (direct_peek(SEEDP_SITE, cur, 3) != 0) {
        if (g_seedp_failures++ % 64 == 0)
            LOGF("seedp: peek failed at %lx (retrying)", (u64)SEEDP_SITE);
        return -1;
    }
    if (!memcmp(cur, repl, 3)) { LOGF("seedp: already patched"); return 0; }
    if (memcmp(cur, want, 3)) {
        if (g_seedp_failures++ % 64 == 0)
            LOGF("seedp: bytes %02x%02x%02x unexpected at %lx (retrying)",
                 cur[0], cur[1], cur[2], (u64)SEEDP_SITE);
        return -1;
    }
    if (mprotect((void *)0x147ebd000ULL, 0x1000,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGF("seedp: mprotect failed (errno %d)", errno);
        return -1;
    }
    if (direct_poke(SEEDP_SITE, repl, 3) != 0) {
        if (g_seedp_failures++ % 64 == 0)
            LOGF("seedp: direct poke FAILED (retrying)");
        return -1;
    }
    direct_peek(SEEDP_SITE, cur, 3);
    LOGF("seedp: 0x147ebdc1c mov rax,r13 -> mov rax,rdi (readback %02x%02x%02x)",
         cur[0], cur[1], cur[2]);
    return 0;
}

/* build the engine page (V3 stub + remap table, sub-4GB for the table's
 * absolute disp32) and install it at [0x7ffe0100].  The game's own gate
 * machinery (init, gate_ptr, trampolines) is left completely alone: every
 * unit's trampoline `call [0x7ffe0100]` lands in our engine, which
 * remaps eax and dispatches through wine's [0x7ffe1000].  Entering at
 * page+0x16 skips the gate-page header (xchg/jmp/magic) that only
 * matters for direct gate_ptr entry. */
/* forward decls for the eager arena anchor inside install_engine
 * (real definitions live below, near the SEGV heal) */
static volatile u64 g_arena_lo, g_arena_hi;
static void arena_mirror(void);

static u64 install_engine(void)
{
    static const u64 hints[] = { 0x20000000, 0x10000000, 0x30000000,
                                 0x40000000, 0x60000000, 0x70000000 };
    /* RUN 356/358: map 32MB, not 0x10000.  With the dthunk FWD-jmp fixed
     * the init reached the DRM's gate-page BUILDER for the first time
     * (runs 299-355 never got here): it BUILDS ITS OWN gate page at the
     * kuser-slot target ([0x7ffe0100] -> us — by design the DRM owns that
     * slot's page; the val-24 alloc seed did not divert it, run 358) and
     * fills a per-export table (BLP1/BHS/BCC loop over ntdll's 1463
     * exports) that overruns any small mapping: faults at engine-end
     * (ucrtbase memcpy rip, addr=page-end: 0x12000 in 356, 0x102000 in
     * 357/358) then refaults forever at ~700k faults/s.  ARENAHEAL sizes
     * the DRM's region at 16MB — map 32MB for margin (still sub-4GB for
     * the abs32 stubs).  The builder's structures may legally overwrite
     * our squat regions — this page is the DRM's by design. */
    u8 *pg = NULL;
    for (size_t hi = 0; hi < sizeof(hints) / sizeof(hints[0]); hi++) {
        void *q = mmap((void *)(uintptr_t)hints[hi], 0x2000000,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (q == MAP_FAILED)
            continue;
        if ((u64)q >> 32) {
            munmap(q, 0x2000000);
            continue;
        }
        pg = q;
        break;
    }
    if (!pg) {
        LOGF("engine: no sub-4GB page available");
        return 0;
    }
    /* SSN-seed table (run 306): 253 {cookie -> wine SSN} pairs extracted
     * from the DRM's own arena descriptor table need 4048B — past the
     * page's 0x900-0x1000 free window.  mmap 0x2000 right after the
     * engine page (no MAP_FIXED: whatever comes back works, the stub
     * reaches it via movabs abs64). */
    {
        void *t = mmap((void *)((u64)(uintptr_t)pg + 0x2000000), 0x2000,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        g_ssn_tbl = (t == MAP_FAILED) ? 0 : (u64)(uintptr_t)t;
        if (!g_ssn_tbl)
            LOGF("engine: ssn table mmap failed — ssnfix disabled this run");
    }
    u8 magic_b6 = getenv("D2_NOSTATIC") ? 0xC3 : 0x7F;
    u8 magic_b7 = getenv("D2_NOSTATIC") ? 0x90 : 0xC3;
    /* The stub's movzx disp32 (stub+0x21) is the ENGINE tail's table: the
     * DRM trampolines arrive here with eax = cookie-tree val (game service
     * index, 0..258) — build_remap_table() fills TDT_REMAP2 with the
     * {game val -> live wine SSN} map.  The kuser thunk keeps its own
     * TDT_REMAP (wine-alpha domain, run 133 canary). */
    u32 taddr = (u32)(u64)pg + TDT_REMAP2;
    memcpy(pg, GATE_STUB_V3, sizeof(GATE_STUB_V3));
    pg[6] = magic_b6; pg[7] = magic_b7;
    memcpy(pg + 0x21, &taddr, 4);          /* movzx table imm32 */
    {   /* run 434: refuse-logger disp32s — stash at pg+0x3a8 (mov's
         * disp32 at +0x36), counter at pg+0x3b0 (incl's disp32 at
         * +0x3c); base-dependent like the movzx imm32 */
        u32 r1 = (u32)((u64)(uintptr_t)pg + 0x3a8);
        u32 r2 = (u32)((u64)(uintptr_t)pg + 0x3b0);
        memcpy(pg + 0x36, &r1, 4);
        memcpy(pg + 0x3c, &r2, 4);
    }
    /* RUN 289 LESSON: the entry xchg is LOAD-BEARING on the ERROR path.
     * A run-289 experiment gated it on [rsp]==TDT_TAILPARK; the DRM's
     * parked frames carry THEIR OWN park gadget (in the DRM blob), so the
     * test never matched, the xchg was skipped, and a denied dispatch
     * (c000001c — remap miss under D2_NOIDENT2) returned into the DRM's
     * tail gadget chain, which notq-jmped through an uninitialized slot
     * (rip=-1) and wedged the thread in an eternal FWD storm.  With the
     * unconditional xchg the error ret lands on the park pad spin — a
     * contained stall the game survives (run 288 reached its val-85 call
     * through exactly that).  The parked-frame arg layout itself is
     * handled by the tail's own un-park xchg; the 288 val-85 SEGV is
     * now suspected to be arg CONTENT (L1res open fail -> stale unistr),
     * which the glog slots below will decide. */
    /* IDENTITY fallback table at TDT_REMAP.  The game's tree values are
     * NOT wine SSNs: they are the builder's ALPHABETICAL export walk
     * counter (run 133/27: NtAllocateVirtualMemory = index 123, but its
     * wine stub SSN is 0x18 — identity dispatched the wrong syscall on
     * every unit and the init's gate-page alloc always failed, storing
     * gate_ptr=0).  build_remap_table() overwrites this with the true
     * {index -> live wine SSN} map as soon as the game image is up; on
     * build failure (or D2_OLDIDENT) we keep identity and log loudly. */
    {
        u16 *rt = (u16 *)(pg + TDT_REMAP);
        for (int i = 0; i < 2048; i++)
            rt[i] = (u16)i;
    }
    /* ENGINE tail table starts DENIED: until build_remap_table() lands,
     * every DRM trampoline dispatch errors with 0xc000001c instead of
     * dispatching a wrong syscall (identity here would pass tree vals to
     * wine's dispatcher as raw SSNs). */
    {
        u16 *rt2 = (u16 *)(pg + TDT_REMAP2);
        for (int i = 0; i < 2048; i++)
            rt2[i] = 0xffff;
    }
    /* Gate trampoline at +0x50: the exact bytes the game's own init
     * writes into its gate page.  Its first qword hi16 is 0xc37f and
     * 0xc37f|0x1725 == 0xd77f, so gate_ptr aimed here passes the gate
     * gadgets' integrity check (the old page-base target, hi16 0x90c3
     * -> 0x97e7, failed the unpatched 0xd77f check). */
    {
        static const u8 gate_tramp[8] = {
            0xFF,0x14,0x25,0x00,0x10,0xFE,0x7F,     /* call [0x7ffe1000] */
            0xC3,                                    /* ret */
        };
        memcpy(pg + 0x50, gate_tramp, sizeof(gate_tramp));
    }
    /* Terminate guard (shares DENYCNT with the thunk): the sweep's
     * self-destruct NtTerminateProcess(-1, ...) arrives through the
     * V3 path ([0x7ffe0100] -> +0x2b jmp) as well as the thunk
     * ([0x7ffe1000]) — runs 82/83 died silently through the unguarded
     * V3 hole.  Run 85: the game ALSO exits cleanly (code 0) through
     * the gate ~1s after its init completes — the c0000005-only check
     * let that through — so ANY game-dispatched 2c/2d with a self
     * handle is now denied (wine's own terminates use its internal
     * stubs and never cross this path).  On deny: eax=c0000022, ret to
     * the trampoline (the stack is untouched since the unit's call). */
    {
        static const u8 guard[] = {
            0x3D,0x2C,0x00,0x00,0x00,             /* 0x00 cmp eax,0x2c */
            0x74,0x0F,                            /* 0x05 je .t1 */
            0x3D,0x2D,0x00,0x00,0x00,             /* 0x07 cmp eax,0x2d */
            0x75,0x23,                            /* 0x0c jne .dispatch */
            0x49,0x83,0xFA,0xFE,                  /* 0x0e cmp r10,-2 */
            0x75,0x1D,                            /* 0x12 jne .dispatch */
            0xEB,0x06,                            /* 0x14 jmp .deny */
            0x49,0x83,0xFA,0xFF,                  /* 0x16 .t1: cmp r10,-1 */
            0x75,0x15,                            /* 0x1a jne .dispatch */
            0x90,0x90,0x90,0x90,0x90,0x90,        /* 0x1c .deny: (code check
                                                     removed — deny any) */
            0x90,0x90,                            /* 0x22 */
            0xF0,0xFF,0x05,0,0,0,0,               /* 0x24 lock inc dword [rip+d] DENYCNT */
            0xB8,0x22,0x00,0x00,0xC0,             /* 0x2b mov eax,0xc0000022 */
            0xC3,                                 /* 0x30 ret */
            0xFF,0x25,0,0,0,0,                    /* 0x31 .dispatch: jmp [rip+d] ORIG */
        };
        memcpy(pg + 0x480, guard, sizeof(guard));
        u32 gd = (u32)(TDT_DENYCNT - (0x480 + 0x2b));  /* rip-after = pg+0x4ab */
        memcpy(pg + 0x480 + 0x27, &gd, 4);
        gd = (u32)(TDT_ORIG - (0x480 + 0x37));         /* rip-after = pg+0x4b7 */
        memcpy(pg + 0x480 + 0x33, &gd, 4);
    }
    /* Gate-entry logger (run 289): the guard's .dispatch now jumps here
     * first.  Snapshots the dispatch frame into 7 fixed slots (last-writer-
     * wins; the DRM dispatch path is effectively single-threaded on the
     * stuck cases we chase):
     *   GLOG+0x00 [rsp]      = DRM retaddr
     *   GLOG+0x08 [rsp+0x28] = arg5 (stack args at the syscall point)
     *   GLOG+0x10 rdx        = arg2
     *   GLOG+0x18 r9         = arg4
     *   GLOG+0x20 r10        = arg1
     *   GLOG+0x28 r8         = arg3
     *   GLOG+0x30 eax        = remapped SSN (32-bit)
     * Only r11 + flags are clobbered (both dead at dispatcher entry).
     * The STUCKPARK handler dumps the slots — run 288's val-85 NtCreateFile
     * SEGV (wine unix rip 7f097dc073b5 addr 2c0) had no entry snapshot and
     * the arg state could only be guessed at.
     * RUN 350: the stub grew to 86 bytes with the run-296 abs32 stores
     * (0x240..0x2c5) and OVERLAPS the GLOG slots at 0x2b0: the runtime
     * rdx store (GLOG+0x10 = 0x2c0) lands exactly on the exit jmp — the
     * dispatch then executes the live rdx value as code (dat-open:
     * 80 10 00 80 = adc [rax],dl ... -> SEGV -> DRM VEH fabricates
     * c000001c, fn[0x55] never reached, AFSTAT c000001c with iosb
     * untouched — sessions 49-52's deny/derail storms, all of it).
     * Move the stub CODE to the free 0x400..0x47f window; the slots
     * stay at 0x2b0 (all readers unaffected). */
    {
        u32 a;
        u8 *L = pg + 0x400;
        int o = 0;
        /* run 352: dyni-free entry counter (HCNT = pg+0x6f0) — proves
         * the guard's .dispatch actually arrives here. */
        L[o++]=0xF0; L[o++]=0xFF; L[o++]=0x04; L[o++]=0x25;
        a = (u32)((u64)(uintptr_t)pg + 0x6f0);
        memcpy(L + o, &a, 4); o += 4;        /* lock inc dword [pg+0x6f0] */
        /* NOTE (run 296): 4c/44 89 1c 25 <disp32> is SIB base=101 =
         * ABSOLUTE disp32 addressing, NOT rip-relative — the old math
         * subtracted the rip-after and every store landed near the null
         * page (first store at 0x64): every gate dispatch SIGSEGV'd at
         * the stub and the STUBHEAL path fabricated the failure.  The
         * disp32 must be the FULL absolute address (0x7000xxxx fits
         * u32 and sign-extends positively). */
        L[o++]=0x4C; L[o++]=0x8B; L[o++]=0x1C; L[o++]=0x24;   /* mov r11,[rsp] */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;   /* mov [abs32],r11 */
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x4C; L[o++]=0x8B; L[o++]=0x5C; L[o++]=0x24; L[o++]=0x28;  /* mov r11,[rsp+0x28] */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 8);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x49; L[o++]=0x89; L[o++]=0xD3;                /* mov r11,rdx */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 0x10);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xCB;                /* mov r11,r9 */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 0x18);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xD3;                /* mov r11,r10 */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 0x20);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xC3;                /* mov r11,r8 */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 0x28);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a, 4); o += 4;
        L[o++]=0x41; L[o++]=0x89; L[o++]=0xC3;                /* mov r11d,eax */
        a = (u32)((u64)(uintptr_t)pg + TDT_GLOG + 0x30);
        L[o++]=0x44; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;   /* mov [abs32],r11d */
        memcpy(L + o, &a, 4); o += 4;
        /* run 299: jmp now targets the DISPATCH-STUB below (pg+0xa00), not
         * ORIG directly — the dispatcher's return/arg2/tables contract.
         * run 348: the old FF 25 emitted an INDIRECT jmp whose operand
         * address landed ON pg+0xa00 — it jumped THROUGH the dispatch-
         * stub's first code bytes as a pointer (0x000003d4251c8b4c65,
         * non-canonical #GP) and every gate dispatch died in the
         * gate-segv VEH, which is exactly where the dat-open's clean
         * c000001c (INVALID_SYSTEM_SERVICE) came from: the DRM's VEH
         * fabricates it for a gate fault, iosb untouched, fn[0x55] never
         * reached (dyni ring: seq=0, P0 totals=0, PG totals=12 all
         * pre-dat-open).  E9 rel32 jumps TO pg+0xa00.
         * run 350: the FF 25 find was real but secondary — the PRIMARY
         * killer is the stub/slot overlap above (gexit dump showed the
         * live rdx 80100080 parked on the exit jmp).  Both fixed: stub
         * now at 0x400. */
        a = (u32)((u64)(uintptr_t)pg + 0xa00 - (u64)(0x400 + o + 5));
        L[o++]=0xE9;
        memcpy(L + o, &a, 4); o += 4;
        /* guard .dispatch (pg+0x4b1) -> glog(0x400): E9 rel32 */
        pg[0x480 + 0x31] = 0xE9;
        a = (u32)((u64)0x400 - (u64)(0x480 + 0x36));           /* rip-after = pg+0x4b6 */
        memcpy(pg + 0x480 + 0x32, &a, 4);
    }
    /* Gate/DTHUNK DISPATCH-STUB (run 299): wine's __wine_syscall_dispatcher
     * contract, three parts the bare jmp *[TDT_ORIG] violated:
     *   (1) RETURN: the dispatcher pops [entry_rsp] and RETs to it MINUS
     *       0xb (the wine stub's final `ret` sits 11 bytes below its
     *       `call *KUSD+0x1000`).  The gate's entry_rsp holds the DRM
     *       wrapper's return (af6ff), so run 298 returned to af6f4 —
     *       mid-instruction, re-decoding as `mov %esp,%edx; lea
     *       -0x69(%rbp),%rcx; call d99a0` = the one-core spin loop (glog
     *       rdx = 0xfec7e470 = rsp's low half, r10/ret identical every
     *       iteration).  Fix: sub 8, [rsp] = [rsp+8] + 0xb; the
     *       dispatcher's epilogue rets to the original return with rsp
     *       exactly at the caller's post-call value.
     *   (2) ARG2: the dispatcher reads arg2 from R11 (mov %r11,%rsi in
     *       its impl-call sequence).  Stock wine sets r11 in the
     *       KUSD+0x1000 trampoline; our dthunk replaced that trampoline
     *       and never set r11 — every forwarded dispatch passed caller
     *       garbage as DesiredAccess-class arg2.  Fix: r11 = rdx.
     *   (3) TABLES: the dispatcher reads [TEB+0x370] as its syscall
     *       tables base.  The DRM corrupts it to the funcs-array address
     *       (0x...f15560) instead of the tables (0x...f17280, exp), so
     *       funcs[ssn] = mid-function bytes and `call *%r12` #GP's.
     *       Mirror the tail-heal stub's repair (cmp exp, restore, count).
     * rcx/r11/flags are dead at both entry paths (the gate chain leaves
     * the d99f9 trampoline in rcx; the wine stub moved arg1 to r10; the
     * dispatcher overwrites rcx first instruction and r11 = flags). */
    {
        u32 a3;
        u8 *D = pg + 0xa00;                    /* gate stub (free 0xa00..0xbf7) */
        int q = 0;
        /* run 352: dyni-free entry counter.  The dyni PG cc at this byte
         * was verified present+armed at PRETK yet never trapped for the
         * dat-open (pghits=0, seq=0) — count arrivals directly.  GCNT =
         * pg+0x6e8. */
        D[q++]=0xF0; D[q++]=0xFF; D[q++]=0x04; D[q++]=0x25;
        a3 = (u32)((u64)(uintptr_t)pg + 0x6e8);
        memcpy(D + q, &a3, 4); q += 4;        /* lock inc dword [pg+0x6e8] */
        D[q++]=0x65; D[q++]=0x4C; D[q++]=0x8B; D[q++]=0x1C; D[q++]=0x25;
        { u32 d = 0x370; memcpy(D + q, &d, 4); } q += 4;      /* mov %gs:0x370,%r11 */
        D[q++]=0x48; D[q++]=0x8B; D[q++]=0x0C; D[q++]=0x25;
        a3 = (u32)((u64)(uintptr_t)pg + TDT_TAILEXP);
        memcpy(D + q, &a3, 4); q += 4;                        /* mov TAILEXP,%rcx */
        D[q++]=0x4C; D[q++]=0x39; D[q++]=0xD9;                /* cmp %r11,%rcx */
        D[q++]=0x74; D[q++]=0x19;                             /* je .healed (+25) */
        D[q++]=0x65; D[q++]=0x48; D[q++]=0x89; D[q++]=0x0C; D[q++]=0x25;
        { u32 d = 0x370; memcpy(D + q, &d, 4); } q += 4;      /* mov %rcx,%gs:0x370 */
        D[q++]=0xF0; D[q++]=0xFF; D[q++]=0x04; D[q++]=0x25;
        a3 = (u32)((u64)(uintptr_t)pg + TDT_TAILCNT);
        memcpy(D + q, &a3, 4); q += 4;                        /* lock inc TAILCNT */
        D[q++]=0x48; D[q++]=0x83; D[q++]=0xEC; D[q++]=0x08;  /* sub $0x8,%rsp */
        D[q++]=0x4C; D[q++]=0x8B; D[q++]=0x5C; D[q++]=0x24; D[q++]=0x08;
                                                              /* mov 0x8(%rsp),%r11 */
        D[q++]=0x48; D[q++]=0x83; D[q++]=0xC3; D[q++]=0x0B;  /* add $0xb,%r11 */
        D[q++]=0x4C; D[q++]=0x89; D[q++]=0x1C; D[q++]=0x24;  /* mov %r11,(%rsp) */
        D[q++]=0x4C; D[q++]=0x89; D[q++]=0xDA;                /* mov %rdx,%r11 */
        a3 = (u32)((u64)(uintptr_t)pg + TDT_ORIG -
                   ((u64)(uintptr_t)pg + 0xa00 + q + 6));
        D[q++]=0xFF; D[q++]=0x25;
        memcpy(D + q, &a3, 4); q += 4;                        /* jmp *[TDT_ORIG] */
        if (q > 0x48)
            LOGF("dispatch-stub: gate stub len %d unexpected", q);

        D = pg + 0xa80;                        /* dthunk stub */
        q = 0;
        D[q++]=0x65; D[q++]=0x4C; D[q++]=0x8B; D[q++]=0x1C; D[q++]=0x25;
        { u32 d = 0x370; memcpy(D + q, &d, 4); } q += 4;      /* mov %gs:0x370,%r11 */
        D[q++]=0x48; D[q++]=0x8B; D[q++]=0x0C; D[q++]=0x25;
        a3 = (u32)((u64)(uintptr_t)pg + TDT_TAILEXP);
        memcpy(D + q, &a3, 4); q += 4;                        /* mov TAILEXP,%rcx */
        D[q++]=0x4C; D[q++]=0x39; D[q++]=0xD9;                /* cmp %r11,%rcx */
        D[q++]=0x74; D[q++]=0x11;                             /* je .healed (+17) */
        D[q++]=0x65; D[q++]=0x48; D[q++]=0x89; D[q++]=0x0C; D[q++]=0x25;
        { u32 d = 0x370; memcpy(D + q, &d, 4); } q += 4;      /* mov %rcx,%gs:0x370 */
        D[q++]=0xF0; D[q++]=0xFF; D[q++]=0x04; D[q++]=0x25;
        a3 = (u32)((u64)(uintptr_t)pg + TDT_TAILCNT);
        memcpy(D + q, &a3, 4); q += 4;                        /* lock inc TAILCNT */
        /* run 302: deny the walk-critical SSNs here.  The DRM's derailed
         * re-entries re-issue NtAllocateVirtualMemory (0x18) and
         * NtQueryInformationThread (0x25, stub-verified) with scrambled
         * args.  With the contract fix they now reach wine's real impls:
         * the query with a stack-valid buffer SUCCEEDS, so the walk's
         * expected-failure exit never fires and it marches forever at
         * 14K/s (run 302: 2.8M denies, no park); with a wild buffer it
         * faults inside the impl (runs 299/300/301).  Run 298 is the
         * proof both can fail fast: its old dthunk remapped them wrong
         * (c000001c) and the boot passed.  The wine loader allocates
         * unix-side, not through these stubs, and the DRM's legit paths
         * (dat-open 0x55 via the tree/gate, arena allocs via the tails)
         * do not enter here.  Deny = c000000d, plain ret ([rsp] here is
         * the wine-stub return). */
        D[q++]=0x3D; { u32 v = 0x18; memcpy(D + q, &v, 4); } q += 4;
                                                              /* cmp $0x18,%eax */
        D[q++]=0x74; D[q++]=0x10;                             /* je .deny (+16) */
        D[q++]=0x3D; { u32 v = 0x25; memcpy(D + q, &v, 4); } q += 4;
                                                              /* cmp $0x25,%eax */
        D[q++]=0x74; D[q++]=0x09;                             /* je .deny (+9) */
        D[q++]=0x4C; D[q++]=0x89; D[q++]=0xDA;                /* mov %rdx,%r11 */
        a3 = (u32)((u64)(uintptr_t)pg + TDT_ORIG -
                   ((u64)(uintptr_t)pg + 0xa80 + q + 6));
        D[q++]=0xFF; D[q++]=0x25;
        memcpy(D + q, &a3, 4); q += 4;                        /* jmp *[TDT_ORIG] */
        D[q++]=0xB8; D[q++]=0x0D; D[q++]=0x00; D[q++]=0x00; D[q++]=0xC0;
                                                              /* .deny: mov eax,c000000d */
        D[q++]=0xC3;                                          /* ret */
        if (q > 0x48)
            LOGF("dispatch-stub: dthunk stub len %d unexpected", q);
        /* NOTE (run 299): the dthunk OK/FWD jmps are repointed to pg+0xa80
         * inside install_dispatcher_thunk() — it runs AFTER this function
         * and would overwrite the rels here.  (No ret fix for that path:
         * [rsp] there is wine-stub+31, so ret-0xb lands on the stub's own
         * `ret`.) */
    }
    /* Gate-ENTRY logger (run 291): glog above only sees post-remap
     * dispatches (.dispatch) — runs 289-291 showed it permanently ZERO
     * while denies climbed 1.5M: every DRM dispatch either denied (2c/2d)
     * or hit the REMAP-miss error path (c000001c, uncounted).  glog2 sits
     * at the stub's +0x16 (BEFORE cmp/movzx) and logs the RAW tree val
     * the DRM passed, plus the arg regs and the park-side [rsp] and r15.
     * Slots at G2LOG (u64[7]): rsp, r10, rdx, r9, r8, raw-eax, r15.
     * Clobbers r11 + flags only; ends by re-executing the +0x16 cmp so
     * the jae flags are recomputed. */
    {
        u32 a2;
        u8 *L = pg + 0x2f0;
        int o = 0;
        /* same abs32 fix as the glog builder (run 296) */
        L[o++]=0x4C; L[o++]=0x8B; L[o++]=0x1C; L[o++]=0x24;   /* mov r11,[rsp] */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;   /* mov [abs32],r11 */
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xD3;                /* mov r11,r10 */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 8);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x49; L[o++]=0x89; L[o++]=0xD3;                /* mov r11,rdx */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 0x10);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xCB;                /* mov r11,r9 */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 0x18);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xC3;                /* mov r11,r8 */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 0x20);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x41; L[o++]=0x89; L[o++]=0xC3;                /* mov r11d,eax */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 0x28);
        L[o++]=0x44; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;   /* mov [abs32],r11d */
        memcpy(L + o, &a2, 4); o += 4;
        L[o++]=0x4D; L[o++]=0x89; L[o++]=0xFB;                /* mov r11,r15 */
        a2 = (u32)((u64)(uintptr_t)pg + TDT_G2LOG + 0x30);
        L[o++]=0x4C; L[o++]=0x89; L[o++]=0x1C; L[o++]=0x25;
        memcpy(L + o, &a2, 4); o += 4;
        /* re-execute the original +0x16 cmp (it was overwritten by the
         * 0x16->glog2 jmp) so the jae at +0x1b reads fresh flags, then
         * jmp +0x1b — NOT +0x16 (that is the jmp itself: an infinite
         * loop).  E9 does not touch flags. */
        L[o++]=0x3D; L[o++]=0x00; L[o++]=0x08; L[o++]=0x00;   /* cmp eax,0x800 */
        L[o++]=0x00;
        a2 = (u32)((u64)0x1b - (u64)(0x2f0 + o + 5));
        L[o++]=0xE9;
        memcpy(L + o, &a2, 4); o += 4;
        /* +0x16 cmp eax,0x800 -> glog2: 5-byte slot, E9 rel32 */
        pg[0x16] = 0xE9;
        a2 = (u32)((u64)0x2f0 - (u64)(0x16 + 5));              /* rip-after = pg+0x1b */
        memcpy(pg + 0x17, &a2, 4);
    }
    u64 engine = (u64)pg + 0x16;
    /* KUSD is a read-only SHARED wineserver tmpfs mapping at game runtime;
     * escalate direct -> mprotect -> MAP_FIXED (see engine_slot_write) */
    if (engine_slot_write(engine) != 0) {
        LOGF("engine: slot write failed — all paths (direct/mprotect/MAP_FIXED)");
        return 0;
    }
    g_engine_page = (u64)pg;
    /* session 52 EAGER ARENA ANCHOR: the heal stub's ARENA-FAKE only
     * engages when [pg+TDT_ARENA_LO] != 0, and that cell was previously
     * anchored only by a HEAPHEAL fault INSIDE the believed arena window
     * — a chicken-and-egg: the window is only discovered by faulting
     * into it, which requires a prior successful reservation.  Run 341/
     * 342: with the window unanchored, the first arena alloc (ssn 0x18,
     * RegionSize 0x1001000) fell through to wine's unix impl, faulted
     * (rax=0) and the FWD-to-VEH storm STUCKPARKed the boot thread —
     * no dat-open, ever.  Reserve the 16MB+64K window up front so the
     * fake answers the very first alloc (matches the fault-anchored
     * good-run behavior; the fault-driven HEAPHEAL path stays as the
     * fallback for window extensions). */
    if (!g_arena_lo) {
        void *ar = mmap((void *)(uintptr_t)0x30000000ULL, 0x1020000ULL,
                        PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (ar != MAP_FAILED) {
            g_arena_lo = (u64)(uintptr_t)ar;
            g_arena_hi = g_arena_lo + 0x1020000ULL;
            arena_mirror();
            LOGF("arena: EAGER anchor %llx-%llx",
                 (unsigned long long)g_arena_lo,
                 (unsigned long long)g_arena_hi);
        } else {
            LOGF("arena: EAGER anchor mmap failed errno=%d", errno);
        }
    }
    u64 back = 0;
    mem_peek(ENGINE_SLOT, &back, 8);
    LOGF("engine: %lx installed at [0x7ffe0100] (readback %lx, magic %02x%02x)",
         engine, back, magic_b7, magic_b6);
    return (u64)pg;
}

/* ---- gate_ptr NULL-fault first-aid -------------------------------- *
 * The gate init stores 0 into gate_ptr whenever its gate-page alloc
 * fails (always, under wine), and a later re-protect cycle re-runs the
 * same stores minutes into the run.  A check firing inside the 5ms
 * preinstall refill beat NULL-derefs at `mov r10,[r10]` and the game's
 * handlers re-fault millions of times faster than the beat can refill —
 * the multi-GB seh storm that ended run 78.  Catch the fault in-process
 * and repair the context: r10 = trampoline pointer (so the retried
 * second deref loads the magic qword) and gate_ptr = trampoline (so the
 * next check starts live).  No game code is modified (KEEPGATE trips
 * the tamper checks); every other SIGSEGV is forwarded to wine's
 * previous handler untouched. */
static int g_segv_fd = -1;
/* Executable ranges the derail heal trusts as live return addresses:
 * ntdll.so (hook_all's maps scan) and our own text.  Defined here so the
 * heal below can use them; the hook table code further down only uses. */
static u64 g_ntdll_base, g_ntdll_end;   /* ntdll.so full mapping span */
static u64 g_lpbase, g_lpend;           /* lpcemu.so executable span */

/* a value that is plausibly a live code address we may resume at:
 * must be inside an EXECUTABLE mapping (run 139: the dispatcher's saved
 * context holds data pointers that match the wide ntdll.so span —
 * resuming inside data is fatal).  Parses maps per call; heals are rare
 * once they converge (the rip=0 storm was 61K fwd/s, each heal is one
 * parse).  Falls back to the wide-range heuristic if maps can't be read. */
static int heal_live_code(u64 v)
{
    char line[512];
    FILE *f = fopen("/proc/self/maps", "r");
    if (f) {
        int ok = 0;
        while (fgets(line, sizeof(line), f)) {
            u64 a, b; char perms[8];
            if (sscanf(line, "%lx-%lx %4s", &a, &b, perms) != 3) continue;
            if (v >= a && v < b) { ok = (perms[2] == 'x'); break; }
        }
        fclose(f);
        return ok;
    }
    u64 pg = g_engine_page;
    if (pg && v >= pg && v < pg + 0x10000) return 1;
    if (v >= 0x140000000ULL && v < 0x148226000ULL) return 1;   /* game image */
    if (g_ntdll_base && v >= g_ntdll_base && v < g_ntdll_end) return 1;
    if (g_lpbase && v >= g_lpbase && v < g_lpend) return 1;
    return 0;
}

/* derailment heal: see the comment at its only two call sites in
 * gate_segv_handler.  Returns 1 when the context was rewritten. */
static int derail_heal(ucontext_t *uc, u64 rip, u64 addr, const char *why)
{
    static volatile u64 g_dheal_cnt;
    u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
    u64 retv = 0;
    u64 n;

    if (rsp <= 0x10000ULL || rsp >= 0x800000000000ULL)
        return 0;
    if (!mem_peek(rsp, &retv, 8))
        return 0;
    u64 adv = 8;
    if (!retv) {
        /* rip==0 (and refusal slot 0): the return slot and the run of
         * slots above it are zeroed (run 138: the dispatch's save area
         * plus 8 qwords).  One-slot-per-fault walking takes ~16 refaults
         * and lands mid-frame; scan for the first value inside an
         * executable mapping and resume there directly. */
        static volatile u64 dhealw_cnt;
        if (dhealw_cnt < 100000) {
        /* First exec match is wrong (run 140): the dispatcher's saved
         * context holds the CALLEE's entry pointer (a data slot) before
         * any real return — resuming there re-enters with a shifted
         * stack and diverges.  Take the OUTERMOST exec value within the
         * dispatch-frame window (48 slots = the dispatcher's caller
         * region): abandon the dispatch, refuse with c000001c, let the
         * caller continue. */
        u64 last_k = 0, last_v = 0;
        for (u64 k = 1; k <= 48; k++) {
            u64 v = 0;
            if (mem_peek(rsp + 8 * k, &v, 8) == 0) break;   /* unmapped */
            if (heal_live_code(v)) { last_k = k; last_v = v; }
        }
        if (!last_k) {
            for (u64 k = 49; k < 256; k++) {
                u64 v = 0;
                if (mem_peek(rsp + 8 * k, &v, 8) == 0) break;
                if (heal_live_code(v)) { last_k = k; last_v = v; break; }
            }
        }
        if (last_k) {
            u64 w = __sync_fetch_and_add(&dhealw_cnt, 1);
            if (w < 100 || (w & 1023) == 0)
                dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                        "[%d] gate-segv: DHEALW #%llu rip=0 -> %llx rsp+%llx\n",
                        (int)getpid(), (unsigned long long)w,
                        (unsigned long long)last_v,
                        (unsigned long long)(8 * (last_k + 1)));
            retv = last_v;
            adv = 8 * (last_k + 1);
        }
        }
        if (!retv)
            return 0;
    }
    if (!heal_live_code(retv)) {
        /* run 163 safety net: the direct [rsp] return can be garbage
         * (a saved data slot or an encoded dance half — the runs 153-158
         * cascade resumed at rip=1 from exactly such a slot).  Refuse to
         * heal; forward to wine's handler instead.  Walked retv values
         * already passed this check. */
        static volatile u64 dreject_cnt;
        u64 w = __sync_fetch_and_add(&dreject_cnt, 1);
        if (w < 40 || (w & 8191) == 0)
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: DERAILREJECT #%llu ret=%llx rip=%llx"
                    " addr=%llx\n",
                    (int)getpid(), (unsigned long long)w,
                    (unsigned long long)retv, (unsigned long long)rip,
                    (unsigned long long)addr);
        return 0;
    }
    n = __sync_fetch_and_add(&g_dheal_cnt, 1);
    if (n >= 100000)                 /* runaway guard: let wine crash it */
        return 0;
    if (n == 0) {
        /* full derailment snapshot (run 125): who jumped wild, and what
         * the stack held — the NULL-jump caller is the root disease */
        static const char *gn[17] = {
            "R8","R9","R10","R11","R12","R13","R14","R15",
            "RDI","RSI","RBP","RBX","RDX","RAX","RCX","RSP","RIP"};
        for (int gi = 0; gi < 17; gi++)
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "  DHEAL0 %s=%llx\n", gn[gi],
                    (unsigned long long)
                    uc->uc_mcontext.gregs[REG_R8 + gi]);
        for (int qi = -8; qi < 24; qi++) {
            u64 sv = 0;
            mem_peek(rsp + 8 * qi, &sv, 8);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "  DHEAL0 stk[%+d] %llx = %llx\n",
                    qi * 8,
                    (unsigned long long)(rsp + 8 * qi),
                    (unsigned long long)sv);
        }
        /* dispatch ring tail (run 128): the derailed dispatch never
         * completes (ok frozen), so the ring's last entry names the
         * caller and SSN of the dispatch that kills the thread */
        u64 pgv = g_engine_page;
        if (pgv) {
            u64 sq = *(volatile u64 *)(pgv + TDT_DLSEQ);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "  DHEAL0 dlseq=%llu\n", (unsigned long long)sq);
            for (u64 i = 1; i <= 8 && i <= sq; i++) {
                u64 rec[4];
                u64 slot = (sq - i) & 7;
                memcpy(rec, (const void *)(pgv + TDT_DLRING + slot * 32), 32);
                dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                        "  DHEAL0 dl[-%llu] seq=%llu ssn=%llx caller=%llx"
                        " tret=%llx\n",
                        (unsigned long long)i,
                        (unsigned long long)rec[0],
                        (unsigned long long)rec[3],
                        (unsigned long long)rec[2],
                        (unsigned long long)rec[1]);
            }
        }
    }
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)(rsp + adv);
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)retv;
    uc->uc_mcontext.gregs[REG_RAX] = 0xc000001cULL;
    if (n == 0) {
        /* run 128: freeze the whole process at the FIRST heal so the
         * derailed thread's registers, stack and the surrounding maps
         * can be inspected live from outside (SIGSTOP is ptrace-free).
         * Runs 136-138: this freeze IS the observed "game freeze" — the
         * heals themselves walk the thread back to life.  Default OFF
         * now; D2_HEALFREEZE=1 re-enables the inspection stop. */
        static int g_healfreeze = -1;
        if (g_healfreeze < 0)
            g_healfreeze = getenv("D2_HEALFREEZE") ? 1 : 0;
        if (g_healfreeze)
            kill(getpid(), SIGSTOP);
    }
    if (n < 40 || (n & 4095) == 0)
        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                "[%d] gate-segv: DERAILHEAL #%llu %s rip=%llx addr=%llx"
                " -> ret=%llx rsp=%llx\n",
                (int)getpid(), (unsigned long long)n, why,
                (unsigned long long)rip, (unsigned long long)addr,
                (unsigned long long)retv, (unsigned long long)(rsp + 8));
    return 1;
}

static struct sigaction g_old_segv;
static volatile u64 g_segv_fixcnt, g_segv_fwdcnt;
/* run 167 ARENAHEAL window: [lo, hi) = the game's believed arena span,
 * anchored at the first HEAPHEAL'd header page, extended forward as the
 * walk marches.  Zero = no window yet (heal disabled). */
static volatile u64 g_arena_lo, g_arena_hi;
/* mirror the window into the engine page for the stub's ARENA-FAKE
 * check (the stub's abs32 addressing cannot reach .so globals) */
static void arena_mirror(void)
{
    if (g_engine_page) {
        *(volatile u64 *)(g_engine_page + TDT_ARENA_LO) = g_arena_lo;
        *(volatile u64 *)(g_engine_page + TDT_ARENA_HI) = g_arena_hi;
    }
}

/* veh-deliv (game-image exceptions -> Wine PE dispatcher): defined
 * below gate_ill_handler, needed by both handlers */
static int g_novehdeliv;         /* D2_NOVEHDELIV kill switch */
static int g_nod4emit;           /* D2_NOD4EMIT kill switch (run 444) */
static int g_c5skip_off = 1;     /* run 423: C5SKIP suppressed a delivery
                                  * the DRM handles (run 412 proof) —
                                  * default OFF; D2_C5SKIP=1 re-enables */
static u64 g_kued;               /* KiUserExceptionDispatcher */
static void vehd_resolve(void);
static int vehd_deliver(ucontext_t *uc, u64 rip, u32 code, u32 nparams,
                        u64 info0, u64 info1);

/* ---- DRM VEH tracer (session 38/39) ----
 * STORM MODEL (proven from run 251's wine +seh log, 100001 identical
 * cycles): the DRM's trap-pipeline function at ~0x147e8c0e4 (an RWX-
 * alloc/init op chain: edx=0x1000 MEM_COMMIT, r8d=0x40 PAGE_EXECUTE_
 * READWRITE, r9=&out) reaches the d4 trap at 0x147e8c130.  GATESKIP
 * declines it (its 15-byte window is traps + 0f85 jnes, no 48 89/8b —
 * GATESKIPMISS #0.. rip=147e8c130 op=d4), the #UD chains to wine's
 * dispatcher, the VEH 0x147ec0058 returns 0 (ContinueSearch), the SEH
 * walk calls every frame handler (returns of 1 do NOT stop this wine
 * build's walk) and ends at the base frame's ntdll __C_specific_handler
 * (0x46290) which calls kernelbase.UnhandledExceptionFilter and, on a
 * >0 verdict, NtTerminateProcess((HANDLE)-1, c000001d).  The thunk's
 * 2c/2d guard DENIES that terminate (DENYCNT saturation, DL ring
 * ssn=0x2c caller ntdll 0x462d5), the walk returns 0, NtContinue(ctx,
 * FALSE) re-executes the trap — loop.  The "trap cascade thread" and
 * the "deny storm thread" are one thread; delivery exceptions never
 * reach wine's dispatcher (gate_ill_handler consumes them), so the
 * VEH calls ARE the storm, not the deliveries.
 * The VEH body (entry 0x147ec0058 -> jmp 0x147ec7c00, VMP-mutated —
 * session 37's 0x147ec3c00 was an arithmetic slip: 0x147ec005d +
 * 0x7ba3 = 0x147ec7c00) declines with the SAME input context every
 * iteration (rip/rsp/regs byte-identical in the +seh dumps), so its
 * decline check is a state/cookie check, not a decode of varying data.
 * Plan: on the FIRST game-image #UD set TF in the LIVE sigcontext only
 * (after vehd_deliver's final eflags mask — the Windows context record
 * keeps clean native eflags) and single-step EVERYTHING from the
 * sigreturn (KiUserExceptionDispatcher -> dispatch_exception -> the
 * +seh dump_context (~30K steps — budgeted) -> the VEH call -> the VMP
 * body -> the decline) into a wrapping ring, dumped on: VEH-window
 * entry (marker), VEH-window exit (16384 consecutive outside steps),
 * return to the trap rip, or a 1M-step cap.  Run 251 traced only 32K
 * steps: the cap (2*16384) was smaller than one dump_context — the VEH
 * was never reached; ring 65536 + cap 1M fixes the budget. */
#define VEH_ENTRY  0x147ec0058ULL
#define VEH_BODY   0x147ec7c00ULL
#define VEH_WIN    0x8000ULL
#define VEH_RINGN  65536             /* power of two */
#define VEH_CAP    0x100000ULL       /* 1M steps backstop */
static volatile int g_vehtc_state;   /* 0 idle, 1 armed, 2 tracing, 3 done */
static volatile u64 g_vehtc_steps;
static volatile int g_vehtc_out;
static volatile int g_vehtc_entered;
static u64 g_vehtc_traprip;
static u64 g_vehtc_rsp;
static u64 g_vehtc_ring[VEH_RINGN][6];
static struct sigaction g_our_trap, g_old_trap;

static void vehtc_arm(u64 rip)
{
    static int env_ok = -1;
    if (env_ok < 0)
        env_ok = getenv("D2_VEHTRACE") != NULL;
    if (!env_ok || g_vehtc_state)
        return;
    {
        u8 ent[5] = { 0 };
        u64 tgt;
        if (!mem_peek(VEH_ENTRY, ent, 5) || ent[0] != 0xe9) {
            LOGF("vehtc: entry bytes changed (%02x) — not arming",
                 ent[0]);
            g_vehtc_state = 3;
            return;
        }
        memcpy(&tgt, ent + 1, 4);
        tgt = VEH_ENTRY + 5 + (u64)(s32)(u32)tgt;
        if (tgt != VEH_BODY) {
            LOGF("vehtc: entry jmp target %llx != body %llx — not arming",
                 (unsigned long long)tgt,
                 (unsigned long long)VEH_BODY);
            g_vehtc_state = 3;
            return;
        }
    }
    g_vehtc_traprip = rip;
    g_vehtc_state = 1;
    LOGF("vehtc: TF armed traprip=%llx (entry %llx -> body %llx)",
         (unsigned long long)rip,
         (unsigned long long)VEH_ENTRY,
         (unsigned long long)VEH_BODY);
}

/* regtc (defined below gate_trap_handler): the registration-flow tracer
 * dispatches from the top of both signal handlers */
static volatile int g_regtc_state;     /* 0 off, 1 guarded, 2 tracing, 3 done */
static void regt_step(ucontext_t *uc);
static int regt_segv(ucontext_t *uc, siginfo_t *info);
static int regi_trap(ucontext_t *uc);
static int dyni_trap(ucontext_t *uc);
static volatile int dyni_on;
static volatile int regi_on;
static void regi_arm(void);

static void gate_trap_handler(int sig, siginfo_t *info, void *uctx_)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx_;
    u64 rip, rsp;
    if (!uc)
        return;
    rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
    /* regi int3 probes: consumed hits stop the trap walk here */
    if (regi_on && regi_trap(uc))
        return;
    if (dyni_on && dyni_trap(uc))
        return;
    if (g_regtc_state == 2) {
        regt_step(uc);           /* consumes: TF re-set or cleared inside */
        return;
    }
    if (g_vehtc_state == 1) {
        /* first single-step after the delivery's sigreturn: the
         * stepped thread is the one whose rsp is near the delivery
         * frame; anything else is a foreign trap */
        if (rsp < g_vehtc_rsp - 0x4000ULL ||
            rsp > g_vehtc_rsp + 0x4000ULL) {
            uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
            goto chain;
        }
        g_vehtc_steps = 0;
        g_vehtc_out = 0;
        g_vehtc_entered = 0;
        g_vehtc_state = 2;
        LOGF("vehtc: TRACE START rip=%llx rsp=%llx (traprip=%llx)",
             (unsigned long long)rip, (unsigned long long)rsp,
             (unsigned long long)g_vehtc_traprip);
    } else if (g_vehtc_state != 2) {
        /* stray single-step or int3 outside a trace: clear TF so a
         * leftover flag cannot trap-loop, then chain to wine */
        uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
    chain:
        if (g_old_trap.sa_flags & SA_SIGINFO) {
            if (g_old_trap.sa_sigaction)
                g_old_trap.sa_sigaction(sig, info, uctx_);
            return;
        }
        if (g_old_trap.sa_handler == SIG_DFL ||
            g_old_trap.sa_handler == SIG_IGN) {
            sigaction(SIGTRAP, &g_old_trap, NULL);
            return;
        }
        g_old_trap.sa_handler(sig);
        return;
    }
    {
        u64 n = g_vehtc_steps++;
        u64 *e = g_vehtc_ring[n & (VEH_RINGN - 1)];
        int stop = 0;
        const char *why = "cap";
        e[0] = rip;
        e[1] = (u64)uc->uc_mcontext.gregs[REG_RAX];
        e[2] = (u64)uc->uc_mcontext.gregs[REG_RBX];
        e[3] = (u64)uc->uc_mcontext.gregs[REG_RCX];
        e[4] = (u64)uc->uc_mcontext.gregs[REG_RDX];
        e[5] = rsp;
        {
            int inwin = (rip == VEH_ENTRY) ||
                        (rip >= VEH_BODY && rip < VEH_BODY + VEH_WIN);
            if (inwin) {
                if (!g_vehtc_entered) {
                    g_vehtc_entered = 1;
                    LOGF("vehtc: VEH ENTER step=%llu rip=%llx rbx=%llx "
                         "rsp=%llx",
                         (unsigned long long)n,
                         (unsigned long long)rip,
                         (unsigned long long)e[2],
                         (unsigned long long)rsp);
                }
                g_vehtc_out = 0;
            } else if (g_vehtc_entered && ++g_vehtc_out > 16384) {
                stop = 1;
                why = "veh-exit";
            }
        }
        if (!stop && g_vehtc_traprip && rip == g_vehtc_traprip) {
            stop = 1;
            why = "trap-rip";
        }
        if (!stop && n >= VEH_CAP)
            stop = 1;                /* ring holds the last VEH_RINGN */
        if (stop) {
            uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
            g_vehtc_state = 3;
            {
                u64 total = g_vehtc_steps;
                u64 start = total > VEH_RINGN ? total - VEH_RINGN : 0;
                for (u64 i = start; i < total; i++) {
                    u64 *r = g_vehtc_ring[i & (VEH_RINGN - 1)];
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] vehtc: S%llu rip=%llx rax=%llx rbx=%llx "
                            "rcx=%llx rdx=%llx rsp=%llx\n",
                            (int)getpid(), (unsigned long long)i,
                            (unsigned long long)r[0],
                            (unsigned long long)r[1],
                            (unsigned long long)r[2],
                            (unsigned long long)r[3],
                            (unsigned long long)r[4],
                            (unsigned long long)r[5]);
                }
                dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                        "[%d] vehtc: TRACE END why=%s steps=%llu rip=%llx\n",
                        (int)getpid(), why, (unsigned long long)total,
                        (unsigned long long)rip);
            }
            return;
        }
        uc->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
    }
}

/* ---- regtc: init registration-flow tracer (D2_REGTRACE=1) ----
 * The op tables are empty because the init's trap registration
 * (0x147ebf4c9-0x147ebf5f8) never executed at all — map8b0 (written
 * unconditionally by the block's prologue via 0x147ebfc00) is still the
 * bare self-linked sentinel in the live lab.  This tracer exec-strips
 * the three pages the init's back half lives in (mprotect PROT_READ:
 * data reads and CRC scans still work, the first instruction fetch
 * faults), then single-steps the flow from the first fault through a
 * chain of stop landmarks, dumping a register ring and probe lines per
 * segment.  Captures chain: on each stop the pages are re-stripped so
 * the next fault starts the next segment, up to REGT_MAXCAP segments. */
#define REGT_PG1  0x147ebd000ULL   /* decision cascade + module walk 1 */
#define REGT_PG2  0x147ebe000ULL   /* string chain, module walk 2, mid */
#define REGT_PG3  0x147ebf000ULL   /* registration block + tails */
static const u64 regt_pages[3] = { REGT_PG1, REGT_PG2, REGT_PG3 };
static volatile int g_regtc_consumed;  /* per-page bit: never re-strip */
static volatile int g_regtc_caps;
static volatile int g_regtc_pending;   /* per-page bit: passthrough re-strip */
#define REGT_MAXCAP 20
#define REGT_RINGN  16384            /* power of two */
#define REGT_CAP    500000
static u64 g_regtc_ring[REGT_RINGN][16];
static u64 g_regtc_steps;
static __thread sigjmp_buf g_regtc_env;
static volatile __thread int g_regtc_readguard;

/* EIO-proof read: the game's file-backed pages fail /proc/self/mem from
 * inside the process, so read through the MMU under a SIGSEGV guard
 * (gate_segv_handler longjmps on g_regtc_readguard). */
static int regt_peek(u64 addr, void *buf, size_t len)
{
    int ok;
    g_regtc_readguard = 1;
    if (sigsetjmp(g_regtc_env, 1) == 0) {
        memcpy(buf, (const void *)(uintptr_t)addr, len);
        ok = 1;
    } else {
        ok = 0;
    }
    g_regtc_readguard = 0;
    return ok;
}

/* ---- regt-prefill: fix the empty module-directory buffer (session 40) ----
 * Root cause of the empty op tables: the DRM init's "get own module
 * directory" getter (0x147ecf8d4, buffer 0x14b314e30; sibling getter
 * 0x147ecf9b4, buffer 0x14b315630) fills its buffer with
 * 0x1480b0020(-1, ImageBase, buf, 0x400) when empty, then truncates at
 * the last backslash.  Under wine that fill call fails, wcsrchr finds
 * no backslash, and the fallback stores a single L'\\' (live-verified
 * in pid 100036: [0x14b314e30] == L"\\").  Directory "\\" -> the
 * Splitmap-Shipping.dat lookup path is garbage -> the table never
 * loads -> the registration block never runs -> every d4 declines
 * (100001x c000001d storm).  The getter SKIPS its fill when the buffer
 * is already non-empty, so pre-filling it with the real exe path makes
 * wcsrchr+truncate produce the correct directory.  Plain data write to
 * rw image data — no code patches, no page-protection changes. */
#define PREFILL_BUF_MAIN 0x14b314e30ULL
#define PREFILL_BUF_SIB  0x14b315630ULL
#define PREFILL_BUFB     0x400          /* wchar slots per buffer */

static int regt_poke(u64 addr, const void *buf, size_t len)
{
    int ok;
    g_regtc_readguard = 1;
    if (sigsetjmp(g_regtc_env, 1) == 0) {
        memcpy((void *)(uintptr_t)addr, buf, len);
        ok = 1;
    } else {
        ok = 0;
    }
    g_regtc_readguard = 0;
    return ok;
}

static char g_prefill_path[512];        /* ascii exe path */
static volatile int g_prefill_done;

/* ---- desc-cell seeder (run 283/285) -------------------------------- *
 * The DRM's trap registration (PG3 0x147ebf4b7) adjusts every decrypted
 * trap-table entry by [0x14b3128f0]: entry = table_A[i] + DESC_F0.  The
 * A[i] values are RVAs into the DRM blob (0x8c130 + base 0x147e00000 =
 * the d4 dispatch site 0x147e8c130 — verified live), so DESC_F0 must be
 * the DRM image base or every adjusted entry is wrong/NULL and INSERT2
 * either skips (== 0) or inserts keys the VEH can never match — both
 * leave the registered-traps set empty and every d4 stub deadlocks on
 * the VEH decline.  On Windows the desc query (encrypted-class
 * NtQueryInformationProcess + the PEB/Ldr walker) fills the cells; on
 * wine it fails (run 283: DQFAIL zeroed them 0/0) or the query chain
 * wedges pre-cascade (run 284: 25/63 real = an unbounded 1-core spin).
 * The seeder just keeps the cells holding {blob base, 0} from every
 * beat: dc50's write is overwritten within 5ms, long before the
 * registration reads them (seconds later).  The arena-base math
 * (dd04) may read either value — base 0 gives the 0x1010000 arena via
 * the march rescue, the module base gives an arena just past the blob
 * after a two-step march; both are fine. */
#define DRM_BLOB_BASE 0x147e00000ULL
static void desc_seed_dir(void)
{
    static int mfd = -2;
    u64 cur;
    if (getenv("D2_NODESCSEED"))
        return;
    if (mfd == -2)
        mfd = open("/proc/self/mem", O_RDWR);
    if (mfd < 0)
        return;
    if (pread(mfd, &cur, 8, (off_t)0x14b3128f0) != 8 || cur == DRM_BLOB_BASE)
        return;
    {
        u64 v[2] = { DRM_BLOB_BASE, 0 };
        if (pwrite(mfd, v, sizeof(v), (off_t)0x14b3128f0) == sizeof(v)) {
            static int said;
            if (!said++) {
                LOGF("desc-seed: [8f0/f8] <- %llx/0 (was %llx)",
                     (unsigned long long)DRM_BLOB_BASE,
                     (unsigned long long)cur);
            }
        }
    }
}

static void regt_prefill_dir(void)
{
    if (g_prefill_done || getenv("D2_NOPREFILL"))
        return;

    /* locate the exe path once */
    if (!g_prefill_path[0]) {
        const char *envp = getenv("D2_EXEPATH");
        if (envp && envp[0]) {
            snprintf(g_prefill_path, sizeof(g_prefill_path), "%s", envp);
        } else {
            /* the game's own cmdline keeps the NT-style argv[0] wine
             * received: "\??\Z:\home\...\Dungeons-WinGDK-Shipping.exe" */
            char cl[4096];
            int fd = open("/proc/self/cmdline", O_RDONLY);
            ssize_t n = fd >= 0 ? read(fd, cl, sizeof(cl) - 1) : -1;
            if (fd >= 0)
                close(fd);
            if (n > 0) {
                cl[n] = 0;
                char *best = NULL;
                for (char *p = cl; p < cl + n; p += strlen(p) + 1) {
                    size_t L = strlen(p);
                    if (L >= 4 && !strcasecmp(p + L - 4, ".exe"))
                        best = p;      /* keep the last exe-looking token */
                }
                if (best) {
                    if (!strncasecmp(best, "\\??\\", 4))
                        best += 4;
                    snprintf(g_prefill_path, sizeof(g_prefill_path),
                             "%s", best);
                }
            }
        }
        if (!g_prefill_path[0]) {
            snprintf(g_prefill_path, sizeof(g_prefill_path),
                     "Z:\\home\\marley\\.local\\share\\bedrock-on-linux\\"
                     "games\\dungeons2\\current\\Dungeons\\Binaries\\WinGDK\\"
                     "Dungeons-WinGDK-Shipping.exe");
        }
        LOGF("regt-prefill: exe path '%s'", g_prefill_path);
    }

    /* state gate: act only while the buffer is empty or holds the
     * 1-char fallback; leave anything real alone */
    u16 cur[4] = { 0xffff, 0xffff, 0xffff, 0xffff };
    if (!regt_peek(PREFILL_BUF_MAIN, cur, sizeof(cur)))
        return;                        /* data not mapped yet */
    int empty = (cur[0] == 0);
    int fallback = (cur[0] == 0x5c && cur[1] == 0);
    if (!empty && !fallback)
        return;

    /* ascii -> utf16le */
    u16 w[PREFILL_BUFB];
    size_t n = strlen(g_prefill_path);
    if (n >= PREFILL_BUFB - 1)
        return;
    for (size_t i = 0; i <= n; i++)
        w[i] = (u16)(u8)g_prefill_path[i];

    int ok1 = regt_poke(PREFILL_BUF_MAIN, w, (n + 1) * 2);
    int ok2 = regt_poke(PREFILL_BUF_SIB, w, (n + 1) * 2);
    u16 chk[2] = { 0xffff, 0xffff };
    int vok = ok1 && regt_peek(PREFILL_BUF_MAIN, chk, sizeof(chk)) &&
              chk[0] == w[0] && chk[1] == w[1];
    LOGF("regt-prefill: state=%s main=%d sib=%d verify=%d "
         "first=%04x n=%zu", empty ? "empty" : "fallback",
         ok1, ok2, vok, (unsigned)chk[0], n);
    /* run 434: the DQFAIL-fallback path (PG2 e0cb-e0f2) builds its
     * second-chance lookup3 name from the GLOBAL buffer 0x14b3129c0;
     * on wine it is never filled (all zero) and the fallback lookup3
     * (e0ff, rdx=0x14b3129c0) fails -> destroy-nameobj e15c -> jmp 92a
     * (run 433 trace: the chain aborts before the desc query e302).
     * Seed the same exe path the nameobj should have carried; gated
     * on all-zero so a DRM-owned string is never overwritten. */
    {
        u16 ncur[8] = { 1, 1, 1, 1, 1, 1, 1, 1 };
        if (regt_peek(0x14b3129c0ULL, ncur, sizeof(ncur)) &&
            !ncur[0] && !ncur[1] && !ncur[2] && !ncur[3] &&
            !ncur[4] && !ncur[5] && !ncur[6] && !ncur[7]) {
            int ok3 = regt_poke(0x14b3129c0ULL, w, (n + 1) * 2);
            LOGF("regt-prefill: fallback-name 0x14b3129c0 seeded ok=%d "
                 "n=%zu", ok3, n);
        } else {
            LOGF("regt-prefill: fallback-name not zero, left alone");
        }
    }
    if (ok1 && ok2 && vok)
        g_prefill_done = 1;
}

static int regt_fd(void)
{
    return g_segv_fd < 0 ? 2 : g_segv_fd;
}

/* ---- regi: one-shot int3 probes on the init chain (D2_REGINT3=1) ----
 * Transient 0xcc at the string-chain/registration test points.  On hit:
 * log registers + selected pointed-to strings, restore the original
 * byte, rewind rip, re-arm up to REGI_MAXHITS times per site.  Armed
 * from the preinstall beat once the init's arena is allocated (the
 * init is in flight), so the byte-change exposure window is
 * milliseconds — unlike the run 254 exec-strips, which held r-- for
 * the whole boot and wedged the DRM's tamper response. */
#define REGI_MAXHITS 4
static const struct { u64 a; const char *nm; } regi_sites[] = {
    { 0x147ebe043, "L1res" },   /* test al,al after 0x1480b1ef0 name check */
    { 0x147ebe0b6, "FIND1" },   /* test rax,rax after 0x1480b2400 lookup */
    { 0x147ebe0bf, "FB"    },   /* fallback call 0x1480ca69b */
    { 0x147ebf4c9, "REGB"  },   /* registration block entry */
    { 0x147ebf545, "ITER"  },   /* loop iter cmp [rbx],r13 */
    { 0x147ebf558, "INS2"  },   /* INSERT2 call */
    /* run-282 wedge fix, REVERSED by run 310 (DQFAIL-WIN): the desc-
     * query wrapper 0x1480b0480 returns failure WITHOUT touching its
     * out-struct (rdi), and its caller (0x147ebdc44) stores it into
     * the desc cells 0x14b3128f0/f8 unchecked.  Run 282 zeroed the
     * struct so the cells read 0/0 (killed the ~140TB stack-residue
     * march) — but session 51 proved the 0/0 cells collapse the
     * downstream RVA-rebase math (string chain -> dat-path len=0 ->
     * AFSTAT garbage).  The hit handler now writes the Windows-shaped
     * query result {ImageBase, SizeOfImage, ImageBase} instead; MARCH
     * remains the in-loop rescue if the cells were poisoned before
     * arming. */
    { 0x1480b04f4, "DQFAIL" },  /* wrapper fail junction: zero [rdi..+0x18) */
    { 0x147ebdd2f, "MARCH"  },  /* alloc-retry head: rescue rbx > 4GB */
    /* run 293: L1res (0x1480b1ef0) key-branch + open-fail probes.  L1res
     * formats its open name with swprintf(rcx=out,0x208, fmt, arg1, arg2)
     * where the fmt is built from xor tables: arg2 non-empty -> "%ls<016e>"
     * "%ls" (7 wchars, al=0x2e), arg2 empty -> "%ls" (3 wchars, al=0x64)
     * - then OPENS the formatted name via 0x1480af394 (GENERIC_READ, r8=1,
     * r9=0, arg5=3, arg6=0x80) and returns FALSE iff that call gave -1.
     * K2E/K64 mark which branch built the name (rcx=arg1, rdx=arg2 there);
     * LFAIL fires at the open-fail junction where [rsp+0x60] is still the
     * formatted name buffer. */
    { 0x1480b1f3e, "K2E"   },  /* arg2 branch head: mov $0x2e,%al */
    { 0x1480b1f9e, "K64"   },  /* plain branch head: mov $0x64,%al */
    { 0x1480b2016, "LFAIL" },  /* open-fail je after cmp rax,-1 */
    /* run 294: af394's NtCreateFile-thunk return (mov %eax,%ebx right
     * after call 0x1480d99a0).  ebx/eax = the RAW NTSTATUS; the UNICODE-
     * STRING the syscall got is at rbp-0x61 (Buffer at rbp-0x59), the
     * IOSB Status at rbp-0x21, and the stack args (ShareAccess at
     * [rsp+0x28] etc.) are still live.  Run 293 proved the open of the
     * plain correct Z: dat path fails here with rax=-1. */
    { 0x1480af6ff, "AFSTAT" },
    /* run 311: split the dat-open unistr story.  Run 310 showed the
     * unistr (rbp-0x61) and iosb (rbp-0x21) as constant residue at
     * AFSTAT (post-thunk) while the OA stack args were real, and
     * LFAIL proved the DOS name reaching 0x1480af394 was the correct
     * Z: dat path.  DPN = right after the hash-resolved
     * RtlDosPathNameToNtPathName_U call (al = its boolean, [rbp-0x71]
     * = the DOS name, [rbp-0x61] = the out UNICODE_STRING); PRETK =
     * right before the NtCreateFile thunk call (OA at rbp-0x51, its
     * ObjectName unistr, iosb pre-state).  Together they split
     * path-conversion blame from thunk-chain blame. */
    { 0x1480af67b, "DPN"   },  /* after RtlDosPathNameToNtPathName_U */
    { 0x1480af6f3, "PRETK" },  /* before the NtCreateFile thunk call */
    /* run 295: the SSN cookie-tree lookup (0x1480b1724) + the builder
     * (0x1480adeec) + the d99a0 stage-2 chain.  TLK fires at the walk
     * head (rbx = the key, [rsp+0x28] = the calling thunk), TLR at the
     * epilogue (rax = the SSN or -1, rbx = the key) — both re-armed so
     * every distinct key/caller pair gets sampled.  BLP1/BHS/BCC watch
     * the builder's export loop (rsi = export index, rdx = the raw
     * ANSI export name, rax = the hash, rbp-0x70 = the decoded
     * std::string, BCC = the per-iteration tail call 0x1443ccc50 with
     * rsi = iterations reached).  STG2 = the stage-2 entry of the
     * createfile thunk chain (rax = the carried lookup result), GATEJ
     * = the stage-2 gate jmp (r10 = the checked qword). */
    { 0x1480b1745, "TLK"   },
    { 0x1480b178b, "TLR"   },
    { 0x1480ae100, "BLP1"  },
    { 0x1480ae171, "BHS"   },
    { 0x1480ae347, "BCC"   },
    { 0x1480d9a05, "STG2"  },
    /* GATEJ site dropped with its sig: 0x1480d9a4d was a bad decode
     * and a CC there would corrupt mid-instruction bytes. */
};
#define REGI_NS (sizeof(regi_sites) / sizeof(regi_sites[0]))
static u8 regi_orig[REGI_NS];
static volatile u8 regi_armed[REGI_NS];
static int regi_hits[REGI_NS];
/* run 434: DQFAIL lazy re-arm (beat loop writes cc; the SIGTRAP
 * handler must not — rip rewinds to the site itself) */
static volatile int regi_dqfail_rearm;
static volatile int regi_dqfail_idx = -1;
static volatile int regi_on;

static void regi_wstr(u64 addr, char *out, size_t outn)
{
    u16 w[0x60];
    size_t o = 0;
    if (!regt_peek(addr, w, sizeof(w)))
        return;
    for (size_t i = 0; i < 0x60 && w[i]; i++) {
        char c = (w[i] >= 0x20 && w[i] < 0x7f) ? (char)w[i] : '?';
        if (o + 1 < outn)
            out[o++] = c;
    }
    out[o] = 0;
}

/* ---- AFSTAT arena dump (session 52) ----
 * The stage-2 head 0x1480d99a0 tail-jmp (at 0x1480d9a60, e9 rel32) lands
 * in a per-run copy of the wrapper body in the DRM's big reservation
 * (0x190cdcdad in 328/329); that copy's `call 0x190d072a0` is a REBASED
 * COPY of the stage-2 head (rel32 preserved, delta 0x2A2A3) — a recursive
 * copy-chain obfuscation.  Sweeping /proc/pid/mem from outside races the
 * materialization window (333-339 found nothing); instead dump from the
 * AFSTAT handler itself, right after the dispatch returned — the chain's
 * pages have executed and are committed by then.  All reads go through
 * regt_peek (sigsetjmp-guarded, longjmps on fault): no SIGSEGV risk from
 * a signal-handler context.  Walk the chain level by level: each wrapper
 * copy holds an e8 rel32 call to a stage-2 copy; each stage-2 copy holds
 * an e9 rel32 jmp to the next wrapper copy.  Dump every visited window. */
#define ARENA_STG2_JMP 0x1480d9a60ULL
#define ARENA_MAXLVL   10

static void arena_dump_win(int fd, u64 lo, u64 hi)
{
    u64 a;
    for (a = lo & ~0xfffULL; a < hi; a += 0x1000) {
        u8 pg[0x1000];
        u32 n = 0x1000;
        if (!regt_peek(a, pg, sizeof(pg)))
            continue;
        /* trim trailing zero page tails to keep the file small but
         * still write the header so the address range is known */
        while (n > 0 && pg[n - 1] == 0)
            n -= 0x40;
        if (write(fd, &a, 8) != 8 ||
            write(fd, &n, 4) != 4 ||
            write(fd, pg, n) != (ssize_t)n)
            return;
    }
}

static void dump_arena_afstat(void)
{
    static int done;
    int fd;
    u8 b[8];
    u64 lvl[ARENA_MAXLVL];
    u64 seen[64];
    int nlvl = 0, nseen = 0;
    u64 tail;
    u32 rel;

    if (done)
        return;
    done = 1;
    if (!regt_peek(ARENA_STG2_JMP, b, 5) || b[0] != 0xe9) {
        LOGF("arena: stage-2 jmp bytes not e9 at %llx",
             (unsigned long long)ARENA_STG2_JMP);
        return;
    }
    memcpy(&rel, b + 1, 4);
    tail = ARENA_STG2_JMP + 5 + (s64)(s32)rel;
    LOGF("arena: stage-2 tail target %llx", (unsigned long long)tail);

    fd = open("/tmp/d2_arena_afstat.bin", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        LOGF("arena: open dump failed errno=%d", errno);
        return;
    }
    /* level 0: the stage-2 tail's jmp target = first wrapper copy */
    seen[nseen++] = tail;
    lvl[nlvl++] = tail;
    /* also capture the blob stage-2 body and the gate cell + its value */
    arena_dump_win(fd, 0x1480d9800ULL, 0x1480da800ULL);
    {
        u64 gp = 0, gpv = 0;
        regt_peek(0x14ae76fe0ULL, &gp, 8);
        if (gp)
            regt_peek(gp, &gpv, 8);
        LOGF("arena: gate_ptr=%llx [gate_ptr]=%llx",
             (unsigned long long)gp, (unsigned long long)gpv);
        arena_dump_win(fd, 0x14ae76000ULL, 0x14ae78000ULL);
    }
    while (nlvl > 0 && nlvl < ARENA_MAXLVL && nseen < 64) {
        u64 t = lvl[--nlvl];
        u8 win[0x9000];
        u64 wlo = (t & ~0xfffULL) - 0x8000;
        int i;
        arena_dump_win(fd, wlo, (t & ~0xfffULL) + 0x1000);
        if (!regt_peek(wlo, win, sizeof(win)))
            continue;
        /* scan for e8 (call) and e9 (jmp) rel32 transfers into the copy
         * space: wrapper copies hold `call <stage2 copy>`, stage-2 copies
         * hold `jmp <next wrapper copy>` */
        for (i = 0x8000; i < (int)sizeof(win) - 5; i++) {
            if (win[i] != 0xe8 && win[i] != 0xe9)
                continue;
            {
                s32 r;
                u64 tgt;
                int seen_it = 0, k;
                memcpy(&r, win + i + 1, 4);
                tgt = wlo + i + 5 + (s64)r;
                if (tgt < 0x150000000ULL || tgt > 0x300000000ULL ||
                    tgt == t)
                    continue;
                for (k = 0; k < nseen; k++)
                    if (seen[k] == tgt) {
                        seen_it = 1;
                        break;
                    }
                if (seen_it || nlvl >= ARENA_MAXLVL || nseen >= 64)
                    continue;
                seen[nseen++] = tgt;
                lvl[nlvl++] = tgt;
                LOGF("arena: lvl tail=%llx %c->%llx",
                     (unsigned long long)t, win[i] == 0xe8 ? 'c' : 'j',
                     (unsigned long long)tgt);
            }
        }
    }
    close(fd);
    LOGF("arena: dump complete");
}

static void regi_write(u64 addr, u8 b)
{
    /* /proc/self/mem first: FOLL_FORCE write needs no mprotect churn
     * (run 258: the hit-time mprotect dance tripped a DRM timing/
     * tamper check and wedged the flow before the next probe) */
    static int mfd = -2;
    if (mfd == -2)
        mfd = open("/proc/self/mem", O_RDWR);
    if (mfd >= 0) {
        ssize_t rv = pwrite(mfd, &b, 1, (off_t)addr);
        if (rv == 1)
            return;
    }
    u64 page = addr & ~0xfffULL;
    if (mprotect((void *)(uintptr_t)page, 0x1000,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        LOGF("regi: mprotect RWX %llx failed errno=%d",
             (unsigned long long)page, errno);
        return;
    }
    memcpy((void *)(uintptr_t)addr, &b, 1);
    mprotect((void *)(uintptr_t)page, 0x1000, PROT_READ | PROT_EXEC);
}

/* multi-byte data poke (game stack/globals; never text) */
static void regi_pokew(u64 addr, const void *buf, size_t n)
{
    static int mfd = -2;
    if (mfd == -2)
        mfd = open("/proc/self/mem", O_RDWR);
    if (mfd >= 0) {
        ssize_t rv = pwrite(mfd, buf, n, (off_t)addr);
        if (rv == (ssize_t)n)
            return;
        LOGF("regi: pokew %llx n=%zu rv=%zd errno=%d",
             (unsigned long long)addr, n, rv, errno);
        return;
    }
    memcpy((void *)(uintptr_t)addr, buf, n);
}

/* dump a std::string-like {ptr,len,cap} object + its chars (inline or
 * heap).  The OBJECT lives above rsp (safe from our handler frame);
 * long strings are heap-backed (safe); short SSO inline buffers below
 * rsp are already trashed by the time we run. */
/* run 386: hexdump DRM runtime code/cells from the probe context — the
 * string-chain len computation is only visible in DECRYPTED runtime
 * bytes (the file image is VMP-packed) */
static void regi_hex(u64 a, int n, const char *tag)
{
    u8 b[0x40];
    char t[0x180];
    int o = 0, k;
    if (n > (int)sizeof(b)) n = sizeof(b);
    if (!regt_peek(a, b, (size_t)n)) {
        LOGF("regi: %s @%llx UNREADABLE", tag, (unsigned long long)a);
        return;
    }
    for (k = 0; k < n && o < (int)sizeof(t) - 4; k++)
        o += snprintf(t + o, sizeof(t) - o, "%02x", b[k]);
    LOGF("regi: %s @%llx = %s", tag, (unsigned long long)a, t);
}

static void regi_strobj(u64 obj, const char *tag)
{
    u64 f[4];
    char s[0x61];
    if (!regt_peek(obj, f, sizeof(f)))
        return;
    s[0] = 0;
    if (f[2] > 7 && f[0] > 0x10000)
        regi_wstr(f[0], s, sizeof(s));         /* heap */
    else if (f[2] <= 7)
        regi_wstr(obj, s, sizeof(s));          /* inline */
    LOGF("regi: %s obj@%llx {ptr=%llx len=%llu cap=%llu} '%s'",
         tag, (unsigned long long)obj, (unsigned long long)f[0],
         (unsigned long long)f[1], (unsigned long long)f[2], s);
}

/* ---- dyni: runtime-address one-shot int3 probes (run 314) ----
 * The dat-open dispatch (ssn 0x55) passes the V3 remap (GLOG written
 * with ssn=0x55, run 314) but never reaches wrap_NtCreateFile
 * (g_dat2_seq=0) yet returns clean c000001c.  The wine dispatcher has
 * exactly ONE c000001c producer (the +0x368 limit reject, on which the
 * DRM has planted its own int3 over the opcode byte), and P1 on that
 * site never fired — so the failure happens somewhere between the
 * glog stub and the dispatcher's impl call.  Probe set (all armed
 * lazily from the PRETK regi hit so no probe byte sits in wine's text
 * during early boot — run 312 lesson):
 *   PG  = pg+0xa00        gate stub entry (post-glog)
 *   P0  = ORIG+0x000      dispatcher entry
 *   P5  = ORIG+0x15c      post-limit-check (r12 loaded)
 *   P3  = ORIG+0x317      hook branch head (TEB+0x380 bit0 set)
 *   P4h = ORIG+0x348      hook-path call *%r12
 *   P4d = ORIG+0x1ab      direct-path call *%r12
 *   P1  = ORIG+0x368      the reject (rax still holds the SSN at cc)
 *   P2  = pg+0x48         V3 stub refuse (logging; run-314 proven safe)
 * The dispatch-context sites are SILENT: they push {tag, rax, ret,
 * rsp} into a ring read from outside via /proc/pid/mem (run 312d
 * pattern — LOGF inside the dispatch chain kills the wine chain).
 * The gap between the last firing probe and AFSTAT's c000001c names
 * the producer. */
typedef struct {
    u64 a;
    u8 orig;
    volatile int armed;
    int hits;
    int maxhits;
    u8 silent;
    u8 idx;                       /* index into dyni_shared.totals */
    const char *nm;
} dyni_t;

#define DYNI_TAG_PG   1
#define DYNI_TAG_P0   2
#define DYNI_TAG_P5   3
#define DYNI_TAG_P3   4
#define DYNI_TAG_P4H  5
#define DYNI_TAG_P4D  6
#define DYNI_TAG_P1   7
#define DYNI_TAG_P2   8

static dyni_t dyni_p1, dyni_p2, dyni_pg, dyni_p0, dyni_p5,
              dyni_p3, dyni_p4h, dyni_p4d;
static dyni_t *const dyni_all[] = {
    &dyni_pg, &dyni_p0, &dyni_p5, &dyni_p3,
    &dyni_p4h, &dyni_p4d, &dyni_p1, &dyni_p2,
};
static volatile int dyni_on;

/* silent hit ring: file-backed MAP_SHARED so a deny-storm exit (which
 * bypasses destructors — run 322) can't take the trace with it; read
 * from outside via /tmp/d2_dyni_ring.bin even post-mortem */
#define DYNI_RINGN 128
#define DYNI_RINGFILE "/tmp/d2_dyni_ring.bin"
struct dyni_rec {
    u32 tag;
    u32 seq;
    u64 rax;
    u64 ret;
    u64 rsp;
    u64 rcx;                      /* run 330: dispatcher entry gs:[0x378] */
};
struct dyni_snap {
    u64 tdt_orig, tailexp, tailcnt, okcnt, failcnt, fwdcnt, badssn,
        denycnt, lastssn, dlseq;
    u64 glog[7];
    u64 g2log[7];
    u8 dlring[8 * 32];
    u16 remap2[8];                /* raw 55,23,63,18,25,85,6,15 */
    u32 beats;
};
struct dyni_shared {
    volatile u64 totals[16];      /* unfiltered hit count per probe idx */
    volatile u32 seq;             /* ring push counter (filtered) */
    u32 pad;
    struct dyni_rec ring[DYNI_RINGN];
    struct dyni_snap snap;        /* beat-updated engine-page snapshot */
};
static struct dyni_shared *g_dyni_sh;
#define DYNI_RING_RINGOFF (256)
static volatile u32 g_dyni_ring_seq;

static void tebtab_setup(void);
static void tebtab_sample(u64 rax, u64 rcx);

static void dyni_ring_setup(void)
{
    if (g_dyni_sh)
        return;
    tebtab_setup();
    int fd = open(DYNI_RINGFILE, O_RDWR | O_CREAT, 0644);
    if (fd < 0)
        return;
    if (ftruncate(fd, 8192) != 0) {
        close(fd);
        return;
    }
    void *m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED,
                   fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return;
    memset(m, 0, 8192);
    g_dyni_sh = (struct dyni_shared *)m;
}

#define DYNI_RING_TOTALS (g_dyni_sh->totals)
#define DYNI_RING_SEQ    (g_dyni_sh->seq)
#define DYNI_RING_AT(i)  (*(struct dyni_rec *)((char *)g_dyni_sh + \
                          DYNI_RING_RINGOFF + (i) * sizeof(struct dyni_rec)))

#define DYNI_MAXHITS 12          /* logging probes */
#define DYNI_MAXHITS_SILENT 200000

/* run 330: TEB syscall-table sampler.  The dispatcher's limit check reads
 * [TEB+0x370]+bucket descriptors; wine's thread init points that at the
 * ntdll.so global (+0x9c280) and the deny storm says the limit is 0 (or
 * the pointer was hijacked).  The P0 handler runs ON the dispatching
 * thread, so arch_prctl(ARCH_GET_GS) + plain derefs give the live table
 * state.  First TEBTAB_N entries only, file-backed (destructor bypass). */
#define TEBTAB_N 32
#define TEBTABFILE "/tmp/d2_tebtab.bin"
struct tebtab_rec {
    u64 rax;                      /* raw ssn */
    u64 rcx;                      /* gs:[0x378] ctx ptr */
    u64 gs;                       /* TEB base */
    u64 tbl;                      /* [TEB+0x370] */
    u64 svc;                      /* [tbl] ServiceTable */
    u64 limit;                    /* [tbl+0x10] */
    u64 argt;                     /* [tbl+0x18] */
    u64 hook;                     /* [TEB+0x380] */
};
static struct tebtab_rec *g_tebtab;
static volatile u32 g_tebtab_cnt;

static void tebtab_setup(void)
{
    int fd;
    void *m;
    if (g_tebtab)
        return;
    fd = open(TEBTABFILE, O_RDWR | O_CREAT, 0644);
    if (fd < 0)
        return;
    if (ftruncate(fd, 4096) != 0) {
        close(fd);
        return;
    }
    m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (m == MAP_FAILED)
        return;
    memset(m, 0, 4096);
    g_tebtab = (struct tebtab_rec *)m;
}

static void tebtab_sample(u64 rax, u64 rcx)
{
    u32 s;
    struct tebtab_rec *r;
    u64 gs = 0, tbl = 0;
    if (!g_tebtab || g_tebtab_cnt >= TEBTAB_N)
        return;
    s = __sync_fetch_and_add(&g_tebtab_cnt, 1);
    if (s >= TEBTAB_N)
        return;
    syscall(158 /*arch_prctl*/, 0x1004 /*ARCH_GET_GS*/, &gs);
    r = &g_tebtab[s];
    r->rax = rax;
    r->rcx = rcx;
    r->gs = gs;
    if (gs > 0x10000 && gs < 0x800000000000ULL) {
        tbl = *(volatile u64 *)(gs + 0x370);
        r->tbl = tbl;
        r->hook = *(volatile u64 *)(gs + 0x380);
        if (tbl > 0x10000 && tbl < 0x800000000000ULL) {
            r->svc = *(volatile u64 *)(tbl);
            r->limit = *(volatile u64 *)(tbl + 0x10);
            r->argt = *(volatile u64 *)(tbl + 0x18);
        }
    }
}

static void dyni_arm_one(dyni_t *p, const char *nm, u64 a, u8 silent)
{
    static u8 next_idx;
    u8 chk = 0;
    if (!p->idx)
        p->idx = ++next_idx;
    p->nm = nm;
    p->silent = silent;
    p->maxhits = silent ? DYNI_MAXHITS_SILENT : DYNI_MAXHITS;
    if (!a || p->armed || p->hits >= p->maxhits)
        return;
    if (!regt_peek(a, &chk, 1))
        return;
    p->a = a;
    p->orig = chk;
    if (chk == 0xcc) {
        /* already trapped (P1: the DRM's planted int3) — arm only the
         * bookkeeping, the byte is already what we want */
        p->armed = 1;
        dyni_on = 1;
        LOGF("dyni: armed %s @%llx (byte already cc)", nm,
             (unsigned long long)a);
        return;
    }
    regi_write(a, 0xcc);
    chk = 0;
    regt_peek(a, &chk, 1);
    if (chk != 0xcc) {
        LOGF("dyni: %s patch verify fail @%llx (%02x)", nm,
             (unsigned long long)a, chk);
        return;
    }
    p->armed = 1;
    dyni_on = 1;
    LOGF("dyni: armed %s @%llx orig=%02x", nm,
         (unsigned long long)a, chk);
}

static void dyni_arm(void)
{
    u64 pg = g_engine_page;
    u64 orig;
    dyni_ring_setup();
    if (!pg)
        return;
    /* engine-page probes: our own RWX page, safe to hold through the
     * whole boot — armed from the 5ms beat and from PRETK.
     * run 352: PG-gatestub cc DISARMED — the cc sat verified on 0xa00
     * yet never trapped for the dat-open (pghits=0, seq=0); the GCNT
     * counter now proves arrivals.  Re-arm only after the counter
     * answers. */
#ifdef KEEP_PG_DYNI
    dyni_arm_one(&dyni_pg, "PG-gatestub", pg + 0xa00, 1);
#endif
    dyni_arm_one(&dyni_p2, "P2-v3refuse", pg + 0x48, 0);
    orig = *(volatile u64 *)(pg + TDT_ORIG);
    if (!orig)
        return;
    /* WINE-TEXT probes: NEVER hold through the DRM init — runs 319/320
     * stalled before the dat-open with these armed from the beat (the
     * DRM checksums ntdll; it plants its own cc at +0x368, so it knows
     * what belongs).  Arm them only from the PRETK/AFSTAT regi hits,
     * when the dat-open is already in flight and the init's integrity
     * sweeps are behind us.  dyni_arm_disp() does that. */
}

static void dyni_arm_disp(void)
{
    u64 pg = g_engine_page;
    u64 orig;
    if (!pg)
        return;
    orig = *(volatile u64 *)(pg + TDT_ORIG);
    if (!orig)
        return;
    dyni_arm_one(&dyni_p0, "P0-dispentry", orig + 0x0, 1);
    dyni_arm_one(&dyni_p5, "P5-postlimit", orig + 0x15c, 1);
    dyni_arm_one(&dyni_p3, "P3-hookhead", orig + 0x317, 1);
    dyni_arm_one(&dyni_p4h, "P4h-hookcall", orig + 0x348, 1);
    dyni_arm_one(&dyni_p4d, "P4d-directcall", orig + 0x1ab, 1);
    dyni_arm_one(&dyni_p1, "P1-dispreject", orig + 0x368, 1);
}

/* the ring dies with the process (run 321: the deny-storm exit fired
 * ~700ms after the dat-open and took the trace with it) — flush it to
 * the log on the way out; exit context is LOGF-safe */
__attribute__((destructor)) static void dyni_ring_dump(void)
{
    u32 n;
    if (!dyni_on || !g_dyni_sh || !(n = g_dyni_sh->seq))
        return;
    LOGF("dyni: ring dump seq=%u", n);
    for (int i = 0; i < DYNI_RINGN; i++) {
        struct dyni_rec *rp = &DYNI_RING_AT(i);
        char nm[3];
        nm[0] = (char)(rp->tag & 0xff);
        nm[1] = (char)(rp->tag >> 8);
        nm[2] = 0;
        if (!rp->seq)
            continue;
        LOGF("dyni: ring[%d] %s seq=%u rax=%llx ret=%llx rsp=%llx",
             i, nm, rp->seq,
             (unsigned long long)rp->rax,
             (unsigned long long)rp->ret,
             (unsigned long long)rp->rsp);
    }
}

static int dyni_trap(ucontext_t *uc)
{    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    u64 site = rip - 1;
    dyni_t *p = NULL;
    int i;
    for (i = 0; i < (int)(sizeof(dyni_all) / sizeof(dyni_all[0])); i++) {
        if (dyni_all[i]->armed && dyni_all[i]->a == site) {
            p = dyni_all[i];
            break;
        }
    }
    if (!p)
        return 0;
    {
        u64 rax = (u64)uc->uc_mcontext.gregs[REG_RAX];
        int want = !p->silent || ((rax & 0xfff) == 0x55);
        if (p == &dyni_p0)
            tebtab_sample(rax,
                          (u64)uc->uc_mcontext.gregs[REG_RCX]);
        /* P1 is an OBSERVER, not a trap owner: the cc there is the
         * DRM's own planted int3 and its VEH owns the reject path.
         * Consuming it (restore/rewind/resume-at-cc) would livelock
         * and starve the DRM handler.  Record the rax and chain. */
        if (p == &dyni_p1) {
            if (g_dyni_sh)
                __sync_fetch_and_add(&g_dyni_sh->totals[p->idx], 1);
            if (want && g_dyni_sh && p->hits < p->maxhits) {
                u32 s = __sync_add_and_fetch(&g_dyni_sh->seq, 1);
                volatile struct dyni_rec *r = &DYNI_RING_AT((s - 1) %
                                                            DYNI_RINGN);
                u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
                u64 ra = 0;
                regt_peek(rsp, &ra, 8);
                r->tag = (u32)p->nm[0] + ((u32)p->nm[1] << 8);
                r->seq = s;
                r->rax = rax;
                r->ret = ra;
                r->rsp = rsp;
                r->rcx = (u64)uc->uc_mcontext.gregs[REG_RCX];
                __sync_synchronize();
                p->hits++;
            }
            return 0;                  /* always chain to wine/DRM VEH */
        }
        if (!want) {
            /* run 318: the dispatcher entry sees EVERY DRM-path
             * dispatch (200000 hits in minutes).  Non-dat-open
             * dispatches pass through untouched: the cc byte was
             * never disturbed, so just re-arm and resume — no
             * regi_write in the hot path (run-258 mprotect lesson) */
            if (g_dyni_sh)
                __sync_fetch_and_add(&g_dyni_sh->totals[p->idx], 1);
            p->armed = 1;
            return 1;
        }
    }
    p->armed = 0;
    regi_write(site, p->orig);
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)site;
    p->hits++;
    if (g_dyni_sh)
        __sync_fetch_and_add(&g_dyni_sh->totals[p->idx], 1);
    if (p->silent && g_dyni_sh) {
        u32 s = __sync_add_and_fetch(&g_dyni_sh->seq, 1);
        volatile struct dyni_rec *r = &DYNI_RING_AT((s - 1) % DYNI_RINGN);
        u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
        u64 ra = 0;
        regt_peek(rsp, &ra, 8);
        r->tag = (u32)p->nm[0] + ((u32)p->nm[1] << 8);
        r->seq = s;
        r->rax = (u64)uc->uc_mcontext.gregs[REG_RAX];
        r->ret = ra;
        r->rsp = rsp;
        r->rcx = (u64)uc->uc_mcontext.gregs[REG_RCX];
        __sync_synchronize();
    } else {
        u64 st[4];
        regt_peek((u64)uc->uc_mcontext.gregs[REG_RSP], st, sizeof(st));
        LOGF("dyni: HIT %s #%d rax=%llx rbx=%llx rcx=%llx rdx=%llx "
             "r8=%llx r10=%llx r11=%llx st=%llx/%llx/%llx/%llx",
             p->nm, p->hits,
             (unsigned long long)uc->uc_mcontext.gregs[REG_RAX],
             (unsigned long long)uc->uc_mcontext.gregs[REG_RBX],
             (unsigned long long)uc->uc_mcontext.gregs[REG_RCX],
             (unsigned long long)uc->uc_mcontext.gregs[REG_RDX],
             (unsigned long long)uc->uc_mcontext.gregs[REG_R8],
             (unsigned long long)uc->uc_mcontext.gregs[REG_R10],
             (unsigned long long)uc->uc_mcontext.gregs[REG_R11],
             (unsigned long long)st[0], (unsigned long long)st[1],
             (unsigned long long)st[2], (unsigned long long)st[3]);
    }
    if (p->hits < p->maxhits) {
        regi_write(site, 0xcc);
        p->armed = 1;
    } else {
        LOGF("dyni: %s maxhits, disarmed", p->nm);
    }
    return 1;
}

static int regi_trap(ucontext_t *uc)
{
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    u64 site = rip - 1;
    for (size_t i = 0; i < REGI_NS; i++) {
        if (!regi_armed[i] || regi_sites[i].a != site)
            continue;
        regi_armed[i] = 0;                     /* strict one-shot */
        regi_write(site, regi_orig[i]);        /* restore + rewind */
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)site;
        {
            u64 rax = (u64)uc->uc_mcontext.gregs[REG_RAX];
            u64 rbx = (u64)uc->uc_mcontext.gregs[REG_RBX];
            u64 rcx = (u64)uc->uc_mcontext.gregs[REG_RCX];
            u64 rdx = (u64)uc->uc_mcontext.gregs[REG_RDX];
            u64 rsi = (u64)uc->uc_mcontext.gregs[REG_RSI];
            u64 rdi = (u64)uc->uc_mcontext.gregs[REG_RDI];
            u64 rbp = (u64)uc->uc_mcontext.gregs[REG_RBP];
            u64 r8 = (u64)uc->uc_mcontext.gregs[REG_R8];
            u64 r9 = (u64)uc->uc_mcontext.gregs[REG_R9];
            LOGF("regi: HIT %s #%d rax=%llx rbx=%llx rcx=%llx rdx=%llx "
                 "rsi=%llx rdi=%llx rbp=%llx r8=%llx",
                 regi_sites[i].nm, regi_hits[i] + 1,
                 (unsigned long long)rax, (unsigned long long)rbx,
                 (unsigned long long)rcx, (unsigned long long)rdx,
                 (unsigned long long)rsi, (unsigned long long)rdi,
                 (unsigned long long)rbp, (unsigned long long)r8);
            if (site == 0x1480b04f4) {
                regi_dqfail_idx = (int)i;
                /* run 310 DQFAIL-WIN: emulate the Windows query result.
                 * The wrapper 0x1480b0480's fail junction (its own junk
                 * int3, skipped by the DRM's VEH) returns WITHOUT
                 * touching the out-struct (rdi); the caller
                 * (0x147ebdc49/dc5d) then copies it UNCHECKED into the
                 * desc cells 0x14b3128f0/f8 — the ONLY writers of those
                 * cells in the whole DRM text (live-xref scan).  The
                 * query (0x1480aef30) walks PEB->Ldr for the module
                 * whose DllBase == [PEB+0x10] and on Windows yields
                 * {ImageBase, SizeOfImage, EntryPoint}; every consumer
                 * rebases RVAs against CELL_A (one site hardcodes
                 * movabs 0x140000000 as the expected base).  The
                 * run-282 zeroing made the cells 0/0, which collapsed
                 * that math downstream (string chain -> dat-path len=0
                 * -> AFSTAT c000001c garbage args) — session 51's
                 * blocker.  At the junction rbx still holds the
                 * wrapper's default = the 0x1480b0a3c(0) result =
                 * [PEB+0x10] = the exe image base (logged
                 * rbx=140000000 every run).  Write the Windows-shaped
                 * answer: {rbx, SizeOfImage(exe PE header), rbx}.
                 * The arena walk is unaffected as a grant (ARENA-FAKE
                 * matches the 0x1001000 size signature, not the base)
                 * and MARCH stays armed if the cells ever go bad. */
                u8 hdr[0x284];
                u32 soi = 0;
                if (rbx > 0x10000 && regt_peek(rbx, hdr, sizeof(hdr)) &&
                    hdr[0] == 'M' && hdr[1] == 'Z') {
                    u32 e_lfanew;
                    memcpy(&e_lfanew, hdr + 0x3c, 4);
                    if (e_lfanew + 0x54 <= sizeof(hdr) &&
                        !memcmp(hdr + e_lfanew, "PE\0\0", 4))
                        memcpy(&soi, hdr + e_lfanew + 0x50, 4);
                }
                if (!soi)
                    soi = 0xbdeb000;   /* live-verified 306-308 */
                {
                    u64 res[3];
                    regt_peek(rdi, res, sizeof(res));
                    LOGF("regi: DQFAIL residue @%llx {%llx %llx %llx}",
                         (unsigned long long)rdi,
                         (unsigned long long)res[0],
                         (unsigned long long)res[1],
                         (unsigned long long)res[2]);
                }
                {
                    u64 v[3] = { rbx, (u64)soi, rbx };
                    regi_pokew(rdi, v, sizeof(v));
                    LOGF("regi: DQFAIL-WIN wrote cells base=%llx "
                         "size=%llx @%llx",
                         (unsigned long long)rbx,
                         (unsigned long long)soi,
                         (unsigned long long)rdi);
                }
                /* run 434: the PG1 copy (dc49/dc5d) is unreliable —
                 * the wrapper's inner thunk chain C5-faults on wine
                 * (node fn 0x1480b1bc3, C5SKIP2 territory) and the
                 * pass aborts in the dc02 retry loop before the copy
                 * runs (run 433: out-struct written, cells stayed
                 * {blob,0} at the string chain).  desc_seed_dir keeps
                 * the CELLS at {blob,0} (verified entry-adjust math);
                 * this out-struct write is what the PG2 pass's own
                 * query test (e334/e340: base!=0 && size!=0) needs
                 * when its wrapper call fails post-one-shot. */
                if (regi_hits[i] < 4) {
                    regi_dqfail_rearm = 1;
                    LOGF("regi: DQFAIL rearm queued (hits=%d)",
                         regi_hits[i]);
                }
            } else if (site == 0x147ebdd2f && rbx >= 0x10000000000ULL) {
                /* alloc-retry marching on a query-derived base: reset
                 * ONLY the base register.  The desc cells stay intact —
                 * run 283 showed the registration's INSERT2 consumes
                 * them later and a NULL (zeroed) first adjusted entry
                 * skips the set insert, deadlocking every d4 stub on
                 * the empty-opmap VEH decline.  Threshold is 1TB: the
                 * legit module-adjacent base (0x147e02000, ~5.5GB)
                 * must pass untouched; only the stack-residue bases
                 * (~140TB) qualify. */
                uc->uc_mcontext.gregs[REG_RBX] = 0x2000;
                LOGF("regi: MARCH rescued rbx=%llx -> 0x2000",
                     (unsigned long long)rbx);
            }
            if (regi_hits[i] == 0) {
                char s[0x61];
                if (regi_sites[i].a == 0x147ebe043) {
                    regi_strobj(rbp + 0x380, "L1res-built");
                } else if (regi_sites[i].a == 0x147ebe0b6) {
                    s[0] = 0;
                    regi_wstr(rdx, s, sizeof(s));
                    LOGF("regi: FIND1 lookup name rdx='%s'", s);
                    regi_strobj(rbp + 0x3d8, "FIND1-nameobj");
                    regi_strobj(rbp + 0xa30, "FIND1-locator");
                    /* run 386: did the caller's unchecked store land the
                     * DQFAIL-WIN values in the desc cells, and what do
                     * the trap-set/opmap sentinels read? */
                    {
                        u64 c0 = 0, c1 = 0, c2 = 0, c3 = 0;
                        regt_peek(0x14b3128f0, &c0, 8);
                        regt_peek(0x14b3128f8, &c1, 8);
                        regt_peek(0x14b3128c0, &c2, 8);
                        regt_peek(0x14b3128c8, &c3, 8);
                        LOGF("regi: FIND1 cells f0=%llx f8=%llx "
                             "c0=%llx c8=%llx",
                             (unsigned long long)c0,
                             (unsigned long long)c1,
                             (unsigned long long)c2,
                             (unsigned long long)c3);
                        /* the len writer: code around the nameobj fill
                         * (FIND1's caller head) and the name-check fn
                         * entry — decrypted runtime bytes only */
                        regi_hex(0x147ebdc00, 0x30, "chain@dc00");
                        regi_hex(0x1480b1ef0, 0x30, "namechk@1ef0");
                    }
                } else if (regi_sites[i].a == 0x147ebf4c9) {
                    u64 ent[32];
                    u8 fl = 0;
                    regt_peek(rsi + 0x10, ent, sizeof(ent));
                    regt_peek(rsi + 0x138, &fl, 1);
                    LOGF("regi: REGB table rsi=%llx flag138=%02x",
                         (unsigned long long)rsi, fl);
                    for (int k = 0; k < 32; k++)
                        if (ent[k])
                            LOGF("regi: REGB ent[%d][%s]=%llx", k,
                                 k < 16 ? "A" : "B",
                                 (unsigned long long)ent[k]);
                } else if (regi_sites[i].a == 0x1480b1f3e ||
                           regi_sites[i].a == 0x1480b1f9e) {
                    char s[0x61];
                    s[0] = 0;
                    regi_wstr(rcx, s, sizeof(s));
                    LOGF("regi: %s arg1='%s'", regi_sites[i].nm, s);
                    s[0] = 0;
                    regi_wstr(rdx, s, sizeof(s));
                    LOGF("regi: %s arg2='%s'", regi_sites[i].nm, s);
                } else if (regi_sites[i].a == 0x1480b2016) {
                    char s[0x61];
                    u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    s[0] = 0;
                    regi_wstr(rsp + 0x60, s, sizeof(s));
                    LOGF("regi: LFAIL open name '%s' (rax=%llx)",
                         s, (unsigned long long)rax);
                } else if (regi_sites[i].a == 0x1480af6ff) {
                    char s[0x61];
                    u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 f[2], io[2];
                    u32 sa[3];
                    /* attempt 1 failed: arm the wine-text probes now so
                     * the retry loop's attempts are traced (run 315:
                     * [TDT_ORIG] can still be 0 at PRETK) */
                    dyni_arm_disp();
                    /* session 52: race-free arena dump (dispatch just
                     * returned — the copy chain has executed) */
                    if (getenv("D2_ARENADUMP"))
                        dump_arena_afstat();
                    /* session 52: TEB-table snapshot at the moment the
                     * dispatch returned c000001c.  The dispatch-stub
                     * (pg+0xa00) repairs [TEB+0x370]=TAILEXP before
                     * jmp [TDT_ORIG]; wine's dispatcher then reads
                     * rbx=tbl+((ssn>>8)&0x30)*2, limit=[rbx+0x10],
                     * fn=[[rbx]+(ssn&0xfff)*8] and rejects c000001c
                     * when limit<=ssn (reject site = TDT_ORIG+0x368).
                     * Snapshot the live gs:0x370 + the exact cells the
                     * dispatcher reads for ssn 0x55 (dat-open). */
                    {
                        u64 pg2 = g_engine_page;
                        u64 torig = 0;
                        u64 tbl = 0, t0 = 0, lim = 0, fn = 0;
                        u64 texp = 0, texp0 = 0, texpl = 0, texpfn = 0;
                        u32 tailcnt = 0;
                        if (pg2) {
                            regt_peek(pg2 + TDT_ORIG, &torig, 8);
                            regt_peek(pg2 + TDT_TAILCNT, &tailcnt, 4);
                            regt_peek(pg2 + TDT_TAILEXP, &texp, 8);
                            __asm__ volatile ("mov %%gs:0x370,%0"
                                              : "=r" (tbl));
                            if (tbl) {
                                regt_peek(tbl, &t0, 8);
                                regt_peek(tbl + 0x10, &lim, 8);
                                if (t0)
                                    regt_peek(t0 + 0x55 * 8, &fn, 8);
                            }
                            if (texp) {
                                regt_peek(texp, &texp0, 8);
                                regt_peek(texp + 0x10, &texpl, 8);
                                if (texp0)
                                    regt_peek(texp0 + 0x55 * 8, &texpfn, 8);
                            }
                            LOGF("tebsnap: gs370=%llx tailcnt=%u "
                                 "tailexp=%llx torig=%llx | live [tbl]=%llx "
                                 "lim10=%llx fn55=%llx | exp [tbl]=%llx "
                                 "lim10=%llx fn55=%llx",
                                 (unsigned long long)tbl, tailcnt,
                                 (unsigned long long)texp,
                                 (unsigned long long)torig,
                                 (unsigned long long)t0,
                                 (unsigned long long)lim,
                                 (unsigned long long)fn,
                                 (unsigned long long)texp0,
                                 (unsigned long long)texpl,
                                 (unsigned long long)texpfn);
                        }
                    }
                    /* run 314: the dispatch snapshot still holds THIS
                     * dat-open's frame at post-thunk time (nothing
                     * else dispatches in between) — G2LOG[5] is the
                     * raw val the DRM fed the V3 gate. */
                    {
                        u64 pg = g_engine_page;
                        if (pg) {
                            u64 gs[7], g2[7];
                            int gi;
                            for (gi = 0; gi < 7; gi++) {
                                gs[gi] = g2[gi] = 0;
                                regt_peek(pg + TDT_GLOG + 8 * gi,
                                          &gs[gi], 8);
                                regt_peek(pg + TDT_G2LOG + 8 * gi,
                                          &g2[gi], 8);
                            }
                            LOGF("regi: AFSTAT GLOG ret=%llx a5=%llx "
                                 "rdx=%llx r9=%llx r10=%llx r8=%llx "
                                 "ssn=%llx G2 rsp=%llx r10=%llx rdx=%llx "
                                 "r9=%llx r8=%llx raw=%llx r15=%llx",
                                 (unsigned long long)gs[0],
                                 (unsigned long long)gs[1],
                                 (unsigned long long)gs[2],
                                 (unsigned long long)gs[3],
                                 (unsigned long long)gs[4],
                                 (unsigned long long)gs[5],
                                 (unsigned long long)gs[6],
                                 (unsigned long long)g2[0],
                                 (unsigned long long)g2[1],
                                 (unsigned long long)g2[2],
                                 (unsigned long long)g2[3],
                                 (unsigned long long)g2[4],
                                 (unsigned long long)g2[5],
                                 (unsigned long long)g2[6]);
                        }
                    }
                    s[0] = 0;
                    regt_peek(rbp - 0x61, f, sizeof(f));
                    if (f[0] && f[0] < 0x400)
                        regi_wstr(rbp - 0x59, s, sizeof(s));
                    regt_peek(rsp + 0x28, sa, sizeof(sa));
                    io[0] = io[1] = 0;
                    regt_peek(rbp - 0x21, io, sizeof(io));
                    LOGF("regi: AFSTAT status=%llx iosb=%llx/%llx "
                         "share=%x attr=%x disp=%x unistr len=%llu '%s'",
                         (unsigned long long)rax,
                         (unsigned long long)io[0],
                         (unsigned long long)io[1],
                         sa[0], sa[1], sa[2],
                         (unsigned long long)f[0], s);
                    /* Session 52 run 346: the wrap_NtCreateFile fn[0x55]
                     * stub keeps side-channels for exactly this dispatch
                     * (am==0x80100080 -> g_dat slot 0, results after the
                     * orig call).  Log them here from the post-call
                     * signal context — same process, plain .bss reads. */
                    LOGF("regi: AFSTAT datall=%llu dat2seq=%llu "
                         "dat0={%llx,%llx,%llx,%llx,%llx,%llx,%llx,%llx,"
                         "%llx,%llx,%llx,%llx} res={%llx,%llx,%llx}",
                         (unsigned long long)g_dat_all,
                         (unsigned long long)g_dat2_seq,
                         (unsigned long long)g_dat[0],
                         (unsigned long long)g_dat[1],
                         (unsigned long long)g_dat[2],
                         (unsigned long long)g_dat[3],
                         (unsigned long long)g_dat[4],
                         (unsigned long long)g_dat[5],
                         (unsigned long long)g_dat[6],
                         (unsigned long long)g_dat[7],
                         (unsigned long long)g_dat[8],
                         (unsigned long long)g_dat[9],
                         (unsigned long long)g_dat[10],
                         (unsigned long long)g_dat[11],
                         (unsigned long long)g_dat_res[0],
                         (unsigned long long)g_dat_res[1],
                         (unsigned long long)g_dat_res[2]);
                    {
                        int dsi;
                        for (dsi = 0; dsi < 8; dsi++) {
                            const volatile u64 *S = g_dat + (u64)dsi * 12;
                            const volatile u64 *R = g_dat_res + (u64)dsi * 3;
                            if (!S[0] && !S[1] && !S[4]) continue;
                            LOGF("regi: AFSTAT datslot[%d] am=%llx "
                                 "ulen=%llx buf=%llx iosb=%llx "
                                 "fa=%llx sh|disp=%llx opt=%llx "
                                 "origf=%llx st=%llx iosb_st=%llx h=%llx",
                                 dsi,
                                 (unsigned long long)S[1],
                                 (unsigned long long)S[5],
                                 (unsigned long long)S[6],
                                 (unsigned long long)S[7],
                                 (unsigned long long)S[9],
                                 (unsigned long long)S[10],
                                 (unsigned long long)S[11],
                                 (unsigned long long)R[0],
                                 (unsigned long long)R[1],
                                 (unsigned long long)R[2]);
                        }
                    }
                    /* run 349/350: live chain-state snapshot at the failed
                     * dat-open.  glog exit jmp bytes (pg+0x450, stub moved
                     * to 0x400), guard .dispatch (pg+0x4b1), dispatch-stub
                     * head (pg+0xa00), TDT_ORIG, dyni armed/hits flags and
                     * the shared totals/seq — plain memory reads. */
                    {
                        u8 gexit[6], gdisp[6], dstub[9];
                        u64 torig2 = 0, pgx = (u64)(uintptr_t)g_engine_page;
                        if (!pgx) goto no_chain_dump;
                        __builtin_memcpy(gexit, (const void *)
                                         (uintptr_t)(pgx + 0x450), 6);
                        __builtin_memcpy(gdisp, (const void *)
                                         (uintptr_t)(pgx + 0x4b1), 6);
                        __builtin_memcpy(dstub, (const void *)
                                         (uintptr_t)(pgx + 0xa00), 9);
                        torig2 = *(volatile u64 *)(pgx + TDT_ORIG);
                        LOGF("regi: AFSTAT chain gexit=%02x%02x%02x%02x "
                             "gdisp=%02x%02x%02x%02x dstub="
                             "%02x%02x%02x%02x%02x%02x%02x%02x%02x "
                             "torig=%llx",
                             gexit[0], gexit[1], gexit[2], gexit[3],
                             gdisp[0], gdisp[1], gdisp[2], gdisp[3],
                             dstub[0], dstub[1], dstub[2], dstub[3],
                             dstub[4], dstub[5], dstub[6], dstub[7],
                             dstub[8], (unsigned long long)torig2);
                        /* run 389: the dat-open dispatch faults FETCH
                         * rip=e0000a00 every time (DERAILHEAL fabricates
                         * the c000001c AFSTAT sees).  Dump the whole
                         * dispatch chain IN the probe context: the KUSD
                         * slot the V3 calls through, the V3 head/logger,
                         * the r15-setup block, the guard, the body's
                         * remap2 read, and remap2 row 0x55. */
                        {
                            u64 slotv = *(volatile u64 *)0x7ffe1000ULL;
                            LOGF("regi: AFSTAT slot=%llx",
                                 (unsigned long long)slotv);
                            regi_hex(pgx + 0x000, 0x40, "v3head");
                            regi_hex(pgx + 0x2f0, 0x40, "glog2a");
                            regi_hex(pgx + 0x3c0, 0x40, "r15setup");
                            regi_hex(pgx + 0x440, 0x40, "guard1");
                            regi_hex(pgx + 0x480, 0x40, "guard2");
                            regi_hex(pgx + 0x4a0, 0x40, "guard3");
                            regi_hex(pgx + 0x500, 0x40, "bodyhead");
                            regi_hex(pgx + 0x590, 0x40, "bodyremap");
                            regi_hex(pgx + 0xf0a0, 0x20, "remap2r55");
                            /* run 390: the fault is the V3 tail's encoded
                             * return: r15 at entry = NOT(0xe0000a00) — the
                             * DRM dispatcher's continuation table holds an
                             * un-relocated value for this call site.  Dump
                             * the dispatcher and the call site to locate
                             * the table, plus the V3 decision block. */
                            regi_hex(0x1480d99a0, 0x40, "drmdisp1");
                            regi_hex(0x1480d99e0, 0x40, "drmdisp2");
                            regi_hex(0x1480d9a20, 0x40, "drmdisp3");
                            regi_hex(0x1480af6c0, 0x40, "callsite");
                            regi_hex(pgx + 0x330, 0x40, "decide1");
                            regi_hex(pgx + 0x370, 0x40, "decide2");
                            regi_hex(pgx + 0x3b0, 0x40, "decide3");
                            /* run 391: the dispatcher calls the engine at
                             * 0x1480B1724 with rcx=<key>, r10=<anchor>;
                             * the engine reads a table at ~0x14AF6FE0
                             * (mov r10,[tbl]; shr 48; or magic; cmp) and
                             * encodes the continuation into r15.  Dump
                             * both. */
                            regi_hex(0x1480b1724, 0x40, "engine1");
                            regi_hex(0x1480b1764, 0x40, "engine2");
                            regi_hex(0x1480b17a4, 0x40, "engine3");
                            regi_hex(0x14af6f80, 0x40, "tbl1");
                            regi_hex(0x14af6fc0, 0x40, "tbl2");
                            regi_hex(0x14af7000, 0x40, "tbl3");
                            regi_hex(0x14af7040, 0x40, "tbl4");
                            {
                                u64 r15sv = *(volatile u64 *)
                                            (pgx + 0x370);
                                u64 r15sv2 = *(volatile u64 *)(pgx + 0x3a0);
                                LOGF("regi: AFSTAT r15entry=%llx "
                                     "r15save=%llx",
                                     (unsigned long long)r15sv,
                                     (unsigned long long)r15sv2);
                            }
                            /* run 392: the dat-open's encoded continuation
                             * decodes to 0xE0000A00 (un-relocated home-base
                             * value).  One-shot scan of the dispatcher body
                             * for (a) the encoded imm 0xFFFFFFFF1FFFF5FF,
                             * (b) the gate pointer 0x70000000, (c) 'ff 25'
                             * indirect jmp sites — from those we compute
                             * the real continuation and patch the imm. */
                            {
                                static int scanned;
                                if (!scanned) {
                                    scanned = 1;
                                    const u8 *p = (const u8 *)
                                                  0x1480d9900ULL;
                                    size_t n = 0xB00, k;
                                    for (k = 0; k + 8 <= n; k++) {
                                        u64 q;
                                        __builtin_memcpy(&q, p + k, 8);
                                        if (q == 0xFFFFFFFF1FFFF5FFULL)
                                            LOGF("regi: DISPATCHER SCAN "
                                                 "enc-cont imm at "
                                                 "%llx (+%lx)",
                                                 (unsigned long long)
                                                 (0x1480d9900ULL + k),
                                                 (unsigned long)k);
                                        if (q == 0x70000000ULL)
                                            LOGF("regi: DISPATCHER SCAN "
                                                 "gate ptr at %llx (+%lx)",
                                                 (unsigned long long)
                                                 (0x1480d9900ULL + k),
                                                 (unsigned long)k);
                                    }
                                    for (k = 0; k + 6 <= n; k++)
                                        if (p[k] == 0xff && p[k + 1] == 0x25)
                                            LOGF("regi: DISPATCHER SCAN "
                                                 "ff25 at %llx (+%lx) "
                                                 "disp=%02x%02x%02x%02x",
                                                 (unsigned long long)
                                                 (0x1480d9900ULL + k),
                                                 (unsigned long)k,
                                                 p[k + 2], p[k + 3],
                                                 p[k + 4], p[k + 5]);
                                }
                            }
                        }
                        if (g_dyni_sh) {
                            /* totals are indexed by p->idx (arm order:
                             * 1=PG 2=P2 3=P0 4=P5 5=P3 6=P4h 7=P4d
                             * 8=P1 in the standard beat order) */
                            LOGF("regi: AFSTAT dyntot t1=%llu t2=%llu "
                                 "t3=%llu t4=%llu t5=%llu t6=%llu "
                                 "t7=%llu t8=%llu "
                                 "seq=%u pgarmed=%d p0armed=%d "
                                 "pghits=%d p0hits=%d",
                                 (unsigned long long)g_dyni_sh->totals[1],
                                 (unsigned long long)g_dyni_sh->totals[2],
                                 (unsigned long long)g_dyni_sh->totals[3],
                                 (unsigned long long)g_dyni_sh->totals[4],
                                 (unsigned long long)g_dyni_sh->totals[5],
                                 (unsigned long long)g_dyni_sh->totals[6],
                                 (unsigned long long)g_dyni_sh->totals[7],
                                 (unsigned long long)g_dyni_sh->totals[8],
                                 g_dyni_sh->seq,
                                 dyni_pg.armed, dyni_p0.armed,
                                 dyni_pg.hits, dyni_p0.hits);
                        }
                        LOGF("regi: AFSTAT gcnt=%llu hcnt=%llu",
                             *(volatile unsigned long *)(pgx + 0x6e8),
                             *(volatile unsigned long *)(pgx + 0x6f0));
                        /* run 353: full chain dump — V3 stub, old/new glog
                         * areas, remap[0x55] in both tables, KUSD page */
                        {
                            const volatile u8 *P = (const volatile u8 *)pgx;
                            char hx[3 * 16 + 1];
                            int di, k;
                            u32 w1 = *(const volatile u16 *)(P + 0xd000 +
                                                             0x55 * 2);
                            u32 w2 = *(const volatile u16 *)(P + 0xf000 +
                                                             0x55 * 2);
                            LOGF("regi: AFSTAT remap55=%03x remap2_55=%03x",
                                 w1, w2);
                            {
                                u32 dc = *(const volatile u32 *)(P +
                                     0x1000 + 0x55 * 4);
                                u32 df = *(const volatile u32 *)(P +
                                     0x3000 + 0x55 * 4);
                                u32 lastssn = *(const volatile u32 *)(P +
                                     TDT_LASTSSN);
                                u32 okc = *(const volatile u32 *)(P +
                                     TDT_OKCNT);
                                u32 failc = *(const volatile u32 *)(P +
                                     TDT_FAILCNT);
                                u32 fwdc = *(const volatile u32 *)(P +
                                     TDT_FWDCNT);
                                u32 badc = *(const volatile u32 *)(P +
                                     TDT_BADSSNCNT);
                                LOGF("regi: AFSTAT dthk diag55=%u "
                                     "fail55=%u lastssn=%x ok=%u "
                                     "fail=%u fwd=%u badssn=%u",
                                     dc, df, lastssn, okc, failc,
                                     fwdc, badc);
                            }
                            /* run 356: dispatch-logger state.  dlseq counts
                             * EVERY TDT_CODE entry (the logger runs before
                             * the SHIFT/PASS split), so dlseq > boot value
                             * proves the dat-open reached the dthunk; the
                             * ring tail names its caller + ssn. */
                            {
                                u64 dls = *(const volatile u64 *)(P +
                                     TDT_DLSEQ);
                                LOGF("regi: AFSTAT dlseq=%llu",
                                     (unsigned long long)dls);
                                for (int ri = 0; ri < 8; ri++) {
                                    const volatile u64 *rp =
                                        (const volatile u64 *)(P +
                                        TDT_DLRING + ri * 32);
                                    if (!rp[0]) continue;
                                    LOGF("regi: AFSTAT dlring[%d] "
                                         "seq=%llu tret=%llx caller=%llx "
                                         "ssn=%llx",
                                         ri, (unsigned long long)rp[0],
                                         (unsigned long long)rp[1],
                                         (unsigned long long)rp[2],
                                         (unsigned long long)rp[3]);
                                }
                                if (g_dyni_sh) {
                                    int shn = 0, si2;
                                    for (si2 = 0; si2 < DYNI_RINGN; si2++) {
                                        volatile struct dyni_rec *dr =
                                            &DYNI_RING_AT(si2);
                                        if (dr->tag == ('S' | ('H' << 8))
                                            && dr->seq)
                                            shn++;
                                    }
                                    LOGF("regi: AFSTAT shrecs=%d "
                                         "dyniseq=%u", shn,
                                         g_dyni_sh->seq);
                                }
                            }
                            for (di = 0; di < 4; di++) {
                                const volatile u8 *base =
                                    P + (di == 0 ? 0x00 :
                                         di == 1 ? 0x230 :
                                         di == 2 ? 0x3f0 : 0x440);
                                for (k = 0; k < 16; k++)
                                    sprintf(hx + 3 * k, "%02x ",
                                            base[k < 0 ? 0 : k]);
                                hx[3 * 16] = 0;
                                LOGF("regi: AFSTAT pg%03x %s",
                                     (unsigned)(base - P), hx);
                            }
                            {
                                const volatile u8 *K =
                                    (const volatile u8 *)0x7ffe1000ULL;
                                for (k = 0; k < 16; k++)
                                    sprintf(hx + 3 * k, "%02x ", K[k]);
                                hx[3 * 16] = 0;
                                LOGF("regi: AFSTAT kusb %s", hx);
                            }
                        }
                    }
                no_chain_dump: ;
                } else if (regi_sites[i].a == 0x1480b1745 ||
                           regi_sites[i].a == 0x1480b178b) {
                    u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 caller = 0;
                    regt_peek(rsp + 0x28, &caller, 8);
                    LOGF("regi: %s key=%llx rax=%llx caller=%llx",
                         regi_sites[i].nm, (unsigned long long)rbx,
                         (unsigned long long)rax,
                         (unsigned long long)caller);
                } else if (regi_sites[i].a == 0x1480ae100) {
                    char nb[25];
                    nb[0] = 0;
                    if (regt_peek(rdx, nb, 24)) {
                        nb[24] = 0;
                        for (int k = 0; k < 24; k++)
                            if (nb[k] && (nb[k] < 0x20 || nb[k] >= 0x7f))
                                nb[k] = '?';
                    }
                    LOGF("regi: BLP1 idx=%llu name='%.24s' r12=%llx",
                         (unsigned long long)rsi, nb,
                         (unsigned long long)r8);
                } else if (regi_sites[i].a == 0x1480ae171) {
                    LOGF("regi: BHS hash=%llx", (unsigned long long)rax);
                    regi_strobj(rbp - 0x70, "BHS-decoded");
                } else if (regi_sites[i].a == 0x1480ae347) {
                    LOGF("regi: BCC iters=%llx", (unsigned long long)rsi);
                } else if (regi_sites[i].a == 0x1480d9a05) {
                    u64 oa[4], f[2], io[2];
                    char u[0x61];
                    oa[0] = oa[1] = oa[2] = oa[3] = 0;
                    if (r8 > 0x10000)
                        regt_peek(r8, oa, sizeof(oa));
                    f[0] = f[1] = 0;
                    if (oa[2] > 0x10000)
                        regt_peek(oa[2], f, sizeof(f));
                    u[0] = 0;
                    if (f[1] > 0x10000 && f[1] < 0x800000000000ULL)
                        regi_wstr(f[1], u, sizeof(u));
                    io[0] = io[1] = 0;
                    if (r9 > 0x10000)
                        regt_peek(r9, io, sizeof(io));
                    LOGF("regi: STG2 carried_rax=%llx OA len=%x attr=%x "
                         "objname=%llx unistr {L=%x ML=%x buf=%llx} "
                         "'%s' iosb_pre=%llx/%llx",
                         (unsigned long long)rax,
                         (unsigned)oa[0], (unsigned)oa[3], oa[2],
                         (unsigned)(f[0] & 0xffffffff),
                         (unsigned)(f[0] >> 32),
                         (unsigned long long)f[1], u,
                         (unsigned long long)io[0],
                         (unsigned long long)io[1]);
                } else if (regi_sites[i].a == 0x1480af67b) {
                    u64 nm = 0, f[2];
                    char s[0x61], us[0x61];
                    regt_peek(rbp - 0x71, &nm, 8);
                    s[0] = 0;
                    if (nm > 0x10000)
                        regi_wstr(nm, s, sizeof(s));
                    f[0] = f[1] = 0;
                    regt_peek(rbp - 0x61, f, sizeof(f));
                    us[0] = 0;
                    if (f[1] > 0x10000 && f[1] < 0x800000000000ULL)
                        regi_wstr(f[1], us, sizeof(us));
                    LOGF("regi: DPN al=%llx name='%s' unistr "
                         "{L=%x ML=%x buf=%llx} '%s'",
                         (unsigned long long)(rax & 0xff), s,
                         (unsigned)(f[0] & 0xffffffff),
                         (unsigned)(f[0] >> 32),
                         (unsigned long long)f[1], us);
                } else if (regi_sites[i].a == 0x1480af6f3) {
                    u64 oa[4], f[2], io[2];
                    char us[0x61];
                    /* run 314: arm the dispatch-gap probes NOW — the
                     * very next thing this thread does is enter the
                     * V3/dispatcher chain for the dat-open.  The wine-
                     * text probes must NOT hold through the init (runs
                     * 319/320 stalled), so they arm only here. */
                    dyni_arm();
                    dyni_arm_disp();
                    /* run 351: byte-truth at the chain right before the
                     * dat-open dispatch — cc presence at pg+0xa00 and the
                     * dyni_pg bookkeeping, plus the guard's .dispatch. */
                    {
                        u64 pgx = (u64)(uintptr_t)g_engine_page;
                        if (pgx) {
                            u8 b0 = *(volatile u8 *)(pgx + 0xa00);
                            u8 b1 = *(volatile u8 *)(pgx + 0x4b1);
                            u8 b2 = *(volatile u8 *)(pgx + 0x450);
                            LOGF("regi: PRETK chainbyte a00=%02x "
                                 "b4b1=%02x b450=%02x pgarmed=%d "
                                 "pghits=%d pgidx=%u "
                                 "gcnt=%llu hcnt=%llu",
                                 b0, b1, b2, dyni_pg.armed,
                                 dyni_pg.hits, dyni_pg.idx,
                                 *(volatile unsigned long *)(pgx + 0x6e8),
                                 *(volatile unsigned long *)(pgx + 0x6f0));
                        }
                    }
                    oa[0] = oa[1] = oa[2] = oa[3] = 0;
                    regt_peek(rbp - 0x51, oa, sizeof(oa));
                    f[0] = f[1] = 0;
                    if (oa[2] > 0x10000)
                        regt_peek(oa[2], f, sizeof(f));
                    us[0] = 0;
                    if (f[1] > 0x10000 && f[1] < 0x800000000000ULL)
                        regi_wstr(f[1], us, sizeof(us));
                    io[0] = io[1] = 0;
                    regt_peek(rbp - 0x21, io, sizeof(io));
                    LOGF("regi: PRETK OA len=%x root=%llx objname=%llx "
                         "attr=%x unistr {L=%x ML=%x buf=%llx} '%s' "
                         "iosb_pre=%llx/%llx",
                         (unsigned)oa[0], oa[1], oa[2],
                         (unsigned)oa[3],
                         (unsigned)(f[0] & 0xffffffff),
                         (unsigned)(f[0] >> 32),
                         (unsigned long long)f[1], us,
                         (unsigned long long)io[0],
                         (unsigned long long)io[1]);
                }
            }
        }
        regi_hits[i]++;
        /* TLK/TLR re-arm: the lookup runs once per service; a single
         * sample would show only the first (seed) key.  Re-arm in
         * place (the CC write races at worst one sample) up to 8. */
        if (regi_hits[i] < 16 &&
            (regi_sites[i].a == 0x1480b1745 ||
             regi_sites[i].a == 0x1480b178b)) {
            regi_write(site, 0xcc);
            regi_armed[i] = 1;
        }
        return 1;                /* consumed: skip the other trap paths */
    }
    return 0;
}

static void regi_arm(void)
{
    static int env_ok = -1;
    static int fix_ok = -1;
    static int done;
    if (env_ok < 0)
        env_ok = getenv("D2_REGINT3") != NULL;
    if (fix_ok < 0)
        fix_ok = getenv("D2_NODQFIX") == NULL;
    if ((!env_ok && !fix_ok) || done)
        return;
    /* Only patch text that carries the final bytes (the init decrypts
     * its pages; patching mid-decrypt corrupts).  One-shot: arm once,
     * never re-arm — run 257 proved a persistent cc is tolerated (the
     * storm proceeded normally), while the hit-time mprotect churn was
     * not (run 258 wedge).  If a phase re-map wipes a cc before its
     * site fires, the run simply yields no data. */
    {
        static const struct { u64 a; u8 b[7]; int n; } sigs[] = {
            { 0x147ebdade, { 0x44, 0x88, 0x2d, 0x63, 0x49, 0x45, 0x03 }, 7 },
            { 0x147ebe043, { 0x84, 0xc0 }, 2 },
            { 0x147ebf545, { 0x4c, 0x39, 0x2b }, 3 },
            { 0x147ebf558, { 0xe8, 0xa3, 0x08, 0x00, 0x00 }, 5 },
            { 0x1480b04f4, { 0x33, 0xc0 }, 2 },
            { 0x147ebdd2f, { 0x49, 0x03, 0xde }, 3 },
            { 0x1480b1f3e, { 0xb0, 0x2e }, 2 },
            { 0x1480b1f9e, { 0xb0, 0x64 }, 2 },
            { 0x1480b2016, { 0x74, 0x0a }, 2 },
            { 0x1480af6ff, { 0x8b, 0xd8 }, 2 },
            { 0x1480b1745, { 0x48, 0x8b, 0x08 }, 3 },
            { 0x1480b178b, { 0x48, 0x83, 0xc4, 0x20 }, 4 },
            { 0x1480ae100, { 0x8b, 0x14, 0xb7 }, 3 },
            { 0x1480ae171, { 0x48, 0x8b, 0x44, 0x24, 0x78 }, 5 },
            { 0x1480ae347, { 0xe8, 0x04, 0xe9, 0x31, 0xfc }, 5 },
            { 0x1480d9a05, { 0xe8, 0x01, 0x00, 0x00, 0x00 }, 5 },
            /* GATEJ dropped (run 295): the summary's 0x1480d9a4d was a
             * bad decode — the real gate jmps are at 0x1480d99e8 /
             * 0x1480d9abe (ff 25 rel32 -> [0x14ae76fe0]); the wrong
             * sig never matched and the all-or-nothing gate kept the
             * WHOLE probe set off for the whole run. */
        };
        u8 cur[7];
        for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
            if (!regt_peek(sigs[i].a, cur, sigs[i].n) ||
                memcmp(cur, sigs[i].b, sigs[i].n))
                return;            /* text not final yet (or moved) */
        }
    }
    int all = 1, any = 0;
    for (size_t i = 0; i < REGI_NS; i++) {
        u64 sa = regi_sites[i].a;
        /* the run-282 wedge fix sites (DQFAIL/MARCH) are default-on;
         * the observability probes stay behind D2_REGINT3 */
        if (!env_ok && sa != 0x1480b04f4 && sa != 0x147ebdd2f)
            continue;
        any = 1;
        u8 chk = 0;
        if (!regt_peek(sa, &chk, 1)) {
            all = 0;
            continue;
        }
        if (chk == 0xcc)
            continue;
        regi_orig[i] = chk;
        regi_write(sa, 0xcc);
        chk = 0;
        regt_peek(sa, &chk, 1);
        if (chk != 0xcc) {
            LOGF("regi: patch verify fail %s @%llx (%02x)",
                 regi_sites[i].nm, (unsigned long long)regi_sites[i].a,
                 chk);
            all = 0;
            continue;
        }
        regi_armed[i] = 1;
        regi_on = 1;   /* route SIGTRAPs: armed sites must be consumed */
        LOGF("regi: armed %s @%llx orig=%02x", regi_sites[i].nm,
             (unsigned long long)regi_sites[i].a, chk);
    }
    if (all && any) {
        done = 1;
        LOGF("regi: all sites armed one-shot");
    }
}

static void regt_globals(const char *tag)
{
    int fd = regt_fd();
    u64 f0 = 0, f8 = 0, b0 = 0, b8 = 0, c0 = 0, dat = 0, s60 = 0;
    u8 stbyte = 0xff;
    u64 o60 = 0, o68 = 0, o70 = 0;
    regt_peek(0x14b3128f0, &f0, 8);
    regt_peek(0x14b3128f8, &f8, 8);
    regt_peek(0x14b3128b0, &b0, 8);
    regt_peek(0x14b3128b8, &b8, 8);
    regt_peek(0x14b3128c0, &c0, 8);
    regt_peek(0x14b312440, &dat, 8);
    regt_peek(0x14b312860, &s60, 8);
    if (s60) regt_peek(s60, &stbyte, 1);
    regt_peek(0x14b312960, &o60, 8);
    regt_peek(0x14b312968, &o68, 8);
    regt_peek(0x14b312970, &o70, 8);
    dprintf(fd, "[%d] regt: G %s desc=%llx/%llx map8b0=%llx opmap8b8=%llx "
                "set8c0=%llx dat12440=%llx state860=%llx(%02x) "
                "o12960=%llx/%llx/%llx\n",
            (int)getpid(), tag,
            (unsigned long long)f0, (unsigned long long)f8,
            (unsigned long long)b0, (unsigned long long)b8,
            (unsigned long long)c0, (unsigned long long)dat,
            (unsigned long long)s60, stbyte,
            (unsigned long long)o60, (unsigned long long)o68,
            (unsigned long long)o70);
}

static void regt_dump_ws(u64 p, const char *tag)
{
    int fd = regt_fd();
    u16 buf[40];
    char out[81];
    size_t i, n = 0;
    if (!p || !regt_peek(p, buf, sizeof(buf))) {
        dprintf(fd, "[%d] regt: WS %s @%llx unreadable\n",
                (int)getpid(), tag, (unsigned long long)p);
        return;
    }
    for (i = 0; i < 39; i++) {
        if (buf[i] == 0) break;
        out[n++] = (buf[i] >= 0x20 && buf[i] < 0x7f) ? (char)buf[i] : '?';
    }
    out[n] = 0;
    dprintf(fd, "[%d] regt: WS %s @%llx len~%zu '%s'\n",
            (int)getpid(), tag, (unsigned long long)p, n, out);
}

static void regt_hex(u64 addr, size_t len, const char *tag)
{
    int fd = regt_fd();
    u8 buf[0x140];
    if (len > sizeof(buf)) len = sizeof(buf);
    if (!addr || !regt_peek(addr, buf, len)) {
        dprintf(fd, "[%d] regt: HEX %s @%llx unreadable\n",
                (int)getpid(), tag, (unsigned long long)addr);
        return;
    }
    dprintf(fd, "[%d] regt: HEX %s @%llx ", (int)getpid(), tag,
            (unsigned long long)addr);
    for (size_t i = 0; i < len; i++)
        dprintf(fd, "%02x", buf[i]);
    dprintf(fd, "\n");
}

/* ---- SSNFIX: seed the DRM's SSN-cookie tree miss path (run 295) ----
 * The lookup's miss path at 0x1480b177f becomes `jmp [pg+TDT_SSNSLOT]`;
 * the stub consults the key table below.  Thunk movabs keys extracted
 * live (run 294): the imm64 sits at thunk+0x1b.  Wine SSNs measured
 * from the PE ntdll stubs; all three equal the Win10 1903+ SSNs, so
 * the values are right for both worlds. */
/* Run 306: the COMPLETE {cookie -> wine SSN} map, extracted live from
 * the DRM's own arena descriptor table (stride 0x40 at 0x7fffffae8940,
 * {cookie, ssn, 0, flags 8075..0008/0004, ptrs..., end}; the flags
 * variants 00080004/7e/00000004 = regular/chunk-header/chunk-tail, the
 * 9d cells are ASCII strings and were excluded).  Cross-checked: all 5
 * tree nodes whose SSN >= 6 match; NtCreateFile 0xb8afdc9c5b9995c3 ->
 * 0x55 matches the working run-295 seed; the storm cookie
 * 0x8f674e5e100427a7 -> 0x18 (NtAllocateVirtualMemory).  The 3 tree
 * nodes below 0x06 (SSNs 1/2/5) come from the ABI seed path and are
 * already in the tree, so they never miss.
 *
 * Dispatch policy is NOT set here: the tail gate still indexes REMAP2
 * with the returned SSN, so under D2_NOIDENT2 only env-seeded SSNs
 * dispatch and everything else denies — the run-295 poison gate stays
 * in charge.  The two desc-query cookies (0x8d9ef0a888b359aa -> 0x3f,
 * 0x780b02e0e62d3bff -> 0x19) are therefore safe to seed HERE but must
 * stay OUT of any future identity-REMAP2 run (a seeded query that
 * succeeds feeds the arena-base computation garbage — the run-295 kill
 * sweep). */
static const struct { u64 key; u32 ssn; const char *nm; } ssn_seed[] = {
    { 0x77f1faf8cca1a131ULL, 0x006 },
    { 0x3226efc4dc1216fbULL, 0x007 },
    { 0xb6a7ca3e43c7d937ULL, 0x008 },
    { 0x47678cfe92416fceULL, 0x009 },
    { 0xde7a1e6f0dbd0efdULL, 0x00a },
    { 0x860aa95a4a972b41ULL, 0x00b },
    { 0xa144e1d399ec0aebULL, 0x00c },
    { 0xb25c57ceba8c93e0ULL, 0x00d },
    { 0x7ea19fd98d1b4822ULL, 0x00e },
    { 0xf3e8ad6acee051a8ULL, 0x00f },
    { 0x981f7978a8a978c9ULL, 0x010 },
    { 0x09c9cfe4c649eb07ULL, 0x011 },
    { 0xba605450db48d8b1ULL, 0x012 },
    { 0x80d337222c98e73aULL, 0x013 },
    { 0x37e20c9bd78dd2b8ULL, 0x014 },
    { 0x9fe37344574527dcULL, 0x015 },
    { 0x4a5523ff5bc843d4ULL, 0x016 },
    { 0xccb29a917059c1c4ULL, 0x017 },
    { 0x8f674e5e100427a7ULL, 0x018 },
    { 0x780b02e0e62d3bffULL, 0x019 },
    { 0x8b2deb7367ee4b2aULL, 0x01a },
    { 0xd14160ec8d67a399ULL, 0x01b },
    { 0xd06be29c7a486897ULL, 0x01c },
    { 0xf28ebc40efd1979bULL, 0x01d },
    { 0x2bb60d6b748fc57aULL, 0x01e },
    { 0x52ceb676a9b28461ULL, 0x01f },
    { 0xe020347c5043f0f9ULL, 0x020 },
    { 0xa875ed1e6ed8971bULL, 0x021 },
    { 0xd28ccd49784f4959ULL, 0x022 },
    { 0x4727998371839f29ULL, 0x023 },
    { 0x08da7b9d45545f0fULL, 0x024 },
    { 0x413d1b92db5616e1ULL, 0x025 },
    { 0x2dbac35e43b438feULL, 0x026 },
    { 0x4ab62395d8591363ULL, 0x027 },
    { 0x59983af101dc6bb7ULL, 0x028 },
    { 0x1fbe83647ad47428ULL, 0x029 },
    { 0x8096cc06bb12e185ULL, 0x02a },
    { 0x2ba5399b30877dbfULL, 0x02b },
    { 0x6ac72fccc62393b0ULL, 0x02c },
    { 0xc1307c5d8e71e7d2ULL, 0x02d },
    { 0xc9d2574b9dfc8868ULL, 0x02e },
    { 0xab8977a597f8324bULL, 0x02f },
    { 0x0827057ff684ff61ULL, 0x030 },
    { 0xb5bec1000fd7cce0ULL, 0x031 },
    { 0xbeeaf24a75ae863fULL, 0x032 },
    { 0x212e501bd8798b9bULL, 0x033 },
    { 0x85250066ab464adaULL, 0x034 },
    { 0x285c021aa1e62711ULL, 0x035 },
    { 0xdc92015fb44d53f2ULL, 0x036 },
    { 0xa4f7a6d63ca0d35aULL, 0x037 },
    { 0x47338ea24dc6f605ULL, 0x038 },
    { 0xe482175cdce02454ULL, 0x039 },
    { 0x1ecb089189560b04ULL, 0x03a },
    { 0x16d6773eed777056ULL, 0x03b },
    { 0x25a055eab8067359ULL, 0x03c },
    { 0xa71d30767542554dULL, 0x03d },
    { 0xa92082ce0dc06214ULL, 0x03e },
    { 0x8d9ef0a888b359aaULL, 0x03f },
    { 0x144b87c73ec28313ULL, 0x040 },
    { 0x24a6aed18de4e785ULL, 0x041 },
    { 0x578469634d0e8bcbULL, 0x042 },
    { 0xea7d07e4bae3f1ccULL, 0x043 },
    { 0x978ed42f36b799b6ULL, 0x044 },
    { 0xab1475252e85712cULL, 0x045 },
    { 0x49a1bd1d59ad2258ULL, 0x046 },
    { 0xffd71ce674d31258ULL, 0x047 },
    { 0xd6c72952e805eeeaULL, 0x048 },
    { 0xa57df2024aa848feULL, 0x049 },
    { 0x340c243e405a0986ULL, 0x04a },
    { 0x2e4797e20554ff0bULL, 0x04b },
    { 0xd34d3303393eb0c5ULL, 0x04c },
    { 0xfb3b69f36f527cc8ULL, 0x04d },
    { 0x661a1c3b913dc212ULL, 0x04e },
    { 0x9c0f868581046aabULL, 0x04f },
    { 0xdf89bc4fc698f036ULL, 0x050 },
    { 0xf6871ed358d1448aULL, 0x051 },
    { 0x840b27a86cb484d4ULL, 0x052 },
    { 0x41d40e17b0fa5253ULL, 0x053 },
    { 0xe2cef9907d279056ULL, 0x054 },
    { 0xb8afdc9c5b9995c3ULL, 0x055 },
    { 0x9babee50d323a167ULL, 0x056 },
    { 0xb987c95931ccc807ULL, 0x057 },
    { 0xe10390323087f488ULL, 0x058 },
    { 0xa07e9a820378ab26ULL, 0x059 },
    { 0xf1ea7f419f9e5aa7ULL, 0x05a },
    { 0xfad1dbfe2806ff03ULL, 0x05b },
    { 0x6c2ae65681666c35ULL, 0x05c },
    { 0x646ab4fc04b11bbaULL, 0x05d },
    { 0xc27485a34081d80fULL, 0x05e },
    { 0x778a48769b88ab46ULL, 0x05f },
    { 0xf3d8ff0b74478475ULL, 0x060 },
    { 0xa717647c4ee601b5ULL, 0x061 },
    { 0x40599307b321f256ULL, 0x062 },
    { 0xefdfe7240bceb051ULL, 0x063 },
    { 0xfee434d83392228aULL, 0x064 },
    { 0x3e4062a5001279e0ULL, 0x065 },
    { 0xe4d2c730e81d95d3ULL, 0x066 },
    { 0x0646b84de8e02080ULL, 0x067 },
    { 0xccf7341474b4620cULL, 0x068 },
    { 0x03c194bb9cc4841bULL, 0x069 },
    { 0xd11a32c69e30db9eULL, 0x06a },
    { 0x5a9b8b3fc23e5669ULL, 0x06b },
    { 0x01fe499520810b63ULL, 0x06c },
    { 0x5302b875e5af707dULL, 0x06d },
    { 0x47788bfad6a9ba2aULL, 0x06e },
    { 0x00d2a3bf63f6b086ULL, 0x06f },
    { 0xc86aa73ae32ccc8bULL, 0x070 },
    { 0x1b35ff4d21ee9933ULL, 0x071 },
    { 0x2aeac0deb2188e38ULL, 0x072 },
    { 0xdb9ea1dfd3cebc6bULL, 0x073 },
    { 0x8eddf7d1dab002c1ULL, 0x074 },
    { 0xd4d561463ac2007aULL, 0x075 },
    { 0x29b24a62aa1e5ff9ULL, 0x076 },
    { 0x0ae9cead569c5b61ULL, 0x077 },
    { 0x0fd849b458be7723ULL, 0x078 },
    { 0x9b739cee335a5635ULL, 0x079 },
    { 0x81f5734e342c15b8ULL, 0x07a },
    { 0xc033a0b04cae4b33ULL, 0x07b },
    { 0xfa043112714f338dULL, 0x07c },
    { 0x3cf628d3bd5c05aeULL, 0x07d },
    { 0x63275b8383ea7f34ULL, 0x07e },
    { 0xdc64a7ed3d641617ULL, 0x07f },
    { 0x0d95f6fad1cabab1ULL, 0x080 },
    { 0x7d21d3b961016408ULL, 0x081 },
    { 0x3bb1f636b2b76a68ULL, 0x082 },
    { 0x4a4917fdbbdbb1e2ULL, 0x083 },
    { 0xb7373247a7b03d11ULL, 0x084 },
    { 0xa7829e3d7570c21bULL, 0x085 },
    { 0x36b9ec68fc314630ULL, 0x086 },
    { 0xf4b8a8d2c3b8393fULL, 0x087 },
    { 0x6992a10b7edcf961ULL, 0x088 },
    { 0x8191dd8b07d7ec76ULL, 0x089 },
    { 0x6d9964d658eae989ULL, 0x08a },
    { 0x106d0babfce4b1cfULL, 0x08b },
    { 0x8f31a2d0bdf5e28eULL, 0x08c },
    { 0x6b5457dc303ea7ebULL, 0x08d },
    { 0xee164d8452d11c76ULL, 0x08e },
    { 0xffa4c5e485679e4cULL, 0x08f },
    { 0xc9f2f6f11f0f1d8eULL, 0x090 },
    { 0x94ce4035b384cfcdULL, 0x091 },
    { 0xa1d34f306d687e4eULL, 0x092 },
    { 0x68dd6aa29c3157e1ULL, 0x093 },
    { 0x52ed6bc0d066b09fULL, 0x094 },
    { 0xf8d5c156d7c236d4ULL, 0x095 },
    { 0x0bb9724f78399a5aULL, 0x096 },
    { 0xc38eaed7797a6868ULL, 0x097 },
    { 0xd368d56558fc9b2bULL, 0x098 },
    { 0xe74eaadb0fde9039ULL, 0x099 },
    { 0x9e3b6fd3b8b22847ULL, 0x09a },
    { 0x059950561296ed1cULL, 0x09b },
    { 0x909c193e4c4a386aULL, 0x09c },
    { 0xfc38cb7f0cca53c9ULL, 0x09d },
    { 0x127d5a9ab8178fafULL, 0x09e },
    { 0x5cb3faf6df023473ULL, 0x09f },
    { 0x7b26eb1f1d4b351bULL, 0x0a0 },
    { 0xfe3b93be66028225ULL, 0x0a1 },
    { 0x554f980ed2cdae36ULL, 0x0a2 },
    { 0x3b4324278d7aaa6eULL, 0x0a3 },
    { 0x2b927a6cb93b3a8eULL, 0x0a4 },
    { 0x2ae41a43cda00a9cULL, 0x0a5 },
    { 0x3fb545db4dfc4572ULL, 0x0a6 },
    { 0x90434dcbb2e4608eULL, 0x0a7 },
    { 0x404cd932da6fab0eULL, 0x0a8 },
    { 0x209ed1fae090d27fULL, 0x0a9 },
    { 0x55ca54aca96415f2ULL, 0x0aa },
    { 0x888cbc7d9cbd0df1ULL, 0x0ab },
    { 0x00fd37d407086d62ULL, 0x0ac },
    { 0x7d4d6d6060a74ce7ULL, 0x0ad },
    { 0x9a5cf396e1f55202ULL, 0x0ae },
    { 0x754d78260c9a5920ULL, 0x0af },
    { 0xd58e473afd48f2e7ULL, 0x0b0 },
    { 0xcc96aea57c06b8caULL, 0x0b1 },
    { 0x6f068c511cde71feULL, 0x0b2 },
    { 0xedb2f3369fc593edULL, 0x0b3 },
    { 0x4f1d7412a4c0b5e6ULL, 0x0b4 },
    { 0x40314ab7052b9e62ULL, 0x0b5 },
    { 0xe3406fb3f822c9c6ULL, 0x0b6 },
    { 0x54e4b57d7e10a2e7ULL, 0x0b7 },
    { 0x5fd1c669b10e45f9ULL, 0x0b8 },
    { 0xe9b3a02c74e8f5f8ULL, 0x0b9 },
    { 0x91b6df4a8422e683ULL, 0x0ba },
    { 0x706844025e4b0213ULL, 0x0bb },
    { 0x77af62373ab963abULL, 0x0bc },
    { 0xf5238be7f6a991e9ULL, 0x0bd },
    { 0x632282c2c188128dULL, 0x0be },
    { 0x1d399a33c00e2435ULL, 0x0bf },
    { 0xb0bdea6c41ff1865ULL, 0x0c0 },
    { 0x95bc4ae8f36eabccULL, 0x0c1 },
    { 0xff344c99db6e2cdeULL, 0x0c2 },
    { 0x92dfbfcea42ab70eULL, 0x0c3 },
    { 0x1fde6a7ef7fef227ULL, 0x0c4 },
    { 0x92b9d415c7b6e382ULL, 0x0c5 },
    { 0xe643d012b60e71c4ULL, 0x0c6 },
    { 0x8bf7221eb340ba42ULL, 0x0c7 },
    { 0x92b5eeb12ebf4b68ULL, 0x0c8 },
    { 0x85b253b8e1c1a9edULL, 0x0c9 },
    { 0x5fd6d4da244dec0dULL, 0x0ca },
    { 0x91b8c56bab64a9fcULL, 0x0cb },
    { 0xb54a95b65499f9f1ULL, 0x0cc },
    { 0xd46d67aebeca8871ULL, 0x0cd },
    { 0x371436ff677c72fdULL, 0x0ce },
    { 0xc08c3a8e56cbf95eULL, 0x0cf },
    { 0xe6bfed1ba9e10d8bULL, 0x0d0 },
    { 0xb3f201b38d0da962ULL, 0x0d1 },
    { 0xd88538b8bbcd9d23ULL, 0x0d2 },
    { 0x50ee47c98ae1a2ebULL, 0x0d3 },
    { 0xade4138480d8b3c9ULL, 0x0d4 },
    { 0xcc2cbfafa23468f6ULL, 0x0d5 },
    { 0x44e4d443c93cc3d0ULL, 0x0d6 },
    { 0x868ecc276d565f62ULL, 0x0d7 },
    { 0x2eb05106ccaba866ULL, 0x0d8 },
    { 0x39f7889b8f750820ULL, 0x0d9 },
    { 0xef8c59dbe705e73dULL, 0x0da },
    { 0xb0f23d18b5ce4c47ULL, 0x0db },
    { 0x7a0a0e972e348591ULL, 0x0dc },
    { 0x4b18c1307c1dc553ULL, 0x0dd },
    { 0x93d8e4ff632a1061ULL, 0x0de },
    { 0xc7fca01e7bba625eULL, 0x0df },
    { 0xbb7820fb3acad96bULL, 0x0e0 },
    { 0xeb905e61e86eddb8ULL, 0x0e1 },
    { 0x4d14ade0a89b25a1ULL, 0x0e2 },
    { 0xcb701b3f69c27e44ULL, 0x0e3 },
    { 0xcfce3e1b29360e26ULL, 0x0e4 },
    { 0xa021fbab13883b76ULL, 0x0e5 },
    { 0x91c98983edd5c933ULL, 0x0e6 },
    { 0x43ef73cff75592dfULL, 0x0e7 },
    { 0x264c026373f37681ULL, 0x0e8 },
    { 0xa232b7a3290792cbULL, 0x0e9 },
    { 0x27832c94eec234fdULL, 0x0ea },
    { 0xe48ce06c17277217ULL, 0x0eb },
    { 0x3a64491d2e8ce6a5ULL, 0x0ec },
    { 0x051eb248b8959c06ULL, 0x0ed },
    { 0x7c4305a0b98dd900ULL, 0x0ee },
    { 0x707ee4ef5aefc8a9ULL, 0x0ef },
    { 0x4a50df57d920c6a3ULL, 0x0f0 },
    { 0x889c94128d216f29ULL, 0x0f1 },
    { 0x244838ad0a28b59aULL, 0x0f2 },
    { 0x4b1e4bfc1d63018bULL, 0x0f3 },
    { 0xfe107060ed2e1bb4ULL, 0x0f4 },
    { 0xbda6b0370ec616aeULL, 0x0f5 },
    { 0x0ef2df490814f739ULL, 0x0f6 },
    { 0x35ff1030918357f5ULL, 0x0f7 },
    { 0x931e93391c8768b4ULL, 0x0f8 },
    { 0x3e33221eecdca0fdULL, 0x0f9 },
    { 0x61ec5571e8df8267ULL, 0x0fa },
    { 0xea6065fbd8210593ULL, 0x0fb },
    { 0xac1e2c663ed38e92ULL, 0x0fc },
    { 0x0d059b7da2a36b23ULL, 0x0fd },
    { 0xc8fddb631e2d7e25ULL, 0x0fe },
    { 0xb5066e56ab68cbfbULL, 0x0ff },
    { 0x3fbc535f420e526fULL, 0x100 },
    { 0xf41c5b2fed0252dbULL, 0x101 },
    { 0x84703087374d1535ULL, 0x102 },
};

static void ssnfix_arm(void)
{
    static int env_ok = -1;
    if (env_ok < 0)
        env_ok = getenv("D2_NOSSNFIX") == NULL;
    if (!env_ok || !g_game_image || !g_engine_page)
        return;
    if (!g_ssn_tbl)
        return;                     /* table mmap failed — stay unpatched */
    u8 *pg = (u8 *)(uintptr_t)g_engine_page;

    /* patch site + expected bytes: b177f = movb $1,[rip+rel32] */
    const u64 psite = 0x1480b177f;
    static const u8 psig[7] = { 0xC6, 0x05, 0x47, 0x83, 0x26, 0x03, 0x01 };
    static const u8 mneg[5] = { 0xB8, 0xFF, 0xFF, 0xFF, 0xFF };

    if (!*(volatile u64 *)(pg + TDT_SSNSLOT)) {
        /* derive the miss-flag address from the sig's rel32 (robust to
         * any base shift: psite+7 is the rip-after of the movb) and
         * verify the sig + the following mov $-1 (exit = psite+12) */
        u8 cur[7], nx[5];
        if (!mem_peek(psite, cur, 7) || memcmp(cur, psig, 7) ||
            !mem_peek(psite + 7, nx, 5) || memcmp(nx, mneg, 5))
            return;
        u32 rel = (u32)psig[2] | ((u32)psig[3] << 8) |
                  ((u32)psig[4] << 16) | ((u32)psig[5] << 24);
        u64 flag = psite + 7 + rel;
        u64 exitp = psite + 12;
        u64 tbl = g_ssn_tbl;
        u8 *c = pg + TDT_SSNSTUB;
        int n = 0;
        /* NOTE: the flag address (~5.5GB) exceeds disp32 — the flag
         * must be loaded into a register (movabs rdx) and written
         * indirectly; r10 is left alone (the stage chain uses it). */
        c[n++] = 0x49; c[n++] = 0xBB;              /* movabs r11, tbl */
        for (int i = 0; i < 8; i++) c[n++] = (u8)(tbl >> (8 * i));
        c[n++] = 0x31; c[n++] = 0xD2;              /* xor edx,edx */
        c[n++] = 0x49; c[n++] = 0x39;              /* .loop: cmp %rbx,(%r11,%rdx,1) */
        c[n++] = 0x1C; c[n++] = 0x13;
        c[n++] = 0x75; c[n++] = 0x07;              /* jne .next */
        c[n++] = 0x41; c[n++] = 0x8B;              /* mov 8(%r11,%rdx),%eax */
        c[n++] = 0x44; c[n++] = 0x13; c[n++] = 0x08;
        c[n++] = 0x48; c[n++] = 0xBA;              /* movabs rdx, flag */
        for (int i = 0; i < 8; i++) c[n++] = (u8)(flag >> (8 * i));
        c[n++] = 0xC6; c[n++] = 0x02; c[n++] = 0x00;  /* movb $0,(%rdx) */
        c[n++] = 0xEB; c[n++] = 0x22;              /* jmp .done (72) */
        c[n++] = 0x48; c[n++] = 0x83; c[n++] = 0xC2;  /* .next: add $16,%rdx */
        c[n++] = 0x10;
        c[n++] = 0x81; c[n++] = 0xFA;              /* cmp $0x2000,%edx */
        c[n++] = 0x00; c[n++] = 0x20; c[n++] = 0x00; c[n++] = 0x00;
        c[n++] = 0x0F; c[n++] = 0x82;              /* jb .loop */
        c[n++] = 0xD6; c[n++] = 0xFF; c[n++] = 0xFF; c[n++] = 0xFF;
        c[n++] = 0x48; c[n++] = 0xBA;              /* .miss: movabs rdx, flag */
        for (int i = 0; i < 8; i++) c[n++] = (u8)(flag >> (8 * i));
        c[n++] = 0xC6; c[n++] = 0x02; c[n++] = 0x01;  /* movb $1,(%rdx) */
        c[n++] = 0xB8; c[n++] = 0xFF; c[n++] = 0xFF;  /* mov $-1,%eax */
        c[n++] = 0xFF; c[n++] = 0xFF;
        c[n++] = 0x48; c[n++] = 0xBA;              /* .done: movabs rdx, cnt */
        {
            u64 cnt = (u64)(uintptr_t)pg + TDT_SSNCNT;
            for (int i = 0; i < 8; i++) c[n++] = (u8)(cnt >> (8 * i));
        }
        c[n++] = 0xFF; c[n++] = 0x02;              /* incl (%rdx) */
        c[n++] = 0x49; c[n++] = 0xBB;              /* movabs r11, exit */
        for (int i = 0; i < 8; i++) c[n++] = (u8)(exitp >> (8 * i));
        c[n++] = 0x41; c[n++] = 0x53;              /* push %r11 */
        c[n++] = 0xC3;                             /* ret */
        memset((void *)(uintptr_t)tbl, 0, SSN_TBLN * 16);
        for (size_t i = 0; i < sizeof(ssn_seed) / sizeof(ssn_seed[0]);
             i++) {
            *(u64 *)(tbl + 16 * i) = ssn_seed[i].key;
            *(u32 *)(tbl + 16 * i + 8) = ssn_seed[i].ssn;
        }
        *(volatile u64 *)(pg + TDT_SSNSLOT) =
            (u64)(uintptr_t)pg + TDT_SSNSTUB;
        LOGF("ssnfix: stub %llx len=%d tbl=%llx slot=%llx flag=%llx "
             "exit=%llx seeds=%zu",
             (unsigned long long)(uintptr_t)pg + TDT_SSNSTUB, n,
             (unsigned long long)tbl,
             (unsigned long long)(uintptr_t)pg + TDT_SSNSLOT,
             (unsigned long long)flag, (unsigned long long)exitp,
             sizeof(ssn_seed) / sizeof(ssn_seed[0]));
    }

    /* idempotent patch (re-arms if a page remap restores the original
     * bytes); skip silently while the text is mid-remap */
    u8 cur[7], nx[5];
    if (!mem_peek(psite, cur, 7) || memcmp(cur, psig, 7) ||
        !mem_peek(psite + 7, nx, 5) || memcmp(nx, mneg, 5))
        return;
    u64 tgt = *(volatile u64 *)(pg + TDT_SSNSLOT);
    u8 ins[7] = { 0xFF, 0x24, 0x25, (u8)tgt, (u8)(tgt >> 8),
                  (u8)(tgt >> 16), (u8)(tgt >> 24) };
    if (mem_poke(psite, ins, 7) != 0)
        return;
    u8 vb[7] = { 0 };
    if (mem_peek(psite, vb, 7) && !memcmp(vb, ins, 7))
        LOGF("ssnfix: miss path patched @%llx -> jmp [%llx]",
             (unsigned long long)psite,
             (unsigned long long)(uintptr_t)pg + TDT_SSNSLOT);
}

/* probe lines at known rips while stepping; 1 = logged */
static int regt_probe(ucontext_t *uc, u64 rip)
{
    greg_t *gr = uc->uc_mcontext.gregs;
    int fd = regt_fd();
    switch (rip) {
    case 0x147ebd9e7:
        dprintf(fd, "[%d] regt: P1 apiset-result al=%02x\n",
                (int)getpid(), (unsigned)(gr[REG_RAX] & 0xff));
        return 1;
    case 0x147ebd9fc: {
        u64 s60 = 0;
        u8 stbyte = 0xff;
        regt_peek(0x14b312860, &s60, 8);
        if (s60) regt_peek(s60, &stbyte, 1);
        dprintf(fd, "[%d] regt: P2 state-check byte=%02x (jne->%s)\n",
                (int)getpid(), stbyte, stbyte ? "0x147ebda51" : "win7");
        return 1;
    }
    case 0x147ebe043:
        dprintf(fd, "[%d] regt: P3 lookup2-result al=%02x rcx=%llx\n",
                (int)getpid(), (unsigned)(gr[REG_RAX] & 0xff),
                (unsigned long long)gr[REG_RCX]);
        regt_dump_ws(gr[REG_RCX], "lookup2-name");
        return 1;
    case 0x147ebe0b6:
        dprintf(fd, "[%d] regt: P4 lookup3-result rax=%llx rdx=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RAX],
                (unsigned long long)gr[REG_RDX]);
        regt_dump_ws(gr[REG_RDX], "lookup3-name");
        return 1;
    case 0x147ebe0bf:
        dprintf(fd, "[%d] regt: P5 lookup3-FAILED fallback-path\n",
                (int)getpid());
        return 1;
    case 0x147ebe337:
        dprintf(fd, "[%d] regt: P6 modwalk-out q=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RDI]);
        return 1;
    case 0x147ebe340:
        dprintf(fd, "[%d] regt: P7 modwalk-out d=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RDX]);
        return 1;
    case 0x147ebf4c9: {
        u64 tbl = 0, r8v = 0, r120 = 0, r128 = 0, r130 = 0;
        u8 r138 = 0;
        dprintf(fd, "[%d] regt: P8 REG-BLOCK rsi=%llx rdi=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RSI],
                (unsigned long long)gr[REG_RDI]);
        regt_peek(gr[REG_RBP] + 0x1b0, &tbl, 8);
        regt_peek(gr[REG_RSI] + 0x8, &r8v, 8);
        regt_peek(gr[REG_RSI] + 0x120, &r120, 8);
        regt_peek(gr[REG_RSI] + 0x128, &r128, 8);
        regt_peek(gr[REG_RSI] + 0x130, &r130, 8);
        regt_peek(gr[REG_RSI] + 0x138, &r138, 1);
        dprintf(fd, "[%d] regt: P8 tblbase=%llx rec8=%llx rec120=%llx "
                    "rec128=%llx rec130=%llx rec138=%02x\n",
                (int)getpid(), (unsigned long long)tbl,
                (unsigned long long)r8v, (unsigned long long)r120,
                (unsigned long long)r128, (unsigned long long)r130, r138);
        regt_hex(gr[REG_RSI], 0x140, "record");
        return 1;
    }
    case 0x147ebf545: {
        u64 val = 0;
        regt_peek(gr[REG_RBX], &val, 8);
        dprintf(fd, "[%d] regt: P9 iter rbx=%llx val=%llx left=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RBX],
                (unsigned long long)val,
                (unsigned long long)gr[REG_RDI]);
        return 1;
    }
    case 0x147ebf558: {
        u64 val = 0;
        regt_peek(gr[REG_RDX], &val, 8);
        dprintf(fd, "[%d] regt: P10 INSERT2 set=%llx keyslot=%llx val=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RCX],
                (unsigned long long)gr[REG_RDX],
                (unsigned long long)val);
        return 1;
    }
    case 0x147ebf5f0:
        dprintf(fd, "[%d] regt: P11 iter-done rdi=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RDI]);
        return 1;
    /* run 432: the resource-query chain (PG2).  The scan call at e881
     * decides everything: on failure the ID=0 query is skipped and
     * e9eb jumps STRAIGHT to the function tail 92a — the record loop
     * (and with it the trap registration) never runs. */
    case 0x147ebe881:
        dprintf(fd, "[%d] regt: P12 SCAN-CALL ctx=%llx rdx=%llx "
                    "r8=%llx r9=%llx\n",
                (int)getpid(), (unsigned long long)gr[REG_RCX],
                (unsigned long long)gr[REG_RDX],
                (unsigned long long)gr[REG_R8],
                (unsigned long long)gr[REG_R9]);
        return 1;
    case 0x147ebe888: {
        u64 t10 = 0;
        regt_peek(gr[REG_RCX] + 0x10, &t10, 8);
        dprintf(fd, "[%d] regt: P13 SCAN-RET al=%02x ctx+10=%llx\n",
                (int)getpid(), (unsigned)(gr[REG_RAX] & 0xff),
                (unsigned long long)t10);
        return 1;
    }
    case 0x147ebe8df: {
        u64 o1c0 = 0, o3a8 = 0, o3b8 = 0;
        regt_peek(gr[REG_RBP] + 0x1c0, &o1c0, 8);
        regt_peek(gr[REG_RBP] + 0x3a8, &o3a8, 8);
        regt_peek(gr[REG_RBP] + 0x3b8, &o3b8, 8);
        dprintf(fd, "[%d] regt: P14 Q2-RET al=%02x [1c0]=%llx "
                    "[3a8]=%llx [3b8]=%llx\n",
                (int)getpid(), (unsigned)(gr[REG_RAX] & 0xff),
                (unsigned long long)o1c0, (unsigned long long)o3a8,
                (unsigned long long)o3b8);
        return 1;
    }
    case 0x147ebe97a: {
        u64 o3b0 = 0, o1b8 = 0, o400 = 0;
        regt_peek(gr[REG_RBP] + 0x3b0, &o3b0, 8);
        regt_peek(gr[REG_RBP] + 0x1b8, &o1b8, 8);
        regt_peek(gr[REG_RBP] + 0x400, &o400, 8);
        dprintf(fd, "[%d] regt: P15 Q0-RET al=%02x [3b0]=%llx "
                    "[1b8]=%llx [400]=%llx\n",
                (int)getpid(), (unsigned)(gr[REG_RAX] & 0xff),
                (unsigned long long)o3b0, (unsigned long long)o1b8,
                (unsigned long long)o400);
        return 1;
    }
    case 0x147ebe9f0:
        dprintf(fd, "[%d] regt: P16 Q0-OK r15=%llx [3b0]=cmp-r13\n",
                (int)getpid(), (unsigned long long)gr[REG_R15]);
        return 1;
    case 0x147ebe9eb:
        dprintf(fd, "[%d] regt: P17 DQFAIL-JMP e9eb -> 92a "
                    "(record loop SKIPPED)\n",
                (int)getpid());
        return 1;
    default:
        return 0;
    }
}

static void regt_stop(ucontext_t *uc, const char *why)
{
    greg_t *gr = uc->uc_mcontext.gregs;
    int fd = regt_fd();
    u64 rip = (u64)gr[REG_RIP];
    u64 total = g_regtc_steps;
    u64 start = total > 4096 ? total - 4096 : 0;
    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x100;
    dprintf(fd, "[%d] regt: SEG END why=%s steps=%llu rip=%llx rsp=%llx\n",
            (int)getpid(), why, (unsigned long long)total,
            (unsigned long long)rip, (unsigned long long)gr[REG_RSP]);
    for (u64 i = start; i < total; i++) {
        u64 *r = g_regtc_ring[i & (REGT_RINGN - 1)];
        dprintf(fd, "[%d] regt: S%llu rip=%llx ax=%llx bx=%llx cx=%llx "
                    "dx=%llx si=%llx di=%llx bp=%llx r8=%llx r9=%llx "
                    "r12=%llx r13=%llx r14=%llx rsp=%llx\n",
                (int)getpid(), (unsigned long long)i,
                (unsigned long long)r[0], (unsigned long long)r[1],
                (unsigned long long)r[2], (unsigned long long)r[3],
                (unsigned long long)r[4], (unsigned long long)r[5],
                (unsigned long long)r[6], (unsigned long long)r[7],
                (unsigned long long)r[8], (unsigned long long)r[9],
                (unsigned long long)r[12], (unsigned long long)r[13],
                (unsigned long long)r[14], (unsigned long long)r[15]);
    }
    regt_globals("seg-end");
    g_regtc_caps++;
    if (g_regtc_caps >= REGT_MAXCAP) {
        for (int i = 0; i < 3; i++)
            mprotect((void *)(uintptr_t)regt_pages[i], 0x1000,
                     PROT_READ | PROT_EXEC);
        g_regtc_state = 3;
        dprintf(fd, "[%d] regt: DONE captures=%d pages restored\n",
                (int)getpid(), g_regtc_caps);
        return;
    }
    for (int i = 0; i < 3; i++) {
        if (g_regtc_consumed & (1 << i))
            continue;
        if (mprotect((void *)(uintptr_t)regt_pages[i], 0x1000,
                     PROT_READ) != 0)
            dprintf(fd, "[%d] regt: re-strip pg%d failed errno=%d\n",
                    (int)getpid(), i, errno);
    }
    g_regtc_state = 1;
    dprintf(fd, "[%d] regt: SEG re-armed capture=%d\n",
            (int)getpid(), g_regtc_caps);
}

/* TF single-step while g_regtc_state == 2 (consumes the SIGTRAP) */
static void regt_step(ucontext_t *uc)
{
    greg_t *gr = uc->uc_mcontext.gregs;
    u64 rip = (u64)gr[REG_RIP];
    u64 n = g_regtc_steps++;
    u64 *e = g_regtc_ring[n & (REGT_RINGN - 1)];
    e[0] = rip;
    e[1] = (u64)gr[REG_RAX];
    e[2] = (u64)gr[REG_RBX];
    e[3] = (u64)gr[REG_RCX];
    e[4] = (u64)gr[REG_RDX];
    e[5] = (u64)gr[REG_RSI];
    e[6] = (u64)gr[REG_RDI];
    e[7] = (u64)gr[REG_RBP];
    e[8] = (u64)gr[REG_R8];
    e[9] = (u64)gr[REG_R9];
    e[10] = (u64)gr[REG_R10];
    e[11] = (u64)gr[REG_R11];
    e[12] = (u64)gr[REG_R12];
    e[13] = (u64)gr[REG_R13];
    e[14] = (u64)gr[REG_R14];
    e[15] = (u64)gr[REG_RSP];
    regt_probe(uc, rip);
    {
        int stop = 0;
        const char *why = "cap";
        switch (rip) {
        case 0x147ebdade: stop = 1; why = "join-dade";    break;
        case 0x147ebe370: stop = 1; why = "past-modwalk"; break;
        case 0x147ebe601: stop = 1; why = "modwalk-fail"; break;
        case 0x147ebe856: stop = 1; why = "early-out";    break;
        case 0x147ebf633: stop = 1; why = "join-633";     break;
        case 0x147ebf791: stop = 1; why = "tail-791";     break;
        case 0x147ebf92a: stop = 1; why = "tail-92a";     break;
        }
        if (!stop && n >= REGT_CAP)
            stop = 1;
        if (stop) {
            regt_stop(uc, why);
            return;
        }
    }
    gr[REG_EFL] |= (greg_t)0x100;
}

/* SIGSEGV dispatch for the guarded pages; 1 = consumed */
static int regt_segv(ucontext_t *uc, siginfo_t *info)
{
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    u64 addr = (u64)(uintptr_t)info->si_addr;
    int pg = -1;
    for (int i = 0; i < 3; i++)
        if (rip >= regt_pages[i] && rip < regt_pages[i] + 0x1000)
            pg = i;
    if (pg >= 0) {
        /* instruction fetch on a stripped page: restore it.
         * Run 426: the lea at 0x147ebdffd (48 8d 4d 68) SPANS the
         * pg1/pg2 boundary — its 4th byte lives on the stripped next
         * page, so restoring only the rip's page re-faults forever
         * (after the 32-passthrough budget the page is consumed and
         * the loop goes SILENT — the boot wedges with no trace).  If
         * the instruction can reach past this page's end, restore the
         * next page as well. */
        mprotect((void *)(uintptr_t)regt_pages[pg], 0x1000,
                 PROT_READ | PROT_EXEC);
        if (pg < 2 && rip + 16 > regt_pages[pg] + 0x1000)
            mprotect((void *)(uintptr_t)regt_pages[pg + 1], 0x1000,
                     PROT_READ | PROT_EXEC);
        if (g_regtc_state == 2)
            return 1;              /* segment crossing another page */
        if (g_regtc_consumed & (1 << pg))
            return 1;
        {
            /* run 432: PG2 must TRACE too.  Its e020-ef000 range held
             * only boundary landmarks before, so the resource-query
             * chain (scan e881, getters e8da/e91b/e975, and the
             * failure jmp e9eb -> tail 92a) executed as silent
             * passthroughs — regt_probe never saw it and P8-P11
             * stayed at zero while the whole registration was
             * skipped. */
            int okstart = (pg >= 1) ||
                          (rip >= 0x147ebd86cULL && rip < 0x147ebdb00ULL);
            if (!okstart) {
                static volatile int pt_cnt;
                int c = ++pt_cnt;
                g_regtc_pending |= (1 << pg);
                if (c <= 4 || (c & 63) == 0)
                    dprintf(regt_fd(), "[%d] regt: passthrough pg%d rip=%llx "
                            "(restored, re-strip pending, n=%d)\n",
                            (int)getpid(), pg, (unsigned long long)rip, c);
                if (c >= 32) {
                    /* a hot non-init function shares this page: stop
                     * guarding it rather than thrash faults forever */
                    g_regtc_consumed |= (1 << pg);
                    g_regtc_pending &= ~(1 << pg);
                    dprintf(regt_fd(), "[%d] regt: pg%d unguarded "
                            "(passthrough n=%d)\n", (int)getpid(), pg, c);
                }
                return 1;
            }
        }
        g_regtc_steps = 0;
        g_regtc_state = 2;
        dprintf(regt_fd(), "[%d] regt: SEG START pg%d rip=%llx rsp=%llx\n",
                (int)getpid(), pg, (unsigned long long)rip,
                (unsigned long long)uc->uc_mcontext.gregs[REG_RSP]);
        regt_globals("seg-start");
        uc->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
        return 1;
    }
    /* data write into a stripped page: stock text is r-x, so this means
     * the protection is re-mapping; give the page back fully */
    for (int i = 0; i < 3; i++) {
        if ((g_regtc_consumed & (1 << i)) ||
            addr < regt_pages[i] || addr >= regt_pages[i] + 0x1000)
            continue;
        mprotect((void *)(uintptr_t)regt_pages[i], 0x1000,
                 PROT_READ | PROT_WRITE | PROT_EXEC);
        g_regtc_consumed |= (1 << i);
        dprintf(regt_fd(), "[%d] regt: DATA fault pg%d addr=%llx rip=%llx "
                "— page restored RWX and unguarded\n",
                (int)getpid(), i, (unsigned long long)addr,
                (unsigned long long)rip);
        return 1;
    }
    return 0;
}

static void regt_try_arm(void)
{
    static int env_ok = -1;
    static int strip_ok = -1;
    static int sig_ok;
    if (env_ok < 0)
        env_ok = getenv("D2_REGTRACE") != NULL;
    /* Opt-in: the exec-strips wedge the init when they survive into the
     * running phase (run 254: DRM tamper-reacts to r-- on its own text,
     * boot stalls, main thread spins userspace).  Default OFF; the
     * prefill above is the primary mechanism now. */
    if (strip_ok < 0)
        strip_ok = getenv("D2_REGSTRIP") != NULL;
    if (!env_ok || !strip_ok || g_regtc_state == 2 || g_regtc_state == 3)
        return;
    if (!sig_ok) {
        static const struct { u64 a; u8 b[7]; int n; } sigs[] = {
            { 0x147ebdade, { 0x44, 0x88, 0x2d, 0x63, 0x49, 0x45, 0x03 }, 7 },
            { 0x147ebe043, { 0x84, 0xc0 }, 2 },
            { 0x147ebf545, { 0x4c, 0x39, 0x2b }, 3 },
            { 0x147ebf558, { 0xe8, 0xa3, 0x08, 0x00, 0x00 }, 5 },
        };
        u8 cur[7];
        for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
            if (!regt_peek(sigs[i].a, cur, sigs[i].n) ||
                memcmp(cur, sigs[i].b, sigs[i].n))
                return;            /* text not final yet (or moved) */
        }
        sig_ok = 1;
        LOGF("regtc: text signatures verified");
    }
    /* The DRM re-maps its text at the phase transition: run 253 armed
     * on signatures alone and the strip was wiped back to r-x before
     * the continuation ran.  The arena store at 0x147ebdd04 happens
     * INSIDE the init, before AddVEH / the string chain / the
     * registration block — so gate the strip on it and RE-strip on
     * every beat while idle, so no later DRM re-map can unguard us. */
    {
        u64 arena = 0;
        if (!regt_peek(0x14b312898, &arena, 8) || !arena)
            return;
    }
    for (int i = 0; i < 3; i++) {
        if (g_regtc_consumed & (1 << i))
            continue;
        if (mprotect((void *)(uintptr_t)regt_pages[i], 0x1000,
                     PROT_READ) != 0) {
            dprintf(regt_fd(), "[%d] regt: arm mprotect pg%d failed "
                    "errno=%d\n", (int)getpid(), i, errno);
            return;
        }
    }
    if (g_regtc_state == 0) {
        g_regtc_state = 1;
        LOGF("regtc: guards armed post-arena (pg1/pg2/pg3 exec-stripped)");
    }
}

static void gate_segv_handler(int sig, siginfo_t *info, void *uctx_)
{
    static volatile int busy;
    static volatile u64 g_dheal_cnt;
    ucontext_t *uc = (ucontext_t *)uctx_;
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    u64 addr = (u64)(uintptr_t)info->si_addr;
    u64 page = g_engine_page;

    /* regtc read-guard: a handler-local regt_peek faulted; longjmp back
     * into it (must precede everything, and only our own thread can
     * have the flag set — it is __thread) */
    if (g_regtc_readguard)
        siglongjmp(g_regtc_env, 1);
    /* lpad stash-block self-heal (run 399): the gate-page builder trashes
     * the 9-byte stash block at pg+0x11040 between install and dispatch;
     * a fault with rip inside it means the dispatcher returned correctly
     * but the block bytes are garbage.  Rewrite them and re-enter at the
     * block start — the mov+ret then completes the landing contract. */
    if (page && rip >= page + 0x11040 && rip < page + 0x11049) {
        /* run 415: two distinct pad faults.
         * (a) rip = the block's mov (0x11040-0x11043): the block bytes
         *     are builder trash -> rewrite + re-enter (the run-399 heal).
         * (b) rip = the block's ret (0x11044): the dispatch COMPLETED
         *     and the ret popped its true return — for the VMP
         *     VM-internal dispatches that value is the VM's ENCODED
         *     continuation (non-canonical; on Windows the #GP is the
         *     VM-exit handled by the protection's own KUED handler,
         *     which is why these strays are survivable there).  Deliver
         *     the exception to KUED; if unhandled park the thread on
         *     the engine-page spin (the DERAILREJECT 57K storm in run
         *     415 froze the boot; run 413 survived one stray, so the
         *     strays' poll/retry threads are not awaited). */
        if (rip == page + 0x11044) {
            if (vehd_deliver(uc, rip, 0xc0000005, 2, 0, 0))
                return;
            {
                static volatile u32 lpad_parks;
                u32 pn = __sync_fetch_and_add(&lpad_parks, 1);
                u64 *pr = (u64 *)(page + TDT_PARKREG);
                pr[0] = rip;  pr[1] = addr;
                pr[2] = uc->uc_mcontext.gregs[REG_RAX];
                pr[3] = uc->uc_mcontext.gregs[REG_RBX];
                pr[4] = uc->uc_mcontext.gregs[REG_RCX];
                pr[5] = uc->uc_mcontext.gregs[REG_RDX];
                pr[6] = uc->uc_mcontext.gregs[REG_RSP];
                uc->uc_mcontext.gregs[REG_RIP] = page + TDT_TAILPARK;
                {   u64 rspv = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 rv = 0;
                    mem_peek(rspv, &rv, 8);
                dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                        "[%d] gate-segv: LPADPARK #%u rip=%llx addr=%llx "
                        "rax=%llx rbx=%llx rcx=%llx rdx=%llx rsp=%llx "
                        "[rsp]=%llx -> park %llx (KUED unhandled)\n",
                        (int)getpid(), pn, (unsigned long long)rip,
                        (unsigned long long)addr,
                        (unsigned long long)
                        (u64)uc->uc_mcontext.gregs[REG_RAX],
                        (unsigned long long)
                        (u64)uc->uc_mcontext.gregs[REG_RBX],
                        (unsigned long long)
                        (u64)uc->uc_mcontext.gregs[REG_RCX],
                        (unsigned long long)
                        (u64)uc->uc_mcontext.gregs[REG_RDX],
                        (unsigned long long)rspv,
                        (unsigned long long)rv,
                        (unsigned long long)(page + TDT_TAILPARK));
                }
                return;
            }
        }
        static const u8 blk[9] = {
            0x48, 0x89, 0x04, 0x25,
            0x00, 0x10, 0x01, 0x70,                   /* mov [pg+0x11000],rax */
            0xC3                                      /* ret */
        };
        static volatile u32 lpad_heals;
        u32 hn = __sync_fetch_and_add(&lpad_heals, 1);
        memcpy((void *)(page + 0x11040), blk, sizeof(blk));
        uc->uc_mcontext.gregs[REG_RIP] = page + 0x11040;
        if (hn < 8 || (hn & 255) == 0)
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: LPADHEAL #%u rip=%llx addr=%llx "
                    "rax=%llx -> block rewritten, re-enter\n",
                    (int)getpid(), hn, (unsigned long long)rip,
                    (unsigned long long)addr,
                    (unsigned long long)
                    (u64)uc->uc_mcontext.gregs[REG_RAX]);
        return;
    }
    /* regtc page guards: fetch fault on an exec-stripped init page */
    if ((g_regtc_state == 1 || g_regtc_state == 2) &&
        regt_segv(uc, info))
        return;

    /* KUEDRAN (SIGSEGV side): a fault whose rip is inside
     * KiUserExceptionDispatcher — e.g. the dispatcher's call push
     * landing on an unmapped delivered frame.  Log before the busy/
     * engine-page gate so it always shows. */
    if (g_kued && rip >= g_kued && rip < g_kued + 0x100) {
        static volatile u64 kuedran_segv;
        u64 n = __sync_fetch_and_add(&kuedran_segv, 1);
        if (n < 20 || (n & 1023) == 0) {
            u64 krsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
            u64 ra = 0;
            mem_peek(krsp, &ra, 8);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: KUEDRAN #%llu segv rip=%llx rsp=%llx "
                    "[rsp]=%llx addr=%llx err=%llx\n",
                    (int)getpid(), (unsigned long long)n,
                    (unsigned long long)rip, (unsigned long long)krsp,
                    (unsigned long long)ra, (unsigned long long)addr,
                    (unsigned long long)
                    (u64)uc->uc_mcontext.gregs[REG_ERR]);
        }
    }

    if (busy || !page)
        goto fwd;
    /* tamper-revoked execute (run 159): after the tail patch the
     * protection revoked exec from the thicket page (rw-p in maps) —
     * every dispatch into it now fetch-faults at the call target
     * (0x1480ca69e, the wrapper's call at 0x1480b08f9).  Do NOT
     * derail-heal these: the heal skips the call, the wrapper converts
     * the refusal to rax=0 and the alloc retry loop re-calls forever
     * (the run-159 storm, 8M+ heals, game alive but pinned).  Restore
     * RWX in place and return with rip untouched: the faulting call
     * re-executes and the dispatch proceeds normally.  Re-check every
     * 4096th repeat fault in case the protection re-revokes. */
    if (rip == addr && rip != 0 &&
        rip >= 0x140000000ULL && rip < 0x148226000ULL && g_tail_nslot) {
        static volatile u32 perm_racent[16];
        static volatile u32 perm_done[16];
        int mi = -1;
        for (int ti = 0; ti < g_tail_nslot && ti < 16; ti++) {
            u64 pg = g_tail_slot[ti] & ~0xfffULL;
            if (rip >= pg && rip < pg + 0x1000) {
                mi = ti;
                break;
            }
        }
        if (mi >= 0) {
            u32 c = __sync_fetch_and_add(&perm_racent[mi], 1u);
            if (!perm_done[mi] || (c & 4095u) == 4095u) {
                u64 va = 0, vb = 0;
                char perms[8] = { 0 };
                int found = 0;
                FILE *f = fopen("/proc/self/maps", "r");
                if (f) {
                    char line[512];
                    while (fgets(line, sizeof(line), f)) {
                        u64 a, b;
                        if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3)
                            continue;
                        if (rip >= a && rip < b) {
                            va = a;
                            vb = b;
                            found = 1;
                            break;
                        }
                    }
                    fclose(f);
                }
                if (found) {
                    if (perms[2] != 'x') {
                        if (mprotect((void *)(uintptr_t)va, vb - va,
                                     PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                            perm_done[mi] = 1;
                            {
                                u64 n = __sync_fetch_and_add(&g_segv_fixcnt,
                                                             1);
                                if (n < 20 || (n & 1023) == 0)
                                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                            "[%d] gate-segv: fix #%llu "
                                            "TAILPERM rip=%llx vma=%lx-%lx"
                                            " (%s) -> rwx\n",
                                            (int)getpid(),
                                            (unsigned long long)n,
                                            (unsigned long long)rip,
                                            (unsigned long long)va,
                                            (unsigned long long)vb,
                                            perms);
                            }
                            return;      /* re-execute the faulting call */
                        }
                    } else {
                        perm_done[mi] = 1;
                    }
                }
            }
        }
    }
    /* run 164 HEAPHEAL: the protection's allocator (retry loop at
     * 0x147ebdd44, wrapper 0x1480b08c4) writes its region header at
     * [base-0x38] BEFORE the reserve; under wine the arena at the game's
     * randomized base (0xfc79c6c000+) is virgin address space, so the
     * store faults and the loop can never advance (run 164: one real
     * Alloc reached wine and returned c000000d — the loop's normal
     * first-fail — then the NEXT iteration parked at the header store).
     * Map the missing page RW (or fix a PROT_NONE page) and return: the
     * store re-executes, the wrapper calls wine, the loop walks forward
     * (rbx += 0x1001000 per fail) to a 64K-aligned free base within a
     * handful of faults. */
    if ((u64)rip == 0x1480b08f3ULL && (u64)rip != (u64)addr &&
        g_engine_page) {
        u64 pga = (u64)addr & ~0xfffULL;
        int mapped = 0, writable = 0;
        FILE *f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                u64 a, b;
                char perms[8];
                if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3)
                    continue;
                if (pga >= a && pga < b) {
                    mapped = 1;
                    writable = (perms[1] == 'w');
                    break;
                }
            }
            fclose(f);
        }
        if (!mapped) {
            if (mmap((void *)(uintptr_t)pga, 0x1000,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                     -1, 0) == (void *)(uintptr_t)pga) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu HEAPHEAL mmap "
                            "page %llx (store rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                /* run 167: anchor the arena heal window (see ARENAHEAL
                 * below) at the first header page. */
                if (!g_arena_lo) {
                    g_arena_lo = pga;
                    g_arena_hi = pga + 0x1020000ULL;
                }
                arena_mirror();
                return;              /* re-execute the header store */
            }
        } else if (!writable) {
            if (mprotect((void *)(uintptr_t)pga, 0x1000,
                         PROT_READ | PROT_WRITE) == 0) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu HEAPHEAL mprotect "
                            "page %llx rw (store rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                if (!g_arena_lo) {
                    g_arena_lo = pga;
                    g_arena_hi = pga + 0x1020000ULL;
                }
                arena_mirror();
                return;
            }
        }
    }
    /* run 167 ARENAHEAL: the game's allocator keeps its STATE inside the
     * 16MB arena it believes was pre-reserved at boot — runs 165/166
     * faulted with rax=0x18 (NtAllocateVirtualMemory), rdx=0 (NULL base)
     * and r9 = &(arena+0xfc8) as the RegionSize OUT-POINTER, i.e. wine
     * itself faulted dereferencing a game variable that lives in the
     * never-reserved span.  The faulting rip therefore lands inside
     * wine's ntdll, the walk, or the sub-allocator — rip-agnostic is the
     * only predicate that covers all three.  Heal ANY data fault (not an
     * execute fault) addressed inside the tracked arena window: mmap
     * fresh RW when unmapped, mprotect when it is a PROT_NONE reserve
     * (wine's own VMA is kept).  Reads of fresh pages return zeros — the
     * same values Windows would show for never-written header fields.
     * The window extends forward as the walk marches (rbx += 0x1001000
     * per failed candidate).  The (rip,addr) repeat net (STUCKPARK) still
     * catches a heal that fails to take. */
    if (g_arena_lo && (u64)addr >= g_arena_lo &&
        (u64)addr < g_arena_hi && (u64)rip != (u64)addr) {
        u64 pga = (u64)addr & ~0xfffULL;
        int mapped = 0, writable = 0;
        FILE *f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                u64 a, b;
                char perms[8];
                if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3)
                    continue;
                if (pga >= a && pga < b) {
                    mapped = 1;
                    writable = (perms[1] == 'w');
                    break;
                }
            }
            fclose(f);
        }
        if (!mapped) {
            if (mmap((void *)(uintptr_t)pga, 0x1000,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                     -1, 0) == (void *)(uintptr_t)pga) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (pga + 0x1000 > g_arena_hi)
                    g_arena_hi = pga + 0x1000 + 0x1020000ULL;
                arena_mirror();
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu ARENAHEAL mmap "
                            "page %llx (rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                return;
            }
        } else if (!writable) {
            if (mprotect((void *)(uintptr_t)pga, 0x1000,
                         PROT_READ | PROT_WRITE) == 0) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu ARENAHEAL mprotect "
                            "page %llx rw (rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                return;
            }
        }
    }
    /* run 300 SYNTHFAIL: the DRM's derailed re-entries re-issue its
     * syscalls with scrambled args (the derail's anti-tamper re-decode,
     * e.g. NtQueryInformationThread with Buffer=NULL in run 300 and
     * Buffer=the walked base 0x152f530000 in run 299).  Windows ntdll
     * guards its syscall buffers with SEH, so the kernel-shaped call
     * just returns STATUS_ACCESS_VIOLATION and the derail proceeds;
     * wine's unix impls deref raw and fault.  FWD finds no VEH owner
     * (the game's VEH = the trap manager, registered only later), the
     * reject net resumes in place 57K times, then parks (runs 299 and
     * 300 STUCKPARK, both at unix ntdll NtQueryInformationThread).
     * Emulate the SEH: for a data fault with rip inside wine's unix
     * ntdll, scan the stack for the dispatcher's impl-call return (the
     * first qword in [TDT_ORIG, TDT_ORIG+0x400)), then complete the
     * syscall as failed: rax = c0000005, rip = that return, rsp past
     * it.  The DRM's derail sees a failed syscall, which is what it
     * expects.  Falls through when the scan finds nothing (keep the
     * FWD/reject nets as the backstop). */
    if ((u64)rip != (u64)addr && page && rip < page) {
        static volatile u64 g_unix_ntdll;
        u64 nb = g_unix_ntdll;
        if (!nb) {
            FILE *f = fopen("/proc/self/maps", "r");
            if (f) {
                char line[512];
                while (fgets(line, sizeof(line), f)) {
                    if (strstr(line, "/x86_64-unix/ntdll.so") &&
                        strstr(line, "r-xp")) {
                        u64 a = 0, b = 0;
                        sscanf(line, "%lx-%lx", &a, &b);
                        g_unix_ntdll = nb = a;
                        break;
                    }
                }
                fclose(f);
            }
        }
        if (nb && rip >= nb && rip < nb + 0x200000) {
            u64 disp = *(volatile u64 *)(page + TDT_ORIG);
            u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
            u64 *sp = (u64 *)rsp;
            int found = 0;
            for (int k = 0; k < 0x400; k++) {
                u64 v = sp[k];
                if (v >= disp && v < disp + 0x400) {
                    uc->uc_mcontext.gregs[REG_RIP] = v;
                    uc->uc_mcontext.gregs[REG_RSP] = rsp + (k + 1) * 8;
                    uc->uc_mcontext.gregs[REG_RAX] = 0xC0000005ULL;
                    {
                        u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                        if (n < 20 || (n & 1023) == 0)
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-segv: fix #%llu SYNTHFAIL "
                                    "rip=%llx addr=%llx -> rax=c0000005 "
                                    "ret=%llx (ntdll syscall impl)\n",
                                    (int)getpid(), (unsigned long long)n,
                                    (unsigned long long)rip,
                                    (unsigned long long)addr,
                                    (unsigned long long)v);
                    }
                    found = 1;
                    break;
                }
            }
            if (found)
                return;
        }
    }
    /* run 299 FARHEAL: the allocator's heap-creation (RtlCreateHeap via
     * the game's lazy-init call site 0x1480ad075) now really executes
     * (the dispatch-contract fix gives wine's PE stubs a correct r11)
     * and its HeapBase is the walk's marched candidate — 0x152f530000
     * in run 299, 1.45TB, never reserved.  The heap-init's first deref
     * (unix ntdll RtlEnterCriticalSection-ish, cmpq $0,(r13)) faulted
     * and the FWD->DERAILREJECT net resumed in place 57K times, then
     * parked (run 299 STUCKPARK).  In run 298 the same creation failed
     * fast (garbage-arg2 dispatches -> RtlCreateHeap returned NULL ->
     * the walk abandoned) which is why the walk only surfaced now.
     * Windows-committed-zero semantics, same trade the ARENAHEAL made:
     * heal ANY data fault addressed in the marched territory (>= 1TB,
     * the MARCH threshold) with a fresh RW page, anchor/extend the
     * arena window on the first heal (which also arms the ARENA-FAKE
     * and ARENAHEAL for everything that follows), and return so the
     * faulting instruction re-executes.  rip-agnostic except: not an
     * execute fault, not the engine page, not the 47-bit garbage zone.
     * The (rip,addr) STUCKPARK net still catches a heal that fails to
     * take. */
    if ((u64)rip != (u64)addr && (u64)addr >= 0x1000000000ULL &&
        (u64)addr < 0x7f0000000000ULL &&
        (page == 0 || rip < page || rip >= page + 0x10000)) {
        u64 pga = (u64)addr & ~0xfffULL;
        int mapped = 0, writable = 0;
        FILE *f = fopen("/proc/self/maps", "r");
        if (f) {
            char line[512];
            while (fgets(line, sizeof(line), f)) {
                u64 a, b;
                char perms[8];
                if (sscanf(line, "%lx-%lx %7s", &a, &b, perms) != 3)
                    continue;
                if (pga >= a && pga < b) {
                    mapped = 1;
                    writable = (perms[1] == 'w');
                    break;
                }
            }
            fclose(f);
        }
        if (!mapped) {
            if (mmap((void *)(uintptr_t)pga, 0x1000,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                     -1, 0) == (void *)(uintptr_t)pga) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (!g_arena_lo) {
                    g_arena_lo = pga;
                    g_arena_hi = pga + 0x1020000ULL;
                } else if (pga + 0x1000 > g_arena_hi) {
                    g_arena_hi = pga + 0x1000 + 0x1020000ULL;
                }
                arena_mirror();
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu FARHEAL mmap "
                            "page %llx (rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                return;
            }
        } else if (!writable) {
            if (mprotect((void *)(uintptr_t)pga, 0x1000,
                         PROT_READ | PROT_WRITE) == 0) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (!g_arena_lo) {
                    g_arena_lo = pga;
                    g_arena_hi = pga + 0x1020000ULL;
                } else if (pga + 0x1000 > g_arena_hi) {
                    g_arena_hi = pga + 0x1000 + 0x1020000ULL;
                }
                arena_mirror();
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu FARHEAL mprotect "
                            "page %llx rw (rip=%llx)\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)pga,
                            (unsigned long long)rip);
                return;
            }
        }
    }
    /* tail-patch dance-half (runs 157-160): a thread inside the notq
     * (P..P+3) when the 7-byte jmp write landed executes P+4.. = the
     * partial bytes 00 10 (add [rax],dl — rax = the SSN, < 0x1000,
     * always unmapped) and faults with rip in [P+4, P+8).  State: notq
     * ran, the xchg did NOT — [rsp] = ~R, the NOT of the real thicket
     * return (verified: ~rsp[0] = 0x1480b08fe, the alloc wrapper, in
     * run 157).  The full dance's net effect is exact: rip = ~[rsp],
     * rsp += 8; rax keeps the pre-syscall SSN path's -ENOSYS fate (the
     * syscall never ran) and r15 is untouched.  NO walk, NO c000001c:
     * the walk resumed at rip=1 and its c000001c refusals were dereffed
     * by the alloc loop — that cascade killed runs 153-157. */
    if (rip != 0 && rip >= 0x140000000ULL && rip < 0x148226000ULL) {
        for (int ti = 0; ti < g_tail_nslot; ti++) {
            u64 S = g_tail_slot[ti];
            if (rip < S + 4 || rip >= S + 8)
                continue;
            u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
            u64 nR = 0;
            if (rsp <= 0x10000ULL || rsp >= 0x800000000000ULL)
                break;
            if (!mem_peek(rsp, &nR, 8))
                break;
            u64 R = ~nR;
            if (R < 0x140000000ULL || R >= 0x148226000ULL)
                break;               /* ~[rsp] isn't a game return: not ours */
            if (page) {
                /* BEST: finish the dance's stack half and enter the
                 * KUSER THUNK for real — rax = the game's SSN (an
                 * alphabetical index!) and r10/rdx/r8/r9 are the exact
                 * entry state, [rsp] = the restored thicket return; the
                 * thunk remaps the SSN (run 161: index 14 unremapped
                 * executed the WRONG wine syscall and returned c000000d)
                 * and tail-jmps to disp, which rets to R.  A thunk
                 * refusal rets to R with c000001c, which the wrapper's
                 * js path tolerates. */
                u64 thunk = *(volatile u64 *)TDT_SLOT;
                if (thunk && mem_poke(rsp, &R, 8) == 0) {
                    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)thunk;
                    {
                        u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                        if (n < 20 || (n & 1023) == 0)
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-segv: fix #%llu TAILRACE "
                                    "rip=%llx -> thunk %llx ret=%llx "
                                    "rsp=%llx rax=%llx\n",
                                    (int)getpid(), (unsigned long long)n,
                                    (unsigned long long)rip,
                                    (unsigned long long)thunk,
                                    (unsigned long long)R,
                                    (unsigned long long)rsp,
                                    (unsigned long long)
                                    (u64)uc->uc_mcontext.gregs[REG_RAX]);
                    }
                    return;
                }
            }
            /* fallback: clean failure — rip = R, rsp += 8, rax = -ENOSYS
             * (byte-for-byte what an unpatched tail returns; the callers
             * tolerate it every day) */
            uc->uc_mcontext.gregs[REG_RAX] = (greg_t)-ENOSYS;
            uc->uc_mcontext.gregs[REG_RSP] = (greg_t)(rsp + 8);
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)R;
            {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu TAILRACE rip=%llx "
                            "-> %llx rsp=%llx rax=%llx\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)rip, (unsigned long long)R,
                            (unsigned long long)(rsp + 8),
                            (unsigned long long)
                            (u64)uc->uc_mcontext.gregs[REG_RAX]);
            }
            return;
        }
    }
    /* derailment heal (runs 118/122/124): a FETCH fault (rip == si_addr)
     * outside our page = a wild jump/ret.  Wine's handler + the game's
     * VEH just return and the same rip re-faults forever (~100M/s, one
     * core pinned — run 124 spun 2^31+ forwards at rip=8).  Simulate a
     * clean refusal return from the bad call: rip = [rsp], rsp += 8,
     * rax = STATUS_INVALID_SYSTEM_SERVICE.  rsp climbs monotonically,
     * so the escape is bounded by the stack; zeroed stack regions pop
     * through one fault+heal each until live frames appear. */
    if (rip == addr && rip != 0) {
        /* VMP section self-demap (run 220): a fetch fault INSIDE the
         * game image is the game's remap-VEH business — derail_heal
         * stole 98K of them (ret=6fffffc5bdf5 loop, the demapped
         * section never remapped, game self-destructed 0xC0000005 via
         * its unhandled-exception filter).  Route to fwd's c0000005
         * delivery instead. */
        if (rip >= 0x140000000ULL && rip < 0x148226000ULL)
            goto fwd;
        if (derail_heal(uc, rip, addr, "FETCH"))
            return;
        goto fwd;
    }
    /* gate_ptr zero-race (runs 114-117): the game's init zeroes gate_ptr
     * and re-stores it ~6ms later; a gate call inside that window jumps
     * through 0 and faults at rip=0.  The unit's stack is intact (jmp/
     * call pushed nothing or pushed the return address), so replay the
     * intended target — the trampoline — and re-poke the gate ptr.
     * Run 124: a NULL jump with gate_ptr INTACT is NOT this race (the
     * REPLAY threw a derailed thread into the trampoline mid-spiral) —
     * gate_ptr must actually be 0; anything else heals as a refusal
     * return.  A zeroed context (rsp bogus, runs 99-101) is NOT this:
     * forward it. */
    if (addr == 0 && rip == 0) {
        static volatile u64 rip0_seen;
        u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
        if (rsp > 0x10000ULL && rsp < 0x800000000000ULL) {
            if (__sync_fetch_and_add(&rip0_seen, 1) == 0) {
                /* FIRST rip=0 fault of the process: pristine snapshot
                 * before any heal mutates state.  Run-128 shape: rsp
                 * UNCHANGED (no pushed return -> jmp/ret-shaped, not
                 * call), [rsp]=0, gate_ptr==0 (REPLAY below only fires
                 * when gp==0).  Capture regs, gate globals, kuser
                 * slots, stack -0x400..+0x400 and the full maps — the
                 * tamper module (0x190cdb2ed family) only exists in
                 * maps while the response runs.  Syscalls only: no
                 * malloc in the handler. */
                int fd = g_segv_fd < 0 ? 2 : g_segv_fd;
                static const char *gn0[17] = {
                    "R8","R9","R10","R11","R12","R13","R14","R15",
                    "RDI","RSI","RBP","RBX","RDX","RAX","RCX","RSP","RIP"};
                static const u64 gaddrs[6] = {
                    0x14AE76FE0ULL,          /* gate_ptr */
                    0x14B319AD8ULL,          /* copy1 SSN table root */
                    0x14B319ACDULL,          /* tamper byte */
                    0x14B319B10ULL,          /* builder critical section */
                    0x7FFE1000ULL,           /* kuser: wine dispatch slot */
                    0x7FFE0100ULL};          /* kuser: game V3 slot */
                static const char *gnames[6] = {
                    "gate_ptr", "root", "tamper", "cs", "k1000", "k0100"};
                dprintf(fd, "[%d] gate-segv: FIRST rip=0 snapshot rsp=%llx\n",
                        (int)getpid(), (unsigned long long)rsp);
                for (int gi = 0; gi < 17; gi++)
                    dprintf(fd, "  RIP0 %s=%llx\n", gn0[gi],
                            (unsigned long long)
                            uc->uc_mcontext.gregs[REG_R8 + gi]);
                for (int gi = 0; gi < 6; gi++) {
                    u64 sv = 0;
                    mem_peek(gaddrs[gi], &sv, 8);
                    dprintf(fd, "  RIP0 %s=%llx\n", gnames[gi],
                            (unsigned long long)sv);
                }
                {
                    u8 tb = 0;
                    mem_peek(0x14B319ACDULL, &tb, 1);
                    dprintf(fd, "  RIP0 tamper_byte=%x\n", tb);
                }
                for (int qi = -128; qi < 128; qi++) {
                    u64 sv = 0;
                    mem_peek(rsp + 8 * (u64)qi, &sv, 8);
                    dprintf(fd, "  RIP0 stk[%+d] %llx = %llx\n", qi * 8,
                            (unsigned long long)(rsp + 8 * (u64)qi),
                            (unsigned long long)sv);
                }
                {
                    int mfd = open("/proc/self/maps", O_RDONLY);
                    if (mfd >= 0) {
                        static char mbuf[49152];
                        ssize_t tot = 0, r;
                        while (tot < (ssize_t)sizeof(mbuf) - 1 &&
                               (r = read(mfd, mbuf + tot,
                                         sizeof(mbuf) - 1 - tot)) > 0)
                            tot += r;
                        close(mfd);
                        mbuf[tot > 0 ? tot : 0] = 0;
                        dprintf(fd, "  RIP0 maps-begin (%zd bytes)\n", tot);
                        /* one write: dprintf per line would be 145+
                         * calls; raw write of the whole buffer */
                        if (tot > 0 && write(fd, mbuf, (size_t)tot) < 0) {
                            /* maps dump best-effort */
                        }
                        dprintf(fd, "  RIP0 maps-end\n");
                    }
                }
            }
            u64 gp = *(volatile u64 *)GATE_PTR_ADDR;
            busy = 1;
            if (gp == 0) {
                *(volatile u64 *)GATE_PTR_ADDR = page + 0x50;
                uc->uc_mcontext.gregs[REG_RIP] = page + 0x50;
            }
            busy = 0;
            if (gp == 0) {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu rip=0 REPLAY->trampoline rsp=%llx\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)rsp);
                return;
            }
            if (derail_heal(uc, rip, addr, "NULLGP"))
                return;
            goto fwd;
        }
        goto fwd;
    }
    /* the gate check deref: 4d 8b 12 = mov r10,[r10] */
    if (addr == 0 && rip >= 0x140000000ULL && rip < 0x150000000ULL) {
        volatile u8 *ip = (volatile u8 *)rip;
        if (ip[0] == 0x4d && ip[1] == 0x8b && ip[2] == 0x12) {
            static volatile u64 last_rip;
            static volatile int same;
            if (rip == last_rip && ++same > 1000)
                goto fwd;                     /* not healing — let wine crash */
            if (rip != last_rip) { last_rip = rip; same = 0; }
            busy = 1;
            *(volatile u64 *)GATE_PTR_ADDR = page + 0x50;
            uc->uc_mcontext.gregs[REG_R10] = page + 0x50;
            busy = 0;
            {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu rip=%llx\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)rip);
            }
            return;
        }
    }
    /* stub self-heal (run 119: a mis-targeted jae executed zeroed stub
     * bytes as `add [rax],al`, faulting on the SSN in rax ~100M times/s —
     * wine's handler just returns, so the same bytes re-fault forever):
     * a fault whose rip is inside the engine page can only come from
     * corrupt/garbage stub bytes (the whole 0x4000 page is mapped, so
     * in-page data accesses never fault).  Replay the intended refusal:
     * return through the trampoline ret with STATUS_INVALID_SYSTEM_
     * SERVICE — byte-identical to the BADSSN ret path. */
    if (page && rip >= page && rip < page + 0x4000) {
        u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
        if (rsp > 0x10000ULL && rsp < 0x800000000000ULL) {
            /* run 356: record EVERY heal in the shared ring (tag "SH"):
             * rax = fault-time rax (the SSN the dispatch carried!), ret =
             * fault rip (which engine-page site derailed), rsp, rcx.
             * The dprintf log caps at 20 fixes, which hid any dat-open-
             * time derail behind the boot-time FWD-jmp storm (run 355:
             * 41x rip=700005c9 logged, fixes #20+ invisible). */
            if (g_dyni_sh) {
                u32 s2 = __sync_add_and_fetch(&g_dyni_sh->seq, 1);
                volatile struct dyni_rec *r2 =
                    &DYNI_RING_AT((s2 - 1) % DYNI_RINGN);
                r2->tag = 'S' | ('H' << 8);
                r2->seq = s2;
                r2->rax = (u64)uc->uc_mcontext.gregs[REG_RAX];
                r2->ret = rip;
                r2->rsp = rsp;
                r2->rcx = (u64)uc->uc_mcontext.gregs[REG_RCX];
                __sync_synchronize();
            }
            busy = 1;
            uc->uc_mcontext.gregs[REG_RIP] = page + 0x57;
            uc->uc_mcontext.gregs[REG_RAX] = 0xc000001cULL;
            busy = 0;
            {
                u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                if (n < 20 || (n & 1023) == 0) {
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: fix #%llu STUBHEAL rip=%llx "
                            "addr=%llx rsp=%llx\n",
                            (int)getpid(), (unsigned long long)n,
                            (unsigned long long)rip, (unsigned long long)addr,
                            (unsigned long long)rsp);
                    if (n == 0) {
                        /* full derailment snapshot (run 122): who jumped
                         * mid-trampoline, and what the stack held */
                        static const char *gn[17] = {
                            "R8","R9","R10","R11","R12","R13","R14","R15",
                            "RDI","RSI","RBP","RBX","RDX","RAX","RCX","RSP","RIP"};
                        for (int gi = 0; gi < 17; gi++)
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "  STUBHEAL %s=%llx\n", gn[gi],
                                    (unsigned long long)
                                    uc->uc_mcontext.gregs[REG_R8 + gi]);
                        for (int qi = -8; qi < 24; qi++) {
                            u64 sv = 0;
                            mem_peek(rsp + 8 * qi, &sv, 8);
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "  STUBHEAL stk[%+d] %llx = %llx\n",
                                    qi * 8,
                                    (unsigned long long)(rsp + 8 * qi),
                                    (unsigned long long)sv);
                        }
                    }
                }
            }
            return;
        }
    }
fwd:
    {
        static volatile u64 s_rip, s_addr, s_run;
        /* game-image SIGSEGVs: the DRM hooks wine's instrumentation
         * callback in KUED and owns exception delivery from there
         * (run 239: the registered VEH's call count never moved —
         * dispatch_exception's VEH loop never ran).  The callback
         * handles our #UD deliveries but a delivered c0000005 fetch
         * fault ends in the unhandled-exception self-destruct
         * (runs 221-239).  Deliver only genuine data AVs (rip != addr);
         * fetch faults (rip == addr, the VMP demap-remap signature)
         * fall through to the FWD stuck-loop heal — the 219-era
         * survivable behavior. */
        if (rip >= 0x140000000ULL && rip < 0x148226000ULL &&
            !g_novehdeliv && rip != addr) {
            if (!g_kued)
                vehd_resolve();
            /* Windows AV params: info[0] 0=read 1=write 8=DEP-execute */
            {
                static volatile u64 c5_logged;
                u32 err = (u32)uc->uc_mcontext.gregs[REG_ERR];
                u64 i0 = (err & 0x10) ? 8 : ((err & 2) ? 1 : 0);
                if (__sync_fetch_and_add(&c5_logged, 1) == 0) {
                    u64 gr = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 ra = 0, head = 0, nod0 = 0, nod1 = 0;
                    u8 ins[8] = { 0 };
                    u8 pre32[0x20] = { 0 };
                    mem_peek(gr, &ra, 8);
                    mem_peek(rip, ins, sizeof(ins));
                    mem_peek(rip >= 0x20 ? rip - 0x20 : rip, pre32,
                             sizeof(pre32));
                    /* run 404: the engine's keyed-lookup miss writes
                     * [node+X] with node=NULL.  Dump the key (rcx) and
                     * the dispatch-tree head (0x14b39aac8) + first two
                     * nodes to compare against the 391 hit key
                     * b8afdcdc5b9995c3. */
                    mem_peek(0x14b39aac8ULL, &head, 8);
                    if (head)
                        mem_peek(head, &nod0, 8);
                    if (nod0)
                        mem_peek(nod0, &nod1, 8);
                    /* run 411: ssnfix state at fault time — did the stub
                     * fire (ssncnt), is the slot intact, are the stub
                     * bytes the 49 BB movabs prologue, miss flag, tree
                     * root [0x14b319ad8]. */
                    {
                        u64 pgv = g_engine_page, slot = 0, root = 0;
                        u32 ssncnt = 0;
                        u8 stb[8] = { 0 };
                        u8 flag = 0;
                        u8 pch[3] = { 0 };
                        u64 nodr = 0;
                        if (pgv) {
                            mem_peek(pgv + 0x8f0, &ssncnt, 4);
                            mem_peek(pgv + 0x8f8, &slot, 8);
                            mem_peek(pgv + 0x800, stb, 8);
                        }
                        mem_peek(0x14b319acdULL, &flag, 1);
                        mem_peek(0x14b319ad8ULL, &root, 8);
                        mem_peek(0x1480b177fULL, pch, 3);
                        if (root)
                            mem_peek(root, &nodr, 8);
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "  C5X pg=%llx ssncnt=%u slot=%llx "
                                "stub=%02x%02x%02x%02x%02x%02x%02x%02x "
                                "flag=%x root=%llx rootval=%llx "
                                "psite=%02x%02x%02x head=%llx\n",
                                (unsigned long long)pgv,
                                (unsigned int)ssncnt,
                                (unsigned long long)slot,
                                stb[0], stb[1], stb[2], stb[3],
                                stb[4], stb[5], stb[6], stb[7],
                                (unsigned int)flag,
                                (unsigned long long)root,
                                (unsigned long long)nodr,
                                pch[0], pch[1], pch[2],
                                (unsigned long long)head);
                    }
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "[%d] gate-segv: C5DELIVER err=%x i0=%llx "
                            "rip=%llx addr=%llx rsp=%llx [rsp]=%llx "
                            "rcx=%llx rbx=%llx rsi=%llx "
                            "ins=%02x%02x%02x%02x%02x%02x%02x%02x "
                            "pre=%02x%02x%02x%02x%02x%02x%02x%02x"
                            "%02x%02x%02x%02x%02x%02x%02x%02x"
                            "%02x%02x%02x%02x%02x%02x%02x%02x"
                            "%02x%02x%02x%02x%02x%02x%02x%02x\n",
                            (int)getpid(), err, (unsigned long long)i0,
                            (unsigned long long)rip,
                            (unsigned long long)addr,
                            (unsigned long long)gr,
                            (unsigned long long)ra,
                            (unsigned long long)
                            (u64)uc->uc_mcontext.gregs[REG_RCX],
                            (unsigned long long)
                            (u64)uc->uc_mcontext.gregs[REG_RBX],
                            (unsigned long long)
                            (u64)uc->uc_mcontext.gregs[REG_RSI],
                            ins[0], ins[1], ins[2], ins[3],
                            ins[4], ins[5], ins[6], ins[7],
                            pre32[0], pre32[1], pre32[2], pre32[3],
                            pre32[4], pre32[5], pre32[6], pre32[7],
                            pre32[8], pre32[9], pre32[10], pre32[11],
                            pre32[12], pre32[13], pre32[14], pre32[15],
                            pre32[16], pre32[17], pre32[18], pre32[19],
                            pre32[20], pre32[21], pre32[22], pre32[23],
                            pre32[24], pre32[25], pre32[26], pre32[27],
                            pre32[28], pre32[29], pre32[30], pre32[31]);
                }
                /* run 413/414/418: the node-release fault (rbx<0x1000,
                 * the low page NOT PRESENT).  Run 423 overturned the
                 * rationale: the "bv=0" the VEHDEL log prints is read
                 * from fp+0x200 BEFORE the delivery (vehd_deliver
                 * sigreturns into the KUED — the log cannot know the
                 * result), and run 412 proves the bc3 delivery was
                 * HANDLED (one VEHDEL, then the flow reached raw=55):
                 * the 0xac node ptr is exception-based control flow BY
                 * DESIGN and the DRM's own handler expects the fault.
                 * C5SKIP (417-422) suppressed the delivery, the flow
                 * fell into the VMP interpreter and wedged on the d4
                 * (the trap chain = empty sentinels — the registration
                 * never ran because THIS handler never ran).  The skip
                 * is now env-gated OFF by default; D2_C5SKIP=1 restores
                 * the old behavior for A/B runs. */
                if (!g_c5skip_off &&
                    rip >= 0x140000000ULL && rip < 0x148226000ULL &&
                    (u64)uc->uc_mcontext.gregs[REG_RBX] < 0x1000ULL) {
                    static volatile u32 c5_reps;
                    u32 reps = __sync_fetch_and_add(&c5_reps, 1);
                    u8 ci[3] = { 0 };
                    int ilen = 0;
                    mem_peek(rip, ci, 3);
                    if (ci[0] == 0x48 && (ci[1] == 0x89 ||
                                          ci[1] == 0x8B) &&
                        (ci[2] >> 6) == 1)
                        ilen = 4;   /* mov r/m64,r64 / r64,r/m64 */
                    else if (ci[0] == 0x48 && (ci[1] == 0x89 ||
                                               ci[1] == 0x8B) &&
                             (ci[2] >> 6) == 0 &&
                             (ci[2] & 7) != 4 && (ci[2] & 7) != 5)
                        ilen = 3;   /* mod=00 [reg],reg / reg,[reg]
                                     * (run 437: the file-info wrapper
                                     * out store mov [rbx],rax at
                                     * 0x1480aff6b — rbx=0xac garbage
                                     * out ptr from the DRM gadget
                                     * chain; the query SUCCEEDED, only
                                     * the copy faulted; skip = wrapper
                                     * returns 1, the chain proceeds) */
                    else if (ci[0] == 0x48 && ci[1] == 0x83 &&
                             (ci[2] >> 6) == 1)
                        ilen = 5;   /* op r/m64, imm8 */
                    else if (ci[0] == 0xC6 && ci[1] == 0x83)
                        ilen = 7;   /* mov byte [rbx+disp32],imm8
                                     * (run 420: node epilogue store
                                     * mov byte [rbx+0x878],1 at
                                     * 0x1480b1be4 — undecoded, it fell
                                     * to vehd_deliver and the KUED's
                                     * bv=0 answer re-faulted it into a
                                     * 337k-delivery loop) */
                    else if ((ci[0] == 0x89 || ci[0] == 0x8B) &&
                             (ci[1] >> 6) == 0 &&
                             (ci[1] & 7) != 4 && (ci[1] & 7) != 5)
                        ilen = 2;   /* 32-bit mov [reg],reg / reg,[reg]
                                     * (run 439: the file-BASIC-info
                                     * wrapper out store mov [rbx],eax
                                     * at 0x1480afffa — rbx=r9 garbage
                                     * from the gadget chain; the query
                                     * SUCCEEDED and the rsi/rdi out
                                     * stores landed fine; skip = the
                                     * wrapper returns 1) */
                    else if ((ci[0] == 0x89 || ci[0] == 0x8B) &&
                             (ci[1] >> 6) == 1)
                        ilen = 3;   /* 32-bit mov [reg+disp8],... */
                    if (ilen) {
                        /* run 421: fabricate the loaded value too.  A
                         * skipped 48 8B load leaves the DEST register
                         * stale — in the node function the stale rcx
                         * (the node ptr 0xa8) made
                         *   lea rax,[rcx-1]; cmp rax,-3; ja
                         * fall through into the release call at
                         * 0x1480b1bd5, whose deep dispatch (rax=0x2b)
                         * stormed the wine impl and wrecked the frame
                         * (STUCKPARK via the encoded-ret derail).
                         * Writing 0 to the dest = "node already
                         * freed": the branch goes TAKEN (rcx-1 > -3
                         * unsigned), the release call is skipped, and
                         * the epilogue returns on the intact frame. */
                        if (ci[0] == 0x48 && ci[1] == 0x8B) {
                            static const int reg2greg[8] = {
                                REG_RAX, REG_RCX, REG_RDX, REG_RBX,
                                REG_RSP, REG_RBP, REG_RSI, REG_RDI
                            };
                            unsigned reg = (ci[2] >> 3) & 7;
                            uc->uc_mcontext.gregs[reg2greg[reg]] = 0;
                        } else if (ci[0] == 0x8B) {
                            /* 32-bit load (no REX): modrm at ci[1] */
                            static const int reg2greg[8] = {
                                REG_RAX, REG_RCX, REG_RDX, REG_RBX,
                                REG_RSP, REG_RBP, REG_RSI, REG_RDI
                            };
                            uc->uc_mcontext.gregs[
                                reg2greg[(ci[1] >> 3) & 7]] = 0;
                        }
                        uc->uc_mcontext.gregs[REG_RIP] =
                            (greg_t)(rip + ilen);
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-segv: C5SKIP #%u rip=%llx "
                                "-> %llx rbx=%llx (node op skipped)\n",
                                (int)getpid(), reps + 1,
                                (unsigned long long)rip,
                                (unsigned long long)(rip + ilen),
                                (unsigned long long)
                                (u64)uc->uc_mcontext.gregs[REG_RBX]);
                        return;
                    }
                }
                /* run 427: the node-release handler is ONE-SHOT.  The
                 * FIRST delivery at a site is handled (runs 412/424:
                 * one VEHDEL then the flow advanced to lpad #1); the
                 * node function is called again for the next node, the
                 * fault repeats at the SAME rip, and the second+
                 * delivery declines forever (run 427: 750k VEHDELs at
                 * 1480b1bc3, same frame).  Deliver once per site; on a
                 * repeat fault skip the op (the old C5SKIP decode). */
                {
                    static struct { u64 rip; u32 n; } d5tab[16];
                    int found = -1;
                    for (int di = 0; di < 16; di++)
                        if (d5tab[di].rip == rip) { found = di; break; }
                    if (found < 0)
                        for (int di = 0; di < 16; di++)
                            if (!d5tab[di].rip) { found = di; break; }
                    u32 dn = (found >= 0) ? ++d5tab[found].n : 1;
                    if (dn >= 2) {
                        u8 ci[3] = { 0 };
                        int ilen = 0;
                        mem_peek(rip, ci, 3);
                        if (ci[0] == 0x48 && (ci[1] == 0x89 ||
                                              ci[1] == 0x8B) &&
                            (ci[2] >> 6) == 1)
                            ilen = 4;
                        else if (ci[0] == 0x48 && (ci[1] == 0x89 ||
                                                   ci[1] == 0x8B) &&
                                 (ci[2] >> 6) == 0 &&
                                 (ci[2] & 7) != 4 && (ci[2] & 7) != 5)
                            ilen = 3;   /* mod=00 [reg],reg form (run
                                         * 437: aff6b out store) */
                        else if (ci[0] == 0x48 && ci[1] == 0x83 &&
                                 (ci[2] >> 6) == 1)
                            ilen = 5;
                        else if (ci[0] == 0xC6 && ci[1] == 0x83)
                            ilen = 7;
                        else if ((ci[0] == 0x89 || ci[0] == 0x8B) &&
                                 (ci[1] >> 6) == 0 &&
                                 (ci[1] & 7) != 4 && (ci[1] & 7) != 5)
                            ilen = 2;   /* 32-bit mov [reg],reg (run
                                         * 439: afffa out store) */
                        else if ((ci[0] == 0x89 || ci[0] == 0x8B) &&
                                 (ci[1] >> 6) == 1)
                            ilen = 3;   /* 32-bit mov [reg+disp8],... */
                        if (ilen) {
                            if (ci[0] == 0x48 && ci[1] == 0x8B) {
                                static const int r2g[8] = {
                                    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
                                    REG_RSP, REG_RBP, REG_RSI, REG_RDI
                                };
                                uc->uc_mcontext.gregs[
                                    r2g[(ci[2] >> 3) & 7]] = 0;
                            } else if (ci[0] == 0x8B) {
                                static const int r2g[8] = {
                                    REG_RAX, REG_RCX, REG_RDX, REG_RBX,
                                    REG_RSP, REG_RBP, REG_RSI, REG_RDI
                                };
                                uc->uc_mcontext.gregs[
                                    r2g[(ci[1] >> 3) & 7]] = 0;
                            }
                            uc->uc_mcontext.gregs[REG_RIP] =
                                (greg_t)(rip + ilen);
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-segv: C5SKIP2 #%u "
                                    "rip=%llx -> %llx (delivery #%u "
                                    "declined; op skipped)\n",
                                    (int)getpid(), dn, (unsigned long long)
                                    rip, (unsigned long long)(rip + ilen),
                                    dn - 1);
                            return;
                        }
                    }
                }
                /* run 431: the DRM's unhandled-exception decline block
                 * (0x147ec98f4) calls the decline callee at
                 * 0x148071110; for some delivered exceptions that
                 * callee itself faults (c0000005 at 0x148071865), and
                 * delivering THAT recurses — each delivery declines
                 * into the same callee, faults again, nests ~0x1fc0
                 * deeper — until the stack dies (run 431: 1024+
                 * VEHDELs, game gone ~26s).  A fault with rip inside
                 * the decline callee is machinery breakage, never DRM
                 * control flow: never deliver it — unwind one frame
                 * (rip=[rsp], rsp+=8) so the decline block resumes
                 * after its call; unreadable ra falls through to the
                 * stuck-loop detector. */
                /* Run 444: the DRM VEH ACCEPTED the fabricated 80000004
                 * (D4DB) — but its accepted-3/4 arm (both codes je
                 * 0x147ec80d2) unconditionally calls two TRACE emitters
                 * the DRM leaves encrypted under wine: 0x147e818a8
                 * ("VM04/VM05 : <field>" strings, 3 call sites in the
                 * arm) and 0x147e82804 (same emit-then-scrub shape, 3
                 * sites).  Windows decrypts them before the first DR
                 * delivery; nothing under wine ever reached them before
                 * D4DB, so executing the encrypted bytes faults (the
                 * emitter's 'e7 d2' OUT at 0x147e818a9 -> #GP; 82804's
                 * garbage data reads) and the VEH decline path
                 * (0x147ec97a3) with its state byte 1 (anti-debug
                 * freeze, set on the first decline via 0x147ed0204)
                 * returns EXCEPTION_CONTINUE_EXECUTION without touching
                 * the context — 1.4M+ VEHDEL refault storm, same
                 * (rip,rsp,[rsp]) forever.  Both emitters are pure
                 * trace output: the return value is ignored at all six
                 * call sites (each followed by lea+0x1480bb1fc
                 * zero-scrub of the just-emitted field), so a fault
                 * with rip inside the blob whose [rsp] return address
                 * is inside the VEH body (0x147ec7c00-0x147ec9950) is
                 * that machinery class: emulate the call's return
                 * (rip=[rsp], rsp+=8, rax=0) and the arm proceeds to
                 * its scrub + nested-key block.  D2_NOD4EMIT=1 restores
                 * the plain delivery. */
                if (!g_nod4emit && rip >= 0x147e00000ULL &&
                    rip < 0x148100000ULL) {
                    u64 rsp3 = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 nra = 0;
                    if (rsp3 > 0x10000ULL && rsp3 < 0x800000000000ULL &&
                        mem_peek(rsp3, &nra, 8) &&
                        nra >= 0x147ec7c00ULL && nra < 0x147ec9950ULL) {
                        static volatile u32 emit_skips;
                        u32 en = __sync_fetch_and_add(&emit_skips, 1);
                        if (en < 20 || (en & 255) == 0)
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-segv: D4EMIT #%u rip=%llx "
                                    "rsp=%llx ra=%llx (encrypted VEH "
                                    "trace helper, unwound)\n",
                                    (int)getpid(), en + 1,
                                    (unsigned long long)rip,
                                    (unsigned long long)rsp3,
                                    (unsigned long long)nra);
                        uc->uc_mcontext.gregs[REG_RAX] = 0;
                        uc->uc_mcontext.gregs[REG_RSP] =
                            (greg_t)(rsp3 + 8);
                        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)nra;
                        return;
                    }
                }
                if (rip >= 0x148071110ULL && rip < 0x148071b00ULL) {
                    static volatile u32 dclskips;
                    u32 dcn = __sync_fetch_and_add(&dclskips, 1);
                    u64 nra = 0;
                    u64 rsp2 = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    int have_ra =
                        rsp2 > 0x10000ULL && rsp2 < 0x800000000000ULL &&
                        mem_peek(rsp2, &nra, 8);
                    if (dcn < 20 || (dcn & 255) == 0)
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-segv: DCLSKIP #%u rip=%llx "
                                "rsp=%llx ra=%llx (decline-callee "
                                "fault, %s)\n",
                                (int)getpid(), dcn + 1,
                                (unsigned long long)rip,
                                (unsigned long long)rsp2,
                                (unsigned long long)nra,
                                have_ra ? "unwound" : "ra unreadable");
                    if (have_ra) {
                        uc->uc_mcontext.gregs[REG_RSP] =
                            (greg_t)(rsp2 + 8);
                        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)nra;
                        return;
                    }
                }
                if (vehd_deliver(uc, rip, 0xc0000005, 2, i0, addr))
                    return;
            }
        }
        u64 n = __sync_fetch_and_add(&g_segv_fwdcnt, 1);
        /* stuck-loop detector (run 125: the healed thread escaped into
         * ntdll.so and data-faulted at the same (rip,addr) 19 billion
         * times — wine's handler returns, the instruction re-faults).
         * Any fault that repeats at the SAME (rip,addr) 256+ times in a
         * row is a derailment in wine code: heal it like a wild jump. */
        if ((u64)rip == s_rip && (u64)addr == s_addr) {
            if (++s_run >= 256 && g_engine_page) {
                /* run 419: STORMWALK.  The deterministic stray dispatch
                 * (rax=0x2b, rdx=KUED, rcx=0 — runs 415-419) crashes
                 * INSIDE the wine impl (rip in ntdll.so, addr=0) and
                 * re-faults forever: the true return is buried under
                 * the impl's frame, derail_heal refuses (the ret slot
                 * holds the DRM's encrypted continuation), and
                 * STUCKPARK froze the boot thread (deny=0, state=0x0).
                 * Scan the stack window for the OUTERMOST live
                 * game-image code value (the dispatch's caller), resume
                 * there with rax=c000001c — abandon the dispatch, let
                 * the caller continue.  Park only if the scan finds
                 * nothing. */
                {
                    u64 rsp2 = (u64)uc->uc_mcontext.gregs[REG_RSP];
                    u64 last_k = 0, last_v = 0;
                    if (rsp2 > 0x10000ULL && rsp2 < 0x800000000000ULL) {
                        for (u64 k = 1; k <= 64; k++) {
                            u64 v = 0;
                            if (mem_peek(rsp2 + 8 * k, &v, 8) == 0)
                                break;
                            if (v >= 0x140000000ULL &&
                                v < 0x148226000ULL) {
                                last_k = k;
                                last_v = v;
                            }
                        }
                    }
                    if (last_k && last_k > 1) {
                        uc->uc_mcontext.gregs[REG_RAX] = 0xc000001cULL;
                        uc->uc_mcontext.gregs[REG_RSP] =
                            (greg_t)(rsp2 + 8 * (last_k + 1));
                        uc->uc_mcontext.gregs[REG_RIP] =
                            (greg_t)last_v;
                        s_run = 0;
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-segv: STORMWALK rip=%llx "
                                "addr=%llx rax=0x2b? -> %llx rsp+%llx "
                                "rax=c000001c (dispatch abandoned)\n",
                                (int)getpid(),
                                (unsigned long long)rip,
                                (unsigned long long)addr,
                                (unsigned long long)last_v,
                                (unsigned long long)(8 * (last_k + 1)));
                        return;
                    }
                }
                /* run 163 safety net: derail_heal has been refusing (or
                 * its runaway guard tripped) and the same fault keeps
                 * repeating — park the thread on the engine-page spin
                 * with a register snapshot, converting any future
                 * cascade into an observable parked state. */
                u64 pg = g_engine_page;
                u64 *pr = (u64 *)(pg + TDT_PARKREG);
                pr[0] = (u64)rip;  pr[1] = (u64)addr;
                pr[2] = (u64)uc->uc_mcontext.gregs[REG_RAX];
                pr[3] = (u64)uc->uc_mcontext.gregs[REG_RBX];
                pr[4] = (u64)uc->uc_mcontext.gregs[REG_RCX];
                pr[5] = (u64)uc->uc_mcontext.gregs[REG_RDX];
                pr[6] = (u64)uc->uc_mcontext.gregs[REG_RSP];
                s_run = 0;
                dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                        "[%d] gate-segv: STUCKPARK rip=%llx addr=%llx "
                        "rax=%llx rbx=%llx rcx=%llx rdx=%llx rsp=%llx "
                        "-> park %lx\n",
                        (int)getpid(), (unsigned long long)pr[0],
                        (unsigned long long)pr[1],
                        (unsigned long long)pr[2],
                        (unsigned long long)pr[3],
                        (unsigned long long)pr[4],
                        (unsigned long long)pr[5],
                        (unsigned long long)pr[6],
                        (unsigned long long)(pg + TDT_TAILPARK));
                {   /* gate-entry snapshot (glog slots): the dispatch frame
                     * that led into the faulting syscall */
                    static const char *gl[7] = {
                        "ret", "arg5", "rdx", "r9", "r10", "r8", "ssn" };
                    static const char *g2[7] = {
                        "rsp", "r10", "rdx", "r9", "r8", "rawval", "r15" };
                    for (int gi = 0; gi < 7; gi++) {
                        u64 gv = *(volatile u64 *)(pg + TDT_GLOG + 8 * gi);
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "  GLOG %s=%llx\n", gl[gi],
                                (unsigned long long)gv);
                    }
                    for (int gi = 0; gi < 7; gi++) {
                        u64 gv = *(volatile u64 *)(pg + TDT_G2LOG + 8 * gi);
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "  G2LOG %s=%llx\n", g2[gi],
                                (unsigned long long)gv);
                    }
                }
                uc->uc_mcontext.gregs[REG_RIP] = pg + TDT_TAILPARK;
                return;
            }
            if (s_run >= 256 && derail_heal(uc, rip, addr, "STUCKFWD")) {
                s_run = 0;
                return;
            }
        } else {
            s_rip = rip;
            s_addr = addr;
            s_run = 0;
        }
        /* first 8 + power-of-2 milestones: a silent fwd storm (rip/addr
         * never logged) cost run 115 a full forensic reconstruction */
        if (n < 8 || (n & (n - 1)) == 0) {
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: FWD #%llu rip=%llx addr=%llx busy=%d page=%lx\n",
                    (int)getpid(), (unsigned long long)n,
                    (unsigned long long)rip, (unsigned long long)addr,
                    busy, (unsigned long long)page);
            if (n == 0) {
                /* first FWD = the derailment entry: full snapshot */
                u64 rsp0 = (u64)uc->uc_mcontext.gregs[REG_RSP];
                static const char *gn[17] = {
                    "R8","R9","R10","R11","R12","R13","R14","R15",
                    "RDI","RSI","RBP","RBX","RDX","RAX","RCX","RSP","RIP"};
                for (int gi = 0; gi < 17; gi++)
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "  FWD0 %s=%llx\n", gn[gi],
                            (unsigned long long)
                            uc->uc_mcontext.gregs[REG_R8 + gi]);
                for (int qi = -4; qi < 20; qi++) {
                    u64 sv = 0;
                    mem_peek(rsp0 + 8 * qi, &sv, 8);
                    dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                            "  FWD0 stk[%+d] %llx = %llx\n", qi * 8,
                            (unsigned long long)(rsp0 + 8 * qi),
                            (unsigned long long)sv);
                }
            }
        }
    }
    if (g_old_segv.sa_flags & SA_SIGINFO) {
        if (g_old_segv.sa_sigaction)
            g_old_segv.sa_sigaction(sig, info, uctx_);
        return;
    }
    if (g_old_segv.sa_handler == SIG_DFL || g_old_segv.sa_handler == SIG_IGN) {
        u64 pg = g_engine_page;
        if (sig == SIGSEGV && pg && uctx_) {
            /* run 153: the process died silently 12s after the spin
             * broke — a fault forwarded with the old handler reset to
             * SIG_DFL (the same tamper that zeroes the dispatcher save
             * area).  raise() then kills the whole process with no
             * dmesg record and no death-path log; the launcher only saw
             * exit(-11).  Park the faulting thread on the engine-page
             * spin loop instead: the process survives for forensics and
             * the beat loop keeps reporting.  A parked thread may hold
             * locks, but that beats an unobservable death. */
            u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: FATALFWD park rip=%llx -> %lx "
                    "(old handler SIG_DFL/IGN)\n",
                    (int)getpid(), (unsigned long long)rip,
                    (unsigned long long)(pg + TDT_TAILPARK));
            uc->uc_mcontext.gregs[REG_RIP] = pg + TDT_TAILPARK;
            return;
        }
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    g_old_segv.sa_handler(sig);
}

/* SIGILL twin for the tail-patch race: with the single e9-rel32 patch,
 * the only reachable #UD is at P+4 — rel32's top byte (0x27 for the
 * engine stub), hit by a thread that was inside the notq (P..P+3) when
 * the write landed.  State: notq ran, xchg did NOT — [rsp] = ~R (the
 * NOT of the real thicket return), r15 = the thicket's original r15.
 * The full dance's net effect is exact: rip = ~[rsp], rsp += 8; rax
 * keeps the tripwire's -ENOSYS and r15 is untouched.  Any other tail
 * rip is torn-write debris: park the thread on the engine-page spin
 * (observable, alive) instead of dying by ILL. */
/* ---- game #UD -> Wine PE-side exception delivery (run 217 fix) ----
 * The unix-side delivery (wine sigill_handler -> setup_raise_exception)
 * sizes its exc frame as rsp - ((rsp - 0x5c0 - xstate_size) & ~63) ~= rsp
 * - 0x798 here, but the kernel's SIGILL sigframe on this host is only
 * ~0x620 deep, so the frame overlaps the handler's own struct xcontext
 * tail; the rep movsq context copy clobbers XState.Offset before
 * xstate_from_context reads it and the #GP parks the thread in
 * NtGetContextThread forever (run 217, pid 2405215).  Wine master has
 * the same formula — a host layout mismatch, not an upstream bug.
 *
 * Bypass: build the exact exc_stack_layout the PE side expects
 * (context 0x000, context_ex 0x4d0, rec 0x4f0, machine_frame 0x590,
 * xstate blob 0x5c0) on the game stack below the sigframe, switch rsp
 * and call KiUserExceptionDispatcher.  The live ntdll.dll entry
 * (rva 0x10a90, run 217 disasm) reads rec=[rsp+0x4f0], ctx=[rsp] —
 * stack ABI, not rcx/rdx.  VEH -> SEH -> NtContinue then restores the
 * game without ever running the unix exc-frame math.  Frame placement
 * mirrors Wine's own (rsp-relative scratch, below the game rsp) so the
 * unwind chain runs on the real stack; 0x1000 of clearance keeps the
 * frame clear of the kernel sigframe, which stays intact for the
 * fall-through path.  Kill switch: D2_NOVEHDELIV. */
struct win_ctx_chunk { s32 off; u32 len; };
struct win_ctx_ex { struct win_ctx_chunk all, legacy, xstate; };

struct win_context {
    u64 home[6];                 /* 0x00: shadow-space target */
    u32 flags;                   /* 0x30 */
    u32 mxcsr;                   /* 0x34 */
    u16 cs, ds, es, fs, gs, ss;  /* 0x38 */
    u32 eflags;                  /* 0x44 */
    u64 dr[6];                   /* 0x48 dr0..dr7 */
    u64 rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
    u64 r8, r9, r10, r11, r12, r13, r14, r15;
    u64 rip;                     /* 0xf8 */
    u8  fltsave[0x200];          /* 0x100: XSAVE_FORMAT */
    u8  vector[0x1a0];           /* 0x300 */
    u64 vec_ctl, dbg_ctl, lb_to, lb_from, le_to, le_from;
};
typedef char win_context_size_ok[sizeof(struct win_context) == 0x4d0 ? 1 : -1];

struct win_exc_rec {
    u32 code, flags;
    u64 rec, addr;
    u32 nparams, pad;
    u64 info[15];
};
typedef char win_exc_rec_size_ok[sizeof(struct win_exc_rec) == 0x98 ? 1 : -1];

#define VEHD_CTX    0x000
#define VEHD_EX     0x4d0
#define VEHD_REC    0x4f0
#define VEHD_MFRAME 0x590
#define VEHD_XS     0x5c0
#define VEHD_CLEAR  0x1000   /* below-sigframe clearance */

static u64 g_kusd_ext;           /* KUSD XState.EnabledFeatures & ~3 */
static u32 g_kusd_xsize;         /* xstate component size (Size - 0x200) */
static u64 g_kusd_alignf;        /* KUSD XState.AlignedFeatures */
static u32 g_kusd_compact;       /* CompactionEnabled */
static u64 g_kusd_foff[16], g_kusd_fsize[16];

/* KUSD XState table (0x7ffe03d8, verified live run 217: EnabledFeatures
 * 0x1f, Size 0x3c0, CompactionEnabled 1, Features[2] YMM off 0x240). */
static void vehd_read_kusd(void)
{
    volatile u8 *k = (volatile u8 *)0x7ffe0000ull;
    u64 ena = *(volatile u64 *)(k + 0x3d8);
    u32 size = *(volatile u32 *)(k + 0x3e8);
    u32 bits = *(volatile u32 *)(k + 0x3ec);
    if ((ena & 3) != 3 || size < 0x240 || size > 0x2000)
        return;
    for (int i = 0; i < 16; i++) {
        g_kusd_foff[i] = *(volatile u32 *)(k + 0x3f0 + 8 * i);
        g_kusd_fsize[i] = *(volatile u32 *)(k + 0x3f4 + 8 * i);
    }
    g_kusd_ext = ena & ~(u64)3 & 0xffffULL;   /* sizes known to bit 15 */
    g_kusd_xsize = size - 0x200;
    g_kusd_alignf = *(volatile u64 *)(k + 0x5f8);
    g_kusd_compact = (bits >> 1) & 1;
}

/* Locate the PE image base + KiUserExceptionDispatcher.  Raw syscalls
 * only: this runs from the SIGILL path until the beat loop wins the
 * race, and stdio/malloc are not signal-safe. */
static void vehd_resolve(void)
{
    static char maps[1 << 18];
    static const char kname[] = "KiUserExceptionDispatcher";
    int fd, n, off = 0;
    u64 base = 0;

    if (g_kued)
        return;
    fd = open("/proc/self/maps", O_RDONLY);
    if (fd < 0)
        return;
    while (off < (int)sizeof(maps) - 1 &&
           (n = read(fd, maps + off, sizeof(maps) - 1 - off)) > 0)
        off += n;
    close(fd);
    maps[off] = 0;
    for (char *p = maps; p && *p; ) {
        char *eol = strchr(p, '\n');
        u64 a, b;
        if (eol) *eol = 0;
        if (strstr(p, "x86_64-windows/ntdll.dll") &&
            sscanf(p, "%lx-%lx", &a, &b) == 2 &&
            (!base || a < base))
            base = a;
        p = eol ? eol + 1 : NULL;
    }
    if (!base)
        return;
    {
        u32 lfanew = *(volatile u32 *)(base + 0x3c);
        u64 opt = base + lfanew + 0x18;
        u64 exp;
        u32 nnames;
        if (lfanew < 0x40 || lfanew > 0x1000 ||
            *(volatile u16 *)opt != 0x20b)
            return;
        exp = base + *(volatile u32 *)(opt + 0x70);
        nnames = *(volatile u32 *)(exp + 0x18);
        if (nnames > 0x20000)
            return;
        u64 aof = base + *(volatile u32 *)(exp + 0x1c);
        u64 aon = base + *(volatile u32 *)(exp + 0x20);
        u64 aoo = base + *(volatile u32 *)(exp + 0x24);
        for (u32 i = 0; i < nnames; i++) {
            const volatile char *np = (const volatile char *)
                (base + *(volatile u32 *)(aon + 4 * (u64)i));
            int j;
            for (j = 0; kname[j]; j++)
                if (np[j] != kname[j])
                    break;
            if (kname[j] || np[j])
                continue;
            u16 ord = *(volatile u16 *)(aoo + 2 * (u64)i);
            u32 frva = *(volatile u32 *)(aof + 4 * (u64)ord);
            if (frva)
                g_kued = base + frva;
            break;
        }
    }
    if (g_kued) {
        vehd_read_kusd();
        LOGF("veh-deliv armed: kued=%llx kusd ext=%llx xsize=%x compact=%u",
             (unsigned long long)g_kued, (unsigned long long)g_kusd_ext,
             g_kusd_xsize, g_kusd_compact);
    }
}

/* Wine's copy_xstate (dlls/ntdll/unix/system.c), verbatim against the
 * KUSD tables; src = the kernel sigframe xsave header (standard
 * offsets, xcomp_bv 0 on this host — verified live), dst = the compact
 * blob appended to the delivered frame. */
static int vehd_next_off(int off, u64 comp, int idx)
{
    u64 fm = 1ULL << idx;
    if (!comp)
        return (int)g_kusd_foff[idx + 1] - 0x200;
    if (comp & fm) off += (int)g_kusd_fsize[idx];
    if (g_kusd_alignf & (fm << 1)) off = (off + 63) & ~63;
    return off;
}

static void vehd_copy_xstate(u8 *dst, u8 *src, u64 mask)
{
    u64 scom = *(volatile u64 *)(src + 8);
    u64 dcom = *(volatile u64 *)(dst + 8);
    mask &= g_kusd_ext & *(volatile u64 *)src;
    if (scom) mask &= scom;
    if (dcom) mask &= dcom;
    *(volatile u64 *)dst = (*(volatile u64 *)dst & ~g_kusd_ext) | mask;
    mask >>= 2;
    int soff = 0x40, doff = 0x40, i = 2;
    while (1) {
        if (mask & 1)
            memcpy(dst + doff, src + soff, (size_t)g_kusd_fsize[i]);
        if (!(mask >>= 1) || i >= 14) break;
        soff = vehd_next_off(soff, scom, i);
        doff = vehd_next_off(doff, dcom, i);
        i++;
    }
}

/* Run 443 decode (the DRM VEH body at 0x147ec7c00, target of the
 * 0x147ec0058 entry jmp): the 0x80000003/0x80000004 branch never reads
 * the opmap — it runs guard [0x14b3128e0] -> desc-cell DR fixup ->
 * "VM04 : " telemetry -> nested-key block (0x147ec8392) -> DR consume
 * at 0x147ec851b (ctx Dr7=0x400, Dr6 B-bits cleared, Dr0-3 zeroed) ->
 * fabricated marker context (rip=0, rsp=rbp) -> the DRM's own context
 * post-processor 0x1480b08a0 repairs the continuation before the VEH
 * returns.  The pipeline is CONTEXT-driven: the VEH validates Dr6 & 0x3ff
 * and rip-vs-Dr0-3 at 0x147ec84d4-84fb, but the code match alone routes
 * to the same consume.  So a fabricated #DB delivery replicates the
 * Windows hit state without any real debug registers (which wine cannot
 * write on syscall resume anyway — sigreturn restores none).  The d4
 * canaries are the DR-pipeline sites: on Windows Dr0-3 sit on them, the
 * #DB fires before the d4 executes, and the VEH consumes the hit; on
 * wine we fabricate that #DB at the site.  dr[6] layout: dr[0]=Dr0
 * (ctx+0x48) ... dr[3]=Dr3, dr[4]=Dr6 (0x68), dr[5]=Dr7 (0x70). */
static volatile u64 g_vehd_dr0, g_vehd_dr6, g_vehd_dr7;
static volatile int g_vehd_drs;   /* armed by the d4 path, consumed once */
/* run 445: post-D4DB second-phase chance — the acceptance resumes AT the
 * site, the d4 re-executes (#UD), and THAT trap must reach the VEH's
 * opmap branch (c000001d) once instead of D4SKIP.  Set by the D4DB block,
 * consumed by the d4tab skip branch. */
static volatile u64 g_d4c1d_rip;
static volatile int g_d4c1d_arm;

/* Rewrites the sigframe to resume at KiUserExceptionDispatcher over the
 * frame; the kernel's sigreturn performs the switch, which restores the
 * signal mask (a raw rsp switch would leave SIGILL blocked for the
 * thread's lifetime) and the handler-exit flag state exactly as wine's
 * own setup_raise_exception flow does.  Run 218: the raw-call variant
 * entered the dispatcher (VEHDEL #0, same rip as the 217 park) and the
 * process died _exit(0) 1ms later — reverted to the sigreturn
 * mechanism.  Returns 1 when the sigframe was rewritten; 0 = skip,
 * caller falls through to the old path.  Run 219: after the SIGILL
 * deliveries the game ran its VMP section demap/remap cycle — SIGSEGV
 * self-reads at a game rip that lpcemu forwarded to wine's STILL-broken
 * unix delivery (32768 FWDs -> STUCKPARK).  Game-image SIGSEGVs now
 * deliver the same way as c0000005 with the kernel error/CR2 params. */
static int vehd_deliver(ucontext_t *uc, u64 rip, u32 code, u32 nparams,
                        u64 info0, u64 info1)
{
    static volatile u64 g_vehd_cnt;
    greg_t *g = uc->uc_mcontext.gregs;
    u8 *fp = (u8 *)uc->uc_mcontext.fpregs;
    u64 grsp = (u64)g[REG_RSP];
    u64 fr;
    struct win_context *ctx;
    struct win_ctx_ex *ce;
    struct win_exc_rec *rec;

    if (!g_kued)
        return 0;       /* no-xsave hosts deliver with g_kusd_xsize==0 */
    if (grsp <= 0x100000ULL || grsp >= 0x800000000000ULL)
        return 0;
    fr = (grsp - VEHD_CLEAR - 0x780) & ~63ULL;
    ctx = (struct win_context *)(fr + VEHD_CTX);
    ce = (struct win_ctx_ex *)(fr + VEHD_EX);
    rec = (struct win_exc_rec *)(fr + VEHD_REC);
    /* BOTH VEHDEL fields log BEFORE the frame build: dprintf's stack
     * usage dips ~0x1300 below the faulting rsp and splashes straight
     * into the rec area at fr+0x4f0 (offline rig d2_sigret_test.c:
     * log-after-build delivered REC-CLOBBERED — every delivery handed
     * dispatch_exception a garbage ExceptionRecord, run 218's _exit(0)
     * and runs 221-239's unhandled-exception deaths are explained by
     * it; log-before-build delivers REC-CLEAN).  The memset below
     * wipes the splash.  [rsp] = the #UD/c5 caller at the faulting
     * rsp.  efl is the value the rewrite will leave on the sigcontext
     * (TF|DF|AC cleared).  One bump per delivery (was two). */
    {
        u64 n = __sync_fetch_and_add(&g_vehd_cnt, 1);
        if (n < 20 || (n & 1023) == 0) {
            u64 ra = 0;
            u64 efl = (u64)g[REG_EFL] & ~(u64)(0x100 | 0x400 | 0x40000);
            mem_peek(grsp, &ra, 8);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-ill: VEHDEL #%llu code=%x rip=%llx rsp=%llx "
                    "[rsp]=%llx -> frame %llx kued=%llx bv=%llx efl=%llx\n",
                    (int)getpid(), (unsigned long long)n, code,
                    (unsigned long long)rip,
                    (unsigned long long)grsp,
                    (unsigned long long)ra,
                    (unsigned long long)fr,
                    (unsigned long long)g_kued,
                    (unsigned long long)
                    (fp && g_kusd_xsize ? *(volatile u64 *)(fp + 0x200)
                                        : 0),
                    (unsigned long long)efl);
        }
    }
    memset((void *)fr, 0, 0x780);

    ctx->rax = g[REG_RAX];   ctx->rcx = g[REG_RCX];
    ctx->rdx = g[REG_RDX];   ctx->rbx = g[REG_RBX];
    ctx->rsp = g[REG_RSP];   ctx->rbp = g[REG_RBP];
    ctx->rsi = g[REG_RSI];   ctx->rdi = g[REG_RDI];
    ctx->r8  = g[REG_R8];    ctx->r9  = g[REG_R9];
    ctx->r10 = g[REG_R10];   ctx->r11 = g[REG_R11];
    ctx->r12 = g[REG_R12];   ctx->r13 = g[REG_R13];
    ctx->r14 = g[REG_R14];   ctx->r15 = g[REG_R15];
    ctx->rip = g[REG_RIP];
    ctx->eflags = (u32)g[REG_EFL];
    if (g_vehtc_state == 1)
        g_vehtc_rsp = grsp;      /* D2_VEHTRACE: the delivery rsp the
                                  * trace's rsp gate checks against */
    {
        u64 csf = (u64)g[REG_CSGSFS];
        ctx->cs = csf & 0xffff;
        ctx->fs = (csf >> 32) & 0xffff;
        ctx->ss = (csf >> 48) & 0xffff;
        ctx->ds = ctx->es = ctx->gs = ctx->ss;   /* wine: ds64_sel */
    }
    if (g_vehd_drs) {
        g_vehd_drs = 0;          /* one shot: the d4 path re-arms it */
        ctx->dr[0] = g_vehd_dr0; /* Dr0 = the trap site (rip) */
        ctx->dr[4] = g_vehd_dr6; /* Dr6 = B0 hit shape 0xffff0ff1 */
        ctx->dr[5] = g_vehd_dr7; /* Dr7 = L0 enabled */
    }
    ce->legacy.off = -(s32)0x4d0;
    ce->legacy.len = 0x4d0;
    ce->all.off = -(s32)0x4d0;
    ctx->flags = 0x100003;       /* CONTROL|INTEGER; with FLOAT below this
                                  * is exactly 0x10000b = wine native
                                  * delivery (3 sites in x86_64-unix
                                  * ntdll.so write 0x10000b).  Run 242 sent
                                  * 0x10000f (SEGMENTS set); the DRM VEH was
                                  * called on every delivery (refcount
                                  * acquire/release, count oscillates 1-2)
                                  * and returned with the context unchanged
                                  * — an exact ContextFlags check is one
                                  * candidate reason it declined. */
    if (fp) {
        memcpy(ctx->fltsave, fp, 0x200);
        ctx->mxcsr = *(u32 *)(ctx->fltsave + 0x18);
        ctx->flags |= 0x100008;  /* FLOATING_POINT */
        if (g_kusd_xsize) {
            ce->xstate.off = VEHD_XS - VEHD_EX;  /* 0xf0 */
            ce->xstate.len = g_kusd_xsize;
            ce->all.len = 0x4d0 + ce->xstate.off + ce->xstate.len;
            *(volatile u64 *)(fr + VEHD_XS + 8) =
                g_kusd_compact ? (0x8000000000000000ULL | g_kusd_ext) : 0;
            vehd_copy_xstate((u8 *)fr + VEHD_XS, fp + 0x200,
                             *(volatile u64 *)(fp + 0x200));
            ctx->flags |= 0x100040;  /* XSTATE */
        } else {
            /* no extended xstate features on this CPU (KUSD XState all
             * zero — the qemu64-class model here has no xsave/AVX; the
             * old session-35 host did): wine context_init_xstate(NULL)
             * — FXSAVE copied, no blob, no XSTATE flag.  Run 241: the
             * old !g_kusd_xsize gate refused EVERY delivery on this
             * host (VEHDEL skip -> fwd -> STUCKPARK, dlseq froze at
             * 2271). */
            ce->xstate.off = 0;
            ce->xstate.len = 25;
            ce->all.len = 0x4d0 + 24;
        }
    } else {
        ce->xstate.off = 0;      /* wine context_init_xstate(NULL) */
        ce->xstate.len = 25;
        ce->all.len = 0x4d0 + 24;
    }
    rec->code = code;            /* c000001d #UD / c0000005 access */
    rec->flags = 0;
    rec->addr = rip;
    rec->nparams = nparams;
    rec->info[0] = info0;
    rec->info[1] = info1;
    *(volatile u64 *)(fr + VEHD_MFRAME) = rip;
    *(volatile u64 *)(fr + VEHD_MFRAME + 0x18) = grsp;
    /* switch via sigreturn: rip -> dispatcher, rsp -> frame; clear
     * single-step/direction/align on the RESUMED context (wine masks
     * these on the sigcontext, the delivered ctx keeps the raw EFlags
     * so NtContinue gives the game its own TF back for VMP traps). */
    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)(0x100 | 0x400 | 0x40000);
    if (g_vehtc_state == 1) {
        /* D2_VEHTRACE: TF in the LIVE sigcontext ONLY, set after the
         * mask above (the VMP-trap TF restore must not reach the VEH):
         * the Windows context record the VEH inspects keeps the clean
         * native eflags; stepping starts at the sigreturn. */
        uc->uc_mcontext.gregs[REG_EFL] |= (greg_t)0x100;
    }
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)fr;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)g_kued;
    return 1;
}

static struct sigaction g_our_ill, g_old_ill;

static void gate_ill_handler(int sig, siginfo_t *info, void *uctx_)
{
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx_;
    if (!uc)
        goto fwd;
    u64 rip = (u64)uc->uc_mcontext.gregs[REG_RIP];
    /* KUEDRAN: a #UD whose rip is inside KiUserExceptionDispatcher
     * itself.  Counted from the SIGILL side it means the sigreturn
     * restore of a vehd rewrite DID land (the dispatcher is executing)
     * — the run-240 mystery question.  Fall through: ntdll PE rips are
     * outside the game-image deliver range, so the tail/fwd paths
     * handle it. */
    if (g_kued && rip >= g_kued && rip < g_kued + 0x100) {
        static volatile u64 kuedran_ill;
        u64 n = __sync_fetch_and_add(&kuedran_ill, 1);
        if (n < 20 || (n & 1023) == 0) {
            u64 krsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
            u64 ra = 0;
            mem_peek(krsp, &ra, 8);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-ill: KUEDRAN #%llu ill rip=%llx rsp=%llx "
                    "[rsp]=%llx\n",
                    (int)getpid(), (unsigned long long)n,
                    (unsigned long long)rip, (unsigned long long)krsp,
                    (unsigned long long)ra);
        }
    }
    if (rip >= 0x140000000ULL && rip < 0x148226000ULL &&
        !g_novehdeliv) {
        /* GATESKIP (run 244): the DRM sprinkles single-byte invalid-
         * opcode traps (0x1f, 0x27 — both #UD in x86-64) with encrypted
         * payload blobs that its own VEH is supposed to decode.  Runs
         * 242/243 proved delivery works end-to-end (KUED ->
         * dispatch_exception -> the DRM VEH called on every delivery —
         * the node count is a refcount, acquire/release, not a call
         * counter) and the VEH still returns with the context
         * unchanged: 99K deliveries, rip never advances, dlseq walls
         * at ~202K.  .pdata is DRM-poisoned (all regions share one
         * bogus UnwindData at rva 0xa58ac9c), so SEH can't pick it up.
         * Run 244: skipping the first trap (0x147e8c0e4, +5) advanced
         * dlseq past the old wall (202334 > 202286).  Generalize: any
         * game-image #UD with an invalid-opcode trap byte, skip to the
         * first REX.W mov (48 89/48 8b) within 15 bytes — both
         * observed traps resume exactly there (trap 1: +5 `48 89 7c
         * 24 10`; trap 2: +12 `48 8b f8`).  For call-gate shape
         * ([rsp] = an image address) also store rbx at [rsp+8] — the
         * almost-certainly-stolen `mov [rsp+8],rbx` prologue store;
         * the shadow slot is caller-owned scratch, so the store is
         * safe even if the stolen instruction was something else. */
        {
            u64 t = 0;
            static const u8 traps[] = { 0x1f, 0x27, 0x2f, 0x37, 0x3f,
                                        0x60, 0x61, 0x9a, 0xce, 0xd4,
                                        0xd5, 0xd6, 0xea };
            if (mem_peek(rip, &t, 1)) {
                u8 b0 = (u8)t;
                int istrap = 0;
                for (unsigned ti = 0; ti < sizeof(traps); ti++)
                    if (b0 == traps[ti]) { istrap = 1; break; }
                if (istrap) {
                    u8 win[15] = { 0 };
                    int off = -1;
                    if (mem_peek(rip + 1, win, 15)) {
                        for (int i = 0; i + 1 < 15; i++)
                            if (win[i] == 0x48 &&
                                (win[i + 1] == 0x89 || win[i + 1] == 0x8b)) {
                                off = i + 1;
                                break;
                            }
                    }
                    if (off > 0) {
                        static volatile u64 g_gateskip;
                        u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
                        u64 ra = 0;
                        u64 n = __sync_fetch_and_add(&g_gateskip, 1);
                        if (mem_peek(rsp, &ra, 8) &&
                            ra >= 0x140000000ULL && ra < 0x148226000ULL)
                            *(volatile u64 *)(rsp + 8) =
                                (u64)uc->uc_mcontext.gregs[REG_RBX];
                        if (n < 20 || (n & 1023) == 0)
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-ill: GATESKIP #%llu rip=%llx "
                                    "op=%02x + %d rsp=%llx ra=%llx -> %llx\n",
                                    (int)getpid(),
                                    (unsigned long long)n,
                                    (unsigned long long)rip, b0, off,
                                    (unsigned long long)rsp,
                                    (unsigned long long)ra,
                                    (unsigned long long)(rip + off));
                        uc->uc_mcontext.gregs[REG_RIP] =
                            (greg_t)(rip + (u64)off);
                        return;
                    }
                    {
                        static volatile u64 g_gateskipmiss;
                        u64 n = __sync_fetch_and_add(&g_gateskipmiss, 1);
                        if (n < 20 || (n & 1023) == 0) {
                            u8 win2[15] = { 0 };
                            u64 w2 = 0;
                            mem_peek(rip + 1, win2, 15);
                            for (int i = 0; i < 15; i++)
                                w2 |= (u64)win2[i] << (i * 8);
                            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                    "[%d] gate-ill: GATESKIPMISS #%llu "
                                    "rip=%llx op=%02x win=%030llx\n",
                                    (int)getpid(),
                                    (unsigned long long)n,
                                    (unsigned long long)rip, b0,
                                    (unsigned long long)w2);
                        }
                    }
                }
            }
        }
        vehtc_arm(rip);              /* D2_VEHTRACE: arm the live-TF
                                      * trace before the first delivery */
        if (!g_kued)
            vehd_resolve();
        /* run 430: the d4 trap-pipeline handler is not reachable (the
         * trap chain = empty sentinels — the registration body never
         * populated the maps), so every delivery declines and the d4
         * re-executes forever (970k GATESKIPMISS).  Deliver ONCE per
         * site (the VEH's chance — the TF-stepping tracer is also
         * killed by the delivery's eflags mask, so one delivery keeps
         * it usable); on a repeat #UD skip the trap opcode (d4 ib =
         * 2 bytes) and let the flow continue into the VMP's real
         * instruction stream (the d4 is interleaved with live 0f85
         * jnes, unlike the pure-payload skip sites). */
        if (rip >= 0x140000000ULL && rip < 0x148226000ULL) {
            static struct { u64 rip; u32 n; } d4tab[16];
            int found = -1;
            for (int di = 0; di < 16; di++)
                if (d4tab[di].rip == rip) { found = di; break; }
            if (found < 0)
                for (int di = 0; di < 16; di++)
                    if (!d4tab[di].rip) { found = di; break; }
            u32 dn = (found >= 0) ? ++d4tab[found].n : 1;
            if (dn >= 2 && g_d4c1d_arm && g_d4c1d_rip == rip) {
                g_d4c1d_arm = 0;     /* run 445: the D4DB acceptance con-
                                      * sumed the fabricated #DB and the
                                      * VEH's resume-at-site semantics
                                      * re-executed the d4 — this #UD is
                                      * the opmap branch's input (map C
                                      * keyed by rip, refcount-gated
                                      * handler 0x147f9f90c).  Deliver it
                                      * ONCE; if map C lacks the key the
                                      * not-found path returns -1 (con-
                                      * tinue-exec) and the refault lands
                                      * here with the flag clear -> the
                                      * skip (bounded: one declined
                                      * delivery). */
                {
                    static volatile u32 d4c1d_cnt;
                    u32 cn = __sync_fetch_and_add(&d4c1d_cnt, 1);
                    if (cn < 20 || (cn & 1023) == 0)
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-ill: D4C1D #%u rip=%llx "
                                "(post-D4DB second phase -> c000001d "
                                "delivery)\n",
                                (int)getpid(), cn + 1,
                                (unsigned long long)rip);
                }
                /* deliver HERE, not by falling through: below sits the
                 * D4DB block, which sees the same d4 bytes with
                 * g_vehd_drs already consumed and would re-deliver
                 * 0x80000004 (accept -> resume-at-site -> refault ->
                 * re-arm -> loop forever, c000001d never reached) */
                if (vehd_deliver(uc, rip, 0xc000001d, 0, 0, 0))
                    return;
            } else if (dn >= 2) {
                u8 b[2] = { 0 };
                int len = 1;     /* 1-byte trap ops (1f/27/3f/60/...) —
                                  * run 431: the len=2 default skipped 2
                                  * bytes at 1-byte exe-region traps
                                  * (60/3f @ 0x144d642xx) and derailed
                                  * the flow into a c0000005 */
                if (mem_peek(rip, b, 2) && b[0] == 0xd4)
                    len = 2;     /* d4 ib (mem_peek returns 1/0, not a
                                  * length — run 431's `== 2` never
                                  * fired, skipping +2 over 1-byte
                                  * traps; run 432's len=1 default then
                                  * skipped +1 over the d4) */
                uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(rip + len);
                {
                    static volatile u32 d4skips;
                    u32 sn = __sync_fetch_and_add(&d4skips, 1);
                    if (sn < 20 || (sn & 1023) == 0)
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-ill: D4SKIP #%u rip=%llx -> "
                                "%llx (delivery #%u declined)\n",
                                (int)getpid(), sn + 1,
                                (unsigned long long)rip,
                                (unsigned long long)(rip + len), dn - 1);
                }
                return;
            }
        }
        /* Run 443: the d4 canaries are the DR-pipeline sites (the VEH
         * decode — see the g_vehd_dr* comment).  Deliver the FIRST #UD
         * at a d4 (d4 ib, 2 bytes) as 0x80000004 with the fabricated DR
         * context a Windows #DB would carry (Dr0=site, Dr6=B0, Dr7=L0):
         * the VEH's 3/4 branch consumes it, disarms the context DRs and
         * hands the continuation to its own post-processor.  Everything
         * else (1-byte traps, repeats) keeps the c000001d delivery +
         * D4SKIP backstop.  D2_NOD4DB=1 restores the old behavior. */
        {
            static volatile u32 d4db_cnt;
            u8 db[2] = { 0 };
            if (!getenv("D2_NOD4DB") && !g_vehd_drs &&
                mem_peek(rip, db, 2) && db[0] == 0xd4) {
                g_vehd_dr0 = rip;
                g_vehd_dr6 = 0xffff0ff1ULL;   /* #DB: B0 hit, B1-3 clean */
                g_vehd_dr7 = 0x401ULL;        /* L0+LE (the VEH's disarm
                                               * keeps 0x400 = LE) */
                g_vehd_drs = 1;
                g_d4c1d_rip = rip;            /* the re-executed d4 gets one
                                               * c000001d delivery (opmap
                                               * branch chance) */
                g_d4c1d_arm = 1;
                {
                    u32 n = __sync_fetch_and_add(&d4db_cnt, 1);
                    if (n < 20 || (n & 1023) == 0)
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-ill: D4DB #%u rip=%llx -> "
                                "80000004 dr0=rip dr6=ffff0ff1 dr7=401\n",
                                (int)getpid(), n + 1,
                                (unsigned long long)rip);
                }
                if (vehd_deliver(uc, rip, 0x80000004, 0, 0, 0))
                    return;
                g_vehd_drs = 0;   /* delivery skipped — unarm */
            }
        }
        if (vehd_deliver(uc, rip, 0xc000001d, 0, 0, 0))
            return;
        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                "[%d] gate-ill: VEHDEL skip rip=%llx kued=%llx — fwd\n",
                (int)getpid(), (unsigned long long)rip,
                (unsigned long long)g_kued);
    }
    for (int ti = 0; ti < g_tail_nslot; ti++) {
        u64 S = g_tail_slot[ti];
        if (rip < S || rip >= S + 8)
            continue;
        u64 rsp = (u64)uc->uc_mcontext.gregs[REG_RSP];
        u64 nR = 0;
        if (rip == S + 4 && rsp > 0x10000ULL && rsp < 0x800000000000ULL &&
            mem_peek(rsp, &nR, 8)) {
            u64 R = ~nR;
            if (R >= 0x140000000ULL && R < 0x148226000ULL) {
                uc->uc_mcontext.gregs[REG_RSP] = (greg_t)(rsp + 8);
                uc->uc_mcontext.gregs[REG_RIP] = (greg_t)R;
                {
                    u64 n = __sync_fetch_and_add(&g_segv_fixcnt, 1);
                    if (n < 20 || (n & 1023) == 0)
                        dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                                "[%d] gate-segv: fix #%llu TAILRACE-ILL "
                                "rip=%llx -> %llx rsp=%llx rax=%llx\n",
                                (int)getpid(), (unsigned long long)n,
                                (unsigned long long)rip,
                                (unsigned long long)R,
                                (unsigned long long)(rsp + 8),
                                (unsigned long long)
                                (u64)uc->uc_mcontext.gregs[REG_RAX]);
                }
                return;
            }
        }
        if (g_tail_heal && g_engine_page) {
            uc->uc_mcontext.gregs[REG_RIP] =
                (greg_t)(g_engine_page + TDT_TAILPARK);
            dprintf(g_segv_fd < 0 ? 2 : g_segv_fd,
                    "[%d] gate-segv: TAILRACE-ILL park rip=%llx -> %lx\n",
                    (int)getpid(), (unsigned long long)rip,
                    (unsigned long long)(g_engine_page + TDT_TAILPARK));
            return;
        }
        break;
    }
fwd:
    if (g_old_ill.sa_flags & SA_SIGINFO) {
        if (g_old_ill.sa_sigaction)
            g_old_ill.sa_sigaction(sig, info, uctx_);
        return;
    }
    if (g_old_ill.sa_handler == SIG_DFL || g_old_ill.sa_handler == SIG_IGN) {
        sigaction(SIGILL, &g_old_ill, NULL);
        return;                      /* re-executes and dies as before */
    }
    g_old_ill.sa_handler(sig);
}

static struct sigaction g_our_sa;

/* Re-assert our handler: it must be installed AFTER wine's ntdll signal
 * init (an early install is silently overwritten — run 80: trap dead,
 * old handler captured as (nil)).  Cheap enough to run every beat. */
static void gate_segv_reassert(void)
{
    struct sigaction cur;
    if (g_our_ill.sa_sigaction) {
        if (sigaction(SIGILL, &g_our_ill, &cur) == 0 &&
            cur.sa_sigaction != gate_ill_handler) {
            if (g_old_ill.sa_sigaction != cur.sa_sigaction)
                LOGF("gate-segv: ill trap (re)armed, old handler %p",
                     (void *)(uintptr_t)cur.sa_sigaction);
            g_old_ill = cur;
        }
    }
    if (g_our_trap.sa_sigaction) {
        struct sigaction curt;
        if (sigaction(SIGTRAP, &g_our_trap, &curt) == 0 &&
            curt.sa_sigaction != gate_trap_handler) {
            if (g_old_trap.sa_sigaction != curt.sa_sigaction &&
                (curt.sa_sigaction || curt.sa_handler))
                LOGF("gate-segv: trap trap (re)armed, old handler %p",
                     (void *)(uintptr_t)curt.sa_sigaction);
            g_old_trap = curt;
        }
    }
    if (!g_our_sa.sa_sigaction)
        return;
    if (sigaction(SIGSEGV, &g_our_sa, &cur) == 0 &&
        cur.sa_sigaction != gate_segv_handler) {
        if (g_old_segv.sa_sigaction != cur.sa_sigaction)
            LOGF("gate-segv: trap (re)armed, wine handler %p",
                 (void *)(uintptr_t)cur.sa_sigaction);
        g_old_segv = cur;
    }
}

static void gate_segv_install(void)
{
    static int done;
    if (done || !g_log)
        return;
    done = 1;
    memset(&g_our_sa, 0, sizeof(g_our_sa));
    g_our_sa.sa_sigaction = gate_segv_handler;
    g_our_sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&g_our_sa.sa_mask);
    g_segv_fd = fileno(g_log);
    memset(&g_our_ill, 0, sizeof(g_our_ill));
    g_our_ill.sa_sigaction = gate_ill_handler;
    g_our_ill.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&g_our_ill.sa_mask);
    memset(&g_our_trap, 0, sizeof(g_our_trap));
    g_our_trap.sa_sigaction = gate_trap_handler;
    g_our_trap.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&g_our_trap.sa_mask);
    g_novehdeliv = getenv("D2_NOVEHDELIV") != NULL;
    g_nod4emit = getenv("D2_NOD4EMIT") != NULL;
    g_c5skip_off = getenv("D2_C5SKIP") == NULL;   /* run 423: default OFF */
    gate_segv_reassert();
}

/* ---- raw-syscall tripwire (seccomp, RET_ERRNO) ----
 * Run 84: all three attempts died silently ~2s after /proc/pid/mem went
 * EACCES — no seh exception, no wine-path terminate (the interpose never
 * logged a caller), no dmesg entry.  The remaining self-destruct paths
 * are raw syscalls issued outside every hooked code path.  A seccomp
 * filter returns -EPERM for the suspects so the game survives its own
 * kill attempt and keeps running.
 * Session 19: RET_TRAP is UNUSABLE on this kernel (6.17.0-42: the SIGSYS
 * handler is never run — verified with d2_sigsys_test5) and exit/exit_
 * group must NOT be filtered (they killed our own returning threads in
 * runs 92-98).  Everything is signal-free ERRNO now.
 * Installed ONLY in the game process (preinstall thread, image MZ seen):
 * the filter is immutable and inherits across exec while children re-exec
 * — with exit traps gone the inherited filter is benign for the fake
 * lsass children too (their own exits just work; the DUMPABLE/SECCOMP/
 * SIGKILL denials are lost across their execve, which is fine). */
static volatile u64 g_sigsys_cnt;

static void gate_sigsys_handler(int sig, siginfo_t *si, void *uctx_)
{
    (void)sig;
    static volatile int busy;
    ucontext_t *uc = (ucontext_t *)uctx_;
    greg_t *gr = uc->uc_mcontext.gregs;
    long nr = si->si_syscall;
    u64 site = (u64)(uintptr_t)si->si_call_addr;
    int fd = g_segv_fd < 0 ? 2 : g_segv_fd;
    u64 n = __sync_fetch_and_add(&g_sigsys_cnt, 1);
    int logit = (n < 20 || (n & 255) == 0);

    /* seccomp SIGSYS delivers rip = insn+2, i.e. already past the syscall
     * (si_call_addr == the same address); never adjust rip — verified in
     * d2_tripwire_test: adjusting by 2 resumes inside the caller's cmp
     * and SIGILLs the process */

    if (busy) {                        /* never reenter the logger */
        gr[REG_RAX] = (greg_t)(long)-EPERM;
        return;
    }
    busy = 1;
    if (nr == __NR_prctl) {
        unsigned long opt = (unsigned long)gr[REG_RDI];
        if (opt == 22 /* PR_SET_SECCOMP: filter install attempt */) {
            if (logit)
                dprintf(fd, "[%d] sigsys #%llu: prctl(PR_SET_SECCOMP=%lx) at %llx"
                            " -- BLOCKED (-ENOSYS)\n",
                        (int)getpid(), (unsigned long long)n, opt,
                        (unsigned long long)site);
            gr[REG_RAX] = (greg_t)(long)-ENOSYS;
        } else {
            if (logit)
                dprintf(fd, "[%d] sigsys #%llu: prctl(opt=%lx a1=%lx) at %llx -- faked ok\n",
                        (int)getpid(), (unsigned long long)n,
                        (unsigned long)gr[REG_RDI], (unsigned long)gr[REG_RSI],
                        (unsigned long long)site);
            gr[REG_RAX] = 0;
        }
    } else if (nr == __NR_rt_sigaction) {
        /* filter only traps this for SIGSYS (args[0]==31) */
        if (logit)
            dprintf(fd, "[%d] sigsys #%llu: rt_sigaction(SIGSYS) at %llx"
                        " -- DROPPED (faked ok)\n",
                    (int)getpid(), (unsigned long long)n,
                    (unsigned long long)site);
        gr[REG_RAX] = 0;
    } else if (nr == __NR_seccomp) {
        if (logit)
            dprintf(fd, "[%d] sigsys #%llu: seccomp(op=%lx) at %llx"
                        " -- BLOCKED (-ENOSYS, no second filter)\n",
                    (int)getpid(), (unsigned long long)n,
                    (unsigned long)gr[REG_RDI], (unsigned long long)site);
        gr[REG_RAX] = (greg_t)(long)-ENOSYS;
    } else if (nr == __NR_pidfd_send_signal) {
        long sg = (long)gr[REG_RSI];
        if (logit)
            dprintf(fd, "[%d] sigsys #%llu: pidfd_send_signal(sig=%ld) at %llx -- %s\n",
                    (int)getpid(), (unsigned long long)n, sg,
                    (unsigned long long)site, sg == 9 ? "faked" : "passed");
        if (sg == 9)
            gr[REG_RAX] = 0;
        else
            gr[REG_RAX] = (greg_t)syscall(nr, gr[REG_RDI], gr[REG_RSI],
                                          gr[REG_RDX], gr[REG_R10]);
    } else if (nr == __NR_exit_group || nr == __NR_exit) {
        if (logit)
            dprintf(fd, "[%d] sigsys #%llu: %s(code=%lx) at %llx -- BLOCKED\n",
                    (int)getpid(), (unsigned long long)n,
                    nr == __NR_exit_group ? "exit_group" : "exit",
                    (unsigned long)gr[REG_RDI], (unsigned long long)site);
        if (nr == __NR_exit_group) {
            gr[REG_RAX] = (greg_t)(long)-EPERM;   /* caller has fallbacks */
        } else {
            /* thread exit: the stub after `syscall` is noreturn garbage —
             * returning would SIGSEGV (verified in d2_tripwire_test).
             * Park the thread inside the handler instead: the process
             * lives as long as its other threads do. */
            busy = 0;
            for (;;)
                syscall(SYS_pause);
        }
    } else {                           /* kill / tgkill SIGKILL */
        long target = (long)gr[REG_RDI];
        int self = target == (long)getpid();
        if (logit)
            dprintf(fd, "[%d] sigsys #%llu: nr=%ld pid=%ld sig=%ld at %llx -- %s\n",
                    (int)getpid(), (unsigned long long)n, nr, target,
                    nr == __NR_tgkill ? (long)gr[REG_RDX] : (long)gr[REG_RSI],
                    (unsigned long long)site, self ? "faked" : "passed");
        if (self)
            gr[REG_RAX] = 0;
        else
            gr[REG_RAX] = (greg_t)syscall(nr, gr[REG_RDI], gr[REG_RSI],
                                          gr[REG_RDX]);
    }
    busy = 0;
}

static void *gate_sigsys_rearm_thread(void *arg);
static void spawn_fake_lsass(void);
static void spawn_console_holder(void);
static void gate_tripwire_install(void)
{
    static int done;
    if (done)
        return;
    done = 1;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = gate_sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) != 0) {
        LOGF("sigsys: sigaction failed errno=%d", errno);
        return;
    }

    /* Trap list.  Jump offsets are absolute target indices minus (i+1);
     * layout indices are named so the arithmetic stays checkable.
     * Session 19 kernel finding (6.17.0-42-generic, verified with
     * /tmp/d2_sigsys_test5): SECCOMP_RET_TRAP NEVER runs the SIGSYS
     * handler on this kernel — the trap delivery forces SIG_DFL, so every
     * trapped syscall was a process kill.  Runs 92-98 died this way: our
     * own hook_thread returning from its scan issued the glibc thread-exit
     * SYS_exit(0), the filter trapped it and the process died while the
     * game was still loading (core: main thread in pread64 of the exe).
     * The filter therefore uses SECCOMP_RET_ERRNO|EPERM (no signal at
     * all) and does NOT trap exit/exit_group — thread exits must work.
     * seccomp()/prctl(PR_SET_SECCOMP)/pidfd_send_signal(9)/kill(9)/
     * tgkill(9) still return -EPERM so the protection can neither install
     * its own filter nor SIGKILL itself; rt_sigaction(SIGSYS) SETs fail
     * so the handler can never be replaced (GETs, args[1]==0, pass). */
    /* Layout: the syscall-number checks are CONSECUTIVE (each non-match
     * falls through to the next check), then the per-syscall arg-check
     * blocks follow, each ending in its own ALLOW (or I_DENY).  Verified
     * by d2_filter3_test (kill(9) MUST return EPERM, not execute). */
    enum {
        I_ARCHLD = 0, I_ARCH, I_IPLD, I_IPHJ, I_IPLLD, I_IPLOJ, I_IPHIJ,
        I_NRLD,
        I_PR, I_TK, I_KL, I_RSA, I_SC, I_PIDFD,
        I_PRLD, I_PRJ, I_PR22J, I_PRA, I_PR1LD, I_PR1J, I_PR1A,
        I_TKLD, I_TKJ, I_TKA,
        I_KLLD, I_KLJ, I_KLA,
        I_RSLD, I_RS1J, I_RS0LD, I_RS0J,
        I_PDLD, I_PDJ, I_PDA,
        I_DENY, I_ENOSYS, I_ALLOW2
    };
    struct sock_filter ins[] = {
        [I_ARCHLD] = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, arch)),
        [I_ARCH]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64,
                              0, I_ALLOW2 - (I_ARCH + 1)),
        /* Run 126 root cause: the protector's raw-syscall stubs (e.g.
         * 0x1480ca6c0) call copy1 -> the lazy table builder -> then issue
         * a RAW `syscall` with eax = the table's rank index.  Under wine
         * that number hits the LINUX syscall table: rank 15 = rt_sigreturn
         * restores garbage registers from the stub's own frame area
         * (rip=0, rsp near the stack base, RDI=0x200000 R13=0x80 — the
         * deterministic derailment signature of runs 122/124/125/126),
         * the thread spins forever and its held critical section freezes
         * the whole game.  Any raw syscall from game-image code is
         * therefore returned -ENOSYS: the stub's caller sees a failed
         * syscall and the context survives.  Wine/lpcemu code has other
         * ip ranges and is unaffected. */
        [I_IPLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data,
                                       instruction_pointer) + 4),
        [I_IPHJ]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 1,
                              I_IPLLD - (I_IPHJ + 1),
                              I_NRLD - (I_IPHJ + 1)),
        [I_IPLLD]  = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data,
                                       instruction_pointer)),
        [I_IPLOJ]  = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000u,
                              I_IPHIJ - (I_IPLOJ + 1),
                              I_NRLD - (I_IPLOJ + 1)),
        [I_IPHIJ]  = BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x48226000u,
                              I_NRLD - (I_IPHIJ + 1),
                              I_ENOSYS - (I_IPHIJ + 1)),
        [I_NRLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, nr)),
        [I_PR]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_prctl,
                              I_PRLD - (I_PR + 1), 0),
        [I_TK]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_tgkill,
                              I_TKLD - (I_TK + 1), 0),
        [I_KL]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_kill,
                              I_KLLD - (I_KL + 1), 0),
        [I_RSA]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_rt_sigaction,
                              I_RSLD - (I_RSA + 1), 0),
        [I_SC]     = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_seccomp,
                              I_DENY - (I_SC + 1), 0),
        [I_PIDFD]  = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                              __NR_pidfd_send_signal,
                              I_PDLD - (I_PIDFD + 1),
                              I_ALLOW2 - (I_PIDFD + 1)),
        [I_PRLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[0])),
        [I_PRJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PR_SET_DUMPABLE,
                              I_PR1LD - (I_PRJ + 1),
                              I_PR22J - (I_PRJ + 1)),
        [I_PR22J]  = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                              22 /* PR_SET_SECCOMP */,
                              I_DENY - (I_PR22J + 1),
                              I_PRA - (I_PR22J + 1)),
        [I_PRA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_PR1LD]  = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[1])),
        [I_PR1J]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0,
                              I_DENY - (I_PR1J + 1), 0),
        [I_PR1A]   = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_TKLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[2])),
        [I_TKJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9,
                              I_DENY - (I_TKJ + 1), 0),
        [I_TKA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_KLLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[1])),
        [I_KLJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9,
                              I_DENY - (I_KLJ + 1), 0),
        [I_KLA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_RSLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[1])),
        [I_RS1J]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0,
                              I_ALLOW2 - (I_RS1J + 1), 0), /* GET: allow */
        [I_RS0LD]  = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[0])),
        [I_RS0J]   = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIGSYS,
                              I_DENY - (I_RS0J + 1),
                              I_ALLOW2 - (I_RS0J + 1)),
        [I_PDLD]   = BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(struct seccomp_data, args[1])),
        [I_PDJ]    = BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 9,
                              I_DENY - (I_PDJ + 1), 0),
        [I_PDA]    = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        [I_DENY]   = BPF_STMT(BPF_RET | BPF_K,
                              SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        [I_ENOSYS] = BPF_STMT(BPF_RET | BPF_K,
                              SECCOMP_RET_ERRNO |
                              (ENOSYS & SECCOMP_RET_DATA)),
        [I_ALLOW2] = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(ins) / sizeof(ins[0])),
        .filter = ins,
    };

    if (syscall(__NR_prctl, PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        LOGF("sigsys: NNP failed errno=%d", errno);
        return;
    }
    /* TSYNC is mandatory: without it the filter covers ONLY the calling
     * (preinstall) thread — runs 88-90: the game's own threads exited
     * through unfiltered exit()/exit_group() and the process died with
     * the tripwire blind.  TSYNC applies it to every existing thread. */
    if (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
        LOGF("sigsys: filter install (tsync) failed errno=%d", errno);
        return;
    }
    LOGF("sigsys: tripwire armed (ERRNO|EPERM: prctl DUMPABLE(0)/SECCOMP, "
         "seccomp(), pidfd_send_signal(9), kill/tgkill SIGKILL, "
         "rt_sigaction SIGSYS SET; game-image raw syscall -> ENOSYS; "
         "exit/exit_group ALLOWED)");
    g_tripwire_armed = 1;

    /* Runs 93-98 mystery SOLVED (session 19): the deaths were our OWN
     * hook_thread returning -> glibc SYS_exit(0) -> trapped (RET_TRAP on
     * exit = process kill, handler never runs on kernel 6.17).  With the
     * ERRNO filter and exit traps gone nothing can replace the handler
     * anyway: rt_sigaction(SIGSYS) SETs return -EPERM from the filter.
     * The rearm thread stays as a cheap detector: if the GET ever shows a
     * foreign handler, log it loudly. */
    {
        pthread_t rt;
        if (pthread_create(&rt, NULL, gate_sigsys_rearm_thread, NULL) == 0)
            pthread_detach(rt);
    }
}

/* ---- raw-tail dispatch heal (session 31) ----
 * See the TDT_TAIL* defines for the mechanism.  tail_heal_install writes
 * the engine-page stub once (entered by patched tails; ends in
 * jmp [TDT_TAILJMP]); tail_scan_patch rescans the game's two r-x spans for
 * unpatched 18-byte raw tails and rewrites them.  Ciphertext pages can't
 * false-positive (the scan is an exact 18-byte match); a re-encrypted page
 * erases the patch, the rescan finds the original pattern again and
 * re-patches — self-correcting. */
static void tail_heal_install(u8 *pg)
{
    u64 page = (u64)(uintptr_t)pg;
    u64 disp = *(volatile u64 *)(pg + TDT_ORIG);
    u64 exp = disp - 0x40e1cULL + 0x9c280ULL;   /* ntdll.so syscall tables */
    /* wine SSNs of NtTerminateProcess/NtTerminateThread, measured from
     * the PE ntdll stubs (see the TDT_TAILDENY note).  The tail path
     * carries WINE SSNs (the descrambler's node+0x28). */
    u32 term_ssn = 0x2c, thrd_ssn = 0x53;
    *(volatile u64 *)(pg + TDT_TAILEXP) = exp;
    /* The raw tail reaches the dispatcher with the wrapper's return in
     * [rsp].  Wine's dispatcher pops that return and subtracts 0xb, so a
     * direct tail-jmp returns into the wrapper's header store.  Reproduce
     * the raw tail's not/xchg around a synthetic dispatcher call: ORIG
     * returns to TAILRESTORE, which undoes the dance and returns to the
     * real wrapper return with the original stack and r15. */
    u8 *abi = pg + TDT_TAILABI;
    /* run 299: arg2 first — the dispatcher reads arg2 from r11 (the stock
     * KUSD+0x1000 trampoline's job); the synthetic movabs below overwrites
     * r11 with the ret trampoline, so set arg2 before the dance.
     * SESSION 52 ONE-BYTE FIX: the old bytes 4C 89 DA encode
     * `mov %r11,%rdx` (opcode 89 = MOV r/m,r: dst is r/m) — they CLOBBERED
     * arg2 (rdx) with r11's residue (the tables pointer / 0) and left
     * arg2 garbage for every forwarded dispatch.  Wine's unix impls then
     * wrote their OUT args through the garbage pointer (fault addr=0,
     * rip=fn+0xf8), the FWD-to-VEH storm STUCKPARKed the boot thread and
     * the boot never reached the dat-open (runs 341-343).  4C 8B DA
     * (opcode 8B = MOV r,r/m) is the intended `mov %rdx,%r11`, byte-
     * identical to the proven dispatch-stub at pg+0xa00. */
    abi[0] = 0x4C; abi[1] = 0x8B; abi[2] = 0xDA;          /* mov %rdx,%r11 */
    abi[3] = 0x48; abi[4] = 0xF7; abi[5] = 0x14; abi[6] = 0x24;
    abi[7] = 0x4C; abi[8] = 0x87; abi[9] = 0x3C; abi[10] = 0x24;
    abi[11] = 0x49; abi[12] = 0xBB;
    u64 synthetic = page + TDT_TAILRESTORE + 0xB;
    memcpy(abi + 13, &synthetic, 8);
    abi[21] = 0x41; abi[22] = 0x53;
    abi[23] = 0xFF; abi[24] = 0x24; abi[25] = 0x25;
    { u32 a = (u32)(page + TDT_ORIG); memcpy(abi + 26, &a, 4); }
    u8 *restore = pg + TDT_TAILRESTORE;
    restore[0] = 0x49; restore[1] = 0xF7; restore[2] = 0xD7;
    restore[3] = 0x4C; restore[4] = 0x87; restore[5] = 0x3C;
    restore[6] = 0x24; restore[7] = 0xC3;
    *(volatile u64 *)(pg + TDT_TAILJMP) = page + TDT_TAILABI;
    /* patched tails enter here (TDT_TAILENTRY), NOT the kuser thunk:
     * the tail's rax is a live WINE SSN (run 163: the alloc storm's
     * Alloc-shaped args sit at DIAG[0x18]=ssn, nothing at DIAG[123]=the
     * alphabetical index; REMAP[123]=0x18 is the canary that fixes the
     * SSN table's domain) — the thunk's game-branch would remap it as
     * an index and refuse (run 162: 6.7B refusals, ok=0).  The stub
     * keeps the terminate guard, the counters and the tables check. */
    *(volatile u64 *)(pg + TDT_TAILENTRY) = page + TDT_TAILHEAL;
    *(volatile u32 *)(pg + TDT_TAILCNT) = 0;
    *(volatile u32 *)(pg + TDT_TAILN) = 0;
    u8 *c = pg + TDT_TAILHEAL;
    int n = 0;
    c[n++] = 0x41; c[n++] = 0x89; c[n++] = 0xC3;          /* mov r11d,eax */
    int cmpT = n; n += 5;                                 /* cmp eax,term */
    int jeT = n;  n += 2;                                 /* je .term */
    int cmpH = n; n += 5;                                 /* cmp eax,thrd */
    int jeH = n;  n += 2;                                 /* je .thrd */
    int tbl = n;
    c[n++] = 0x65; c[n++] = 0x4C; c[n++] = 0x8B; c[n++] = 0x1C; c[n++] = 0x25;
    { u32 d = 0x370; memcpy(c + n, &d, 4); } n += 4;      /* r11 = gs:[0x370] */
    c[n++] = 0x48; c[n++] = 0x8B; c[n++] = 0x0C; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_TAILEXP); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0x4C; c[n++] = 0x39; c[n++] = 0xD9;          /* cmp rcx, r11 */
    int jeC = n; n += 2;                                  /* je .count */
    c[n++] = 0x65; c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x0C; c[n++] = 0x25;
    { u32 d = 0x370; memcpy(c + n, &d, 4); } n += 4;      /* gs:[0x370] = rcx */
    c[n++] = 0xF0; c[n++] = 0xFF; c[n++] = 0x04; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_TAILCNT); memcpy(c + n, &a, 4); } n += 4;
    int count = n;                                        /* .count: */
    /* run 167: Alloc base align-UP (was round-down, same byte length:
     * the old second reload is 3 nops, so every label offset stays put).
     * The commit loop's base is fine-grained (0x...038) and its walk step
     * (0x1001000) never changes the low 12 bits, so the raw syscall can
     * NEVER see a 64K-aligned base and the loop mathematically cannot
     * converge.  The wrapper adapts to the OUT base (rax = [local] on
     * success), so rounding *rdx up to the 64K granularity is invisible
     * to the game and gives wine a legal request — and a reservation that
     * STARTS ABOVE the game's expected section view (~0x1000 above the
     * base) instead of covering it.  eax==0x18 only (NtAllocateVirtual-
     * Memory); rdx=Base* per the ABI (DIAGRDX[0x18] confirmed).  Clobbers
     * r11 only (dead at dispatcher entry).  NOTE (run 165 evidence): the
     * pre-align build hit the same view fault, so alignment is not the
     * root blocker — this is the handoff's overlap experiment; decision
     * rule: walk exits + LPC thread still faults => overlap theory dead. */
    int algn = n;
    c[n++] = 0x3D;                                        /* cmp eax,0x18 */
    { u32 v = 0x18; memcpy(c + n, &v, 4); } n += 4;
    int jneA = n; n += 2;                                 /* jne .adone */
    c[n++] = 0x48; c[n++] = 0x85; c[n++] = 0xD2;          /* test rdx,rdx */
    int jzA1 = n; n += 2;                                 /* jz .adone */
    c[n++] = 0x4C; c[n++] = 0x8B; c[n++] = 0x1A;          /* mov r11,[rdx] */
    c[n++] = 0x4D; c[n++] = 0x85; c[n++] = 0xDB;          /* test r11,r11 */
    int jzA2 = n; n += 2;                                 /* jz .adone */
    c[n++] = 0x49; c[n++] = 0x81; c[n++] = 0xC3;          /* add r11,0xffff */
    { u32 v = 0xFFFF; memcpy(c + n, &v, 4); } n += 4;
    int jzA3 = n; n += 2;                                 /* jz .adone (dead) */
    c[n++] = 0x90; c[n++] = 0x90; c[n++] = 0x90;          /* pad (was reload) */
    c[n++] = 0x49; c[n++] = 0x81; c[n++] = 0xE3;          /* and r11,~0xffff */
    { u32 v = 0xFFFF0000; memcpy(c + n, &v, 4); } n += 4; /* (sign-extends) */
    c[n++] = 0x4C; c[n++] = 0x89; c[n++] = 0x1A;          /* mov [rdx],r11 */
    /* run 168 ARENA-FAKE (see .fake below): route the completed align
     * path through the size-signature grant.  The fake block itself
     * lives AFTER .deny — inserting it here pushed .term/.thrd/.deny
     * past rel8 range and the u8-cast labels silently wrapped (sim:
     * je .term decoded to -0x6F, landing 0x100 below the stub).  All
     * run-167 block offsets are preserved; the fake is reached by this
     * short forward jmp and its two failure exits jump back to
     * .adone. */
    int jf = n; n += 2;                                   /* jmp .fake */
    int adone = n;                                        /* .adone: */
    c[n++] = 0xF0; c[n++] = 0xFF; c[n++] = 0x04; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_TAILN); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0xFF; c[n++] = 0x24; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_TAILJMP); memcpy(c + n, &a, 4); } n += 4;
    int term = n;                                         /* .term: */
    c[n++] = 0x49; c[n++] = 0x83; c[n++] = 0xFA; c[n++] = 0xFF;  /* cmp r10,-1 */
    int jeD1 = n; n += 2;                                 /* je .deny */
    int jb1 = n;  n += 2;                                 /* jmp .tbl */
    int thrd = n;                                         /* .thrd: */
    c[n++] = 0x49; c[n++] = 0x83; c[n++] = 0xFA; c[n++] = 0xFE;  /* cmp r10,-2 */
    int jeD2 = n; n += 2;                                 /* je .deny */
    int jb2 = n;  n += 2;                                 /* jmp .tbl */
    int deny = n;                                         /* .deny: */
    c[n++] = 0x89; c[n++] = 0x04; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_TAILDENY); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0xF0; c[n++] = 0xFF; c[n++] = 0x04; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_DENYCNT); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0xB8; c[n++] = 0x22; c[n++] = 0x00; c[n++] = 0x00; c[n++] = 0xC0;
    c[n++] = 0xC3;                                        /* mov eax,c0000022; ret */
    int fake = n;                                         /* .fake: */
    /* run 168 ARENA-FAKE v2 (size-signature grant): run 168 showed
     * FAKECNT=0 at 400M dispatches with the window armed — the walk
     * marches +0x1001000 per failure and was already gigabytes past
     * ARENA_HI before the tails were patched (the packer decrypts them
     * mid-boot; ~1s of marching at 13M/s escapes the 16MB window), so
     * the in-window test never matched.  The walk's dispatches have an
     * exact position-independent signature instead: *r9 == 0x1001000
     * (the wrapper's RegionSize cell; r9 = &RegionSize per the NT ABI
     * for every NtAllocateVirtualMemory, and only the walk uses that
     * size).  On match, grant the PREFERRED base — ARENA_LO, the healed
     * header/walk-stack page, i.e. where the game first tried to
     * anchor — by storing it into *rdx (the BaseAddress cell the
     * wrapper returns as the arena base).  The walk exits with a sane
     * base no matter how far rbx marched (a marched candidate would be
     * past the 47-bit limit = garbage).  ARENAHEAL backs the granted
     * span on fault (= Windows committed zero pages).  Falls back to
     * the real dispatch when the window is unarmed (0) or the size
     * differs (genuine allocs must go to wine).  Clobbers rax (dead:
     * eax==0x18 already matched when .fake is reached) + rcx + flags. */
    c[n++] = 0x48; c[n++] = 0x8B; c[n++] = 0x0C; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_ARENA_LO); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0x48; c[n++] = 0x85; c[n++] = 0xC9;          /* test rcx,rcx */
    int jzF1 = n; n += 2;                                 /* jz .adone */
    c[n++] = 0x49; c[n++] = 0x8B; c[n++] = 0x01;          /* mov rax,[r9] */
    c[n++] = 0x48; c[n++] = 0x3D;                         /* cmp rax,0x1001000 */
    { u32 v = 0x1001000; memcpy(c + n, &v, 4); } n += 4;
    int jneF2 = n; n += 2;                                /* jne .adone */
    c[n++] = 0x48; c[n++] = 0x89; c[n++] = 0x0A;          /* mov [rdx],rcx */
    c[n++] = 0xF0; c[n++] = 0xFF; c[n++] = 0x04; c[n++] = 0x25;
    { u32 a = (u32)(page + TDT_FAKECNT); memcpy(c + n, &a, 4); } n += 4;
    c[n++] = 0x31; c[n++] = 0xC0;                         /* xor eax,eax */
    c[n++] = 0xC3;                                        /* ret: STATUS_SUCCESS */
    /* run 305 .probe: the DRM dispatches val 0x18 with rdx=NULL (no
     * BaseAddress cell at all — an alloc probe).  On Windows the
     * kernel's arg probe fails and the syscall returns c0000005; the
     * DRM treats any error as the probe's answer.  .adone used to
     * forward this to the raw tail and wine's impl faulted writing
     * *rdx=0 (run 305: FWD faults addr=0 rip in the unix ntdll,
     * DERAILREJECT storm -> STUCKPARK).  Return the probe's expected
     * status here instead of forwarding.  Lives in the 0x1be-0x1cf gap
     * (the stub ends at 0x1be; the park pad starts at 0x1d0); jzA1's
     * rel8 reaches it (0x7a).  Deliberately NOT c0000022 (.deny): the
     * DRM could read access-denied on an alloc as tampering. */
    int probe = n;
    c[n++] = 0xB8; c[n++] = 0x05; c[n++] = 0x00; c[n++] = 0x00; c[n++] = 0xC0;
    c[n++] = 0xC3;                                        /* mov eax,c0000005; ret */
    { u32 v = term_ssn; memcpy(c + cmpT + 1, &v, 4); }
    { u32 v = thrd_ssn; memcpy(c + cmpH + 1, &v, 4); }
    /* run 163: the cmp OPCODES were never written — the reserved byte
     * stayed 0x00, decoding `00 2c 00` = add [rax+rax],ch (rax=SSN) ->
     * fault at addr=0x30, 66.5M STUBHEAL heals.  The stub sat unentered
     * (tails -> thunk) until the TAILENTRY reroute. */
    c[cmpT] = 0x3D;                             /* cmp eax, imm32 */
    c[cmpH] = 0x3D;
    c[jeT]  = 0x74; c[jeT + 1]  = (u8)(term - (jeT + 2));
    c[jeH]  = 0x74; c[jeH + 1]  = (u8)(thrd - (jeH + 2));
    c[jeC]  = 0x74; c[jeC + 1]  = (u8)(count - (jeC + 2));
    c[jeD1] = 0x74; c[jeD1 + 1] = (u8)(deny - (jeD1 + 2));
    c[jeD2] = 0x74; c[jeD2 + 1] = (u8)(deny - (jeD2 + 2));
    c[jb1] = 0xEB; c[jb1 + 1] = (u8)(tbl - (jb1 + 2));
    c[jb2] = 0xEB; c[jb2 + 1] = (u8)(tbl - (jb2 + 2));
    c[jneA] = 0x75; c[jneA + 1] = (u8)(adone - (jneA + 2));
    c[jzA1] = 0x74; c[jzA1 + 1] = (u8)(probe - (jzA1 + 2));
    c[jzA2] = 0x74; c[jzA2 + 1] = (u8)(adone - (jzA2 + 2));
    c[jzA3] = 0x74; c[jzA3 + 1] = (u8)(adone - (jzA3 + 2));
    c[jzF1] = 0x74; c[jzF1 + 1] = (u8)(adone - (jzF1 + 2));
    c[jneF2] = 0x75; c[jneF2 + 1] = (u8)(adone - (jneF2 + 2));
    c[jf]   = 0xEB; c[jf + 1]   = (u8)(fake - (jf + 2));
    if (n != 0xC4) {
        LOGF("tail-heal: stub build len %d unexpected", n);
        return;
    }
    /* park bytes AFTER the stub build: the run-165 order wrote them at
     * 0x178 first and the stub then overwrote them (they now live at
     * 0x1d0, outside the stub, but keep the safe order anyway). */
    pg[TDT_TAILPARK] = 0xEB;                    /* park: jmp $ */
    pg[TDT_TAILPARK + 1] = 0xFE;
    LOGF("tail-heal: stub %lx len=%d exp=%lx disp=%lx park=%lx "
         "deny=%x/%x", page + TDT_TAILHEAL, n, exp, disp,
         page + TDT_TAILPARK, term_ssn, thrd_ssn);
    g_tail_heal = 1;
}

static void tail_scan_patch(u64 page)
{
    static int scans;
    /* ~1s cadence at the 5ms beat: new stubs surface as the protection
     * decrypts them for execution; 8MB per second is invisible next to
     * the DLSNAP scans */
    if ((scans++ % 200) != 0)
        return;
    static const u8 pat[18] = {
        0x48, 0xF7, 0x14, 0x24,          /* notq (%rsp) */
        0x4C, 0x87, 0x3C, 0x24,          /* xchg %r15,(%rsp) */
        0x0F, 0x05,                      /* syscall */
        0x49, 0xF7, 0xD7,                /* not %r15 */
        0x4C, 0x87, 0x3C, 0x24,          /* xchg %r15,(%rsp) */
        0xC3,                            /* ret */
    };
    static const u64 spans[2][2] = {
        { 0x140001000ULL, 0x148072000ULL },
        { 0x148073000ULL, 0x148226000ULL },
    };
    int fd = open("/proc/self/mem", O_RDONLY);
    if (fd < 0)
        return;
    u8 buf[0x1020];                      /* page + 32B of the next page */
    int found = 0, did = 0;
    for (int s = 0; s < 2 && did < 8; s++) {
        for (u64 a = spans[s][0]; a + 18 <= spans[s][1] && did < 8; a += 0x1000) {
            ssize_t n = pread(fd, buf, sizeof(buf), (off_t)a);
            if (n < 18)
                continue;                /* EIO (ciphertext-held) page */
            for (ssize_t o = 0; o + 18 <= n; o++) {
                if (memcmp(buf + o, pat, 18) != 0)
                    continue;
                found++;
                u64 P = a + (u64)o;
                if (buf[o] == 0xFF && buf[o + 1] == 0x24 && buf[o + 2] == 0x25)
                    continue;            /* already patched */
                {
                    /* record BEFORE the write: the TAILPERM restore keys
                     * off these pages (run 160) */
                    int known = 0;
                    for (int ti = 0; ti < g_tail_nslot; ti++)
                        if (g_tail_slot[ti] == P) { known = 1; break; }
                    if (!known && g_tail_nslot < TAIL_NSLOT)
                        g_tail_slot[g_tail_nslot++] = P;
                }
                /* ONE self-contained 7-byte write: ff 24 25 <abs32> =
                 * jmp qword [engine+TDT_TAILENTRY], whose value is the
                 * TAIL HEAL STUB (tail_heal_install).  The stub is
                 * mandatory, not the kuser thunk: the tail's rax is a
                 * live WINE SSN (run 163: Alloc-shaped args at
                 * DIAG[0x18], none at DIAG[123]=the alpha index — the
                 * run-161 "index 14" reading was wrong), and the
                 * thunk's game-branch remaps game-classified rax
                 * through TDT_REMAP — REMAP[0x18]=0xffff (export 24 is
                 * not a syscall) -> refused -> run 162's 6.7B refusal
                 * storm at 16.6M/s with ok=0.  The stub checks r10 for
                 * the terminate sentinels (-1 proc, -2 thread), repairs
                 * the TEB+0x370 tables pointer when it drifted, counts,
                 * and jmps [TDT_TAILJMP] = the real dispatcher with
                 * rax/r10/rdx/r8/r9 and [rsp] untouched; args 5/6 sit
                 * at [rsp+0x28]/[rsp+0x30] exactly as the dispatcher
                 * wants, and [rsp] is the REAL thicket return (the
                 * dance's notq is what we replaced, so nothing is
                 * encoded).  Bytes P+7..P+17 keep the ORIGINAL dance: a
                 * thread already past the write completes the tail
                 * cleanly (raw syscall -> tripwire ENOSYS -> not/xchg/
                 * ret).  A thread inside the notq (P..P+3) when the
                 * write lands executes P+4.. = 01 00 70 = add [rax],eax
                 * (rax = the SSN, < 0x1000, always unmapped) -> SEGV,
                 * healed by the dance-half rule in
                 * gate_segv_handler.  NO slot bytes ever exist in the
                 * instruction stream.  (A plain e9 rel32 cannot reach:
                 * the engine page is 3.6GB below the image, rel32 spans
                 * +-2GB.) */
                {
                    u64 tgt = page + TDT_TAILENTRY;
                    u8 ins[7] = { 0xFF, 0x24, 0x25, (u8)tgt,
                                  (u8)(tgt >> 8), (u8)(tgt >> 16),
                                  (u8)(tgt >> 24) };
                    if (mem_poke(P, ins, 7) != 0)
                        continue;
                    u8 vb[7] = { 0 };
                    if (!mem_peek(P, vb, 7) || memcmp(vb, ins, 7) != 0) {
                        LOGF("tail-heal: patch @%lx verify failed "
                             "(%02x%02x%02x%02x%02x%02x%02x)",
                             P, vb[0], vb[1], vb[2], vb[3], vb[4],
                             vb[5], vb[6]);
                        continue;
                    }
                }
                did++;
                g_tail_patched++;
                if (g_tail_patched <= 12 || (g_tail_patched & 63) == 0)
                    LOGF("tail-heal: patched #%u @%lx -> heal stub",
                         g_tail_patched, P);
            }
        }
    }
    close(fd);
    if (found || did) {
        u32 tn = *(volatile u32 *)(page + TDT_TAILN);
        u32 tc = *(volatile u32 *)(page + TDT_TAILCNT);
        LOGF("tail-scan #%d: found=%d patched_now=%d total=%u disp=%u "
             "tblheal=%u taildeny=%u", scans, found, did,
             g_tail_patched, tn, tc,
             *(volatile u32 *)(page + TDT_TAILDENY));
    }
}

static void *gate_sigsys_rearm_thread(void *arg)
{
    (void)arg;
    struct sigaction want;
    memset(&want, 0, sizeof(want));
    want.sa_sigaction = gate_sigsys_handler;
    want.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&want.sa_mask);
    for (;;) {
        struct sigaction cur;
        if (sigaction(SIGSYS, NULL, &cur) == 0 &&
            cur.sa_sigaction != gate_sigsys_handler) {
            sigaction(SIGSYS, &want, NULL);
            LOGF("sigsys: handler re-armed (was replaced)");
        }
        usleep(20000);
    }
    return NULL;
}

static void *gate_preinstall_thread(void *arg)
{
    (void)arg;
    if (getenv("D2_NOREMAP")) g_gate_remap = 0;
    /* the LD_PRELOAD constructor can run several times per process (wine
     * reloads); only one preinstall thread may manage the engine */
    static volatile int preinstall_once;
    if (__sync_lock_test_and_set(&preinstall_once, 1)) {
        LOGF("gate-preinstall: duplicate instance suppressed");
        return NULL;
    }
    if (getenv("D2_NOPREINSTALL")) {
        LOGF("gate-preinstall: disabled (D2_NOPREINSTALL)");
        return NULL;
    }
    LOGF("gate-preinstall: thread up tid=%d", (int)syscall(SYS_gettid));
    u64 engine_page = install_engine();   /* may fail if KUSD not mapped yet */
    if (engine_page && getenv("D2_NOPRELOOP")) {
        /* experiment: engine installed once, no persistent ELF loop —
         * the emu hooks keep the slot poked once LPC traffic starts */
        LOGF("gate-preinstall: D2_NOPRELOOP — exiting after one-shot install");
        return NULL;
    }
    u64 last_gp = 0;
    int seen_globals = 0, seen_mz = 0;
    /* The game's code pages are EIO to /proc/self/mem while running, so
     * nothing here reads or writes code: the tail parking is installed by
     * the protection itself (phase 2), the init's store/teardown race is
     * covered by the 5ms re-arm below, and the integrity magic comes from
     * the launch config (D2_NOSTATIC leaves the original 0x97e7 check,
     * whose passing hi16 is 0x90c3; the d2_combo IMM_CALL-patched 0xd77f
     * check wants 0xc37f). */
    u8 magic_b6 = getenv("D2_NOSTATIC") ? 0xC3 : 0x7F;
    u8 magic_b7 = getenv("D2_NOSTATIC") ? 0x90 : 0xC3;
    for (;;) {
        usleep(5000);
        /* run 414: map the low 8KB RW.  The DRM's node-release path
         * walks a garbage node (rbx=0xa8) whose page is NOT PRESENT
         * (err=6 = user+write+NP) — every op faults, the KUED handler
         * answers bv=0, and the delivery re-executes the fault forever
         * (VEHDEL #1.5M in run 414, game spinning in its crash-retry
         * sweep).  With the page mapped RW-zero the refcount reads 0,
         * the `ja` skips the slow-release call, and the store
         * completes: the node code runs through as a no-op. */
        if (!g_lowmap_done) {
            void *lm = mmap((void *)0, 0x2000,
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                            -1, 0);
            if (lm == (void *)0) {
                g_lowmap_done = 1;
                LOGF("lowmap: 0-0x2000 mapped RW (node ops safe)");
            } else {
                g_lowmap_done = 1;   /* mmap_min_addr blocks it — give
                                      * up after the first try (the
                                      * C5SKIP decode walk-out covers
                                      * the node faults instead) */
                LOGF("lowmap: mmap 0 FAILED errno=%d (giving up; "
                     "C5SKIP covers node faults)", errno);
            }
        }
        if (!engine_page) {
            /* KUSD (0x7ffe0000) is mapped by wine's preloader, which runs
             * after our constructor — retry until it exists. */
            u64 probe = 0;
            if (mem_peek(ENGINE_SLOT, &probe, 8)) {
                engine_page = install_engine();
                if (!engine_page) continue;
            } else {
                continue;
            }
        }
        u64 gp = 0;
        u8 flag = 0;
        if (!mem_peek(GATE_PTR_ADDR, &gp, 8) ||
            !mem_peek(GATE_FLAG_ADDR, &flag, 1))
            continue;                     /* game image not mapped here */
        if (!seen_globals) {
            LOGF("gate-preinstall: game globals readable gp=%lx flag=%x", gp, flag);
            seen_globals = 1;
        }
        u16 mz = 0;
        if (!mem_peek(0x140000000ULL, &mz, 2) || mz != 0x5A4D) {
            static int mz_warned = 0;
            if (seen_globals && !mz_warned) {
                LOGF("gate-preinstall: globals ok but MZ peek=%d mz=%04x",
                     mem_peek(0x140000000ULL, &mz, 2), mz);
                mz_warned = 1;
            }
            continue;
        }
        if (!seen_mz) {
            LOGF("gate-preinstall: image MZ ok (magic %02x%02x)", magic_b7, magic_b6);
            g_game_image = 1;
            seen_mz = 1;
            scan_find_peb();
            /* spawn the fake helper BEFORE arming the tripwire: children
             * forked after the arm inherit the filter and lose the sigsys
             * handler on their execve, dying SIGSYS on their own first
             * exit() (the fake lsass core in run 97) */
            spawn_fake_lsass();
            /* wine's signal handlers are up by the time the exe maps */
            gate_segv_install();
            gate_tripwire_install();
        }
        gate_segv_reassert();
        /* resolve KiUserExceptionDispatcher early: the PE ntdll maps
         * with the game image, beats run long before the first VMP
         * #UD, and resolving from the signal path is only a fallback */
        if (!g_kued)
            vehd_resolve();
        /* the remap-table build and the builder GP NOPs need the game
         * image FULLY mapped (run 134: seen_mz fired while only the
         * header page was up — ntdll invisible to the scan, .text zeros)
         * and MUST be in place before the game's init dispatches its
         * first unit, so retry them from every beat until they land */
        if (engine_page && !g_remap_built && !getenv("D2_OLDIDENT")) {
            if (build_remap_table((u8 *)(uintptr_t)engine_page) == 0)
                g_remap_built = 1;
        }
        /* RUN 359: the builder rebuilds TDT_REMAP2 with its own content;
         * re-apply the captured env seeds every beat so the dat-open's
         * val 85 keeps mapping to wine ssn 0x55 (see remap2_reseed). */
        if (engine_page && g_reseed_n)
            remap2_reseed((u8 *)(uintptr_t)engine_page);
        /* RUN 361-363: the builder trashes our dispatch stubs; restore
         * them every beat (see stub_reseed) */
        if (engine_page)
            stub_reseed((u8 *)(uintptr_t)engine_page);
        /* run 417/418: remap2 sanitizer.  The builder's template writes
         * garbage into TDT_REMAP2 (0x4749 at index 0x23 in run 417,
         * 0x1582 in run 418 — the latter inside the win32u band, so
         * that allowance is GONE: remap2 outputs are game-service
         * ntoskrnl SSNs, always <= 0x7ff, or 0xffff = miss).  Anything
         * else is forced back to 0xffff (loud c000001c, never a wrong
         * syscall). */
        if (engine_page) {
            static u32 remap2_fixed;
            static int nlohi_logged;
            u16 *rt = (u16 *)(uintptr_t)(engine_page + TDT_REMAP2);
            if (!nlohi_logged) {
                nlohi_logged = 1;
                LOGF("nlo=%llx nhi=%llx (LPADFAIL gate)",
                     *(volatile u64 *)(engine_page + TDT_NLO),
                     *(volatile u64 *)(engine_page + TDT_NHI));
            }
            for (int ri = 0; ri < 2048; ri++) {
                u16 v = rt[ri];
                if (v != 0xffff && v > 0x7ff) {
                    rt[ri] = 0xffff;
                    remap2_fixed++;
                }
            }
            if (remap2_fixed && (remap2_fixed & 255) == 1)
                LOGF("remap2: %u garbage entries -> 0xffff",
                     remap2_fixed);
        }
        /* run 434: gate-refuse visibility.  The GATE_STUB_V3 error path
         * stashes the refusing entry index at pg+0x3a8 and bumps the
         * counter at pg+0x3b0; log every change so a c000001c from
         * 0x70000048 names its index (the lookup3 open died there:
         * S27149 rip=7000004d rax=c000001c, r12=0x208 = the name-copy
         * size — the chain's own exe open). */
        if (engine_page) {
            static u32 last_refuse;
            u32 cnt = *(volatile u32 *)(uintptr_t)
                      (engine_page + 0x3b0);
            if (cnt != last_refuse) {
                LOGF("gate-refuse: #%u last-idx=%x", cnt,
                     *(volatile u32 *)(uintptr_t)
                     (engine_page + 0x3a8));
                last_refuse = cnt;
            }
        }
        if (engine_page && !g_gp_nop_done) {
            if (builder_gp_nop() == 0)
                g_gp_nop_done = 1;
        }
        /* run 388: the desc-query caller's fail branch must feed the
         * DQFAIL-WIN out-struct downstream, not the blob seed (one-shot) */
        if (engine_page && !g_seedp_done) {
            if (seed_path_fix() == 0)
                g_seedp_done = 1;
        }
        /* run 393: the dat-open dispatch's encoded-return hop lands at
         * 0xE0000A00 (unmapped — the DRM's dispatcher carries an
         * un-relocated home-base continuation for this call site;
         * DHEAL0 proved the fault context holds the ENTIRE syscall
         * convention: rax=0x55 raw ssn, r10/rdx/r8/r9 = args, [rsp] =
         * the true return, stack args alloc=0 fa=0x80 sh=1 disp=1
         * opt=0x60 ea=0 ealen=0 at [rsp+0x28..]).  Map the page and put
         * a one-insn proxy there: jmp [TDT_ORIG] — the wine dispatcher
         * performs the syscall with the intact state and returns
         * directly to the true return with the real result. */
        if (engine_page && !g_lpad_done) {
            void *lp = mmap((void *)0xE0000000ULL, 0x1000,
                            PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE | MAP_ANONYMOUS |
                            MAP_FIXED_NOREPLACE, -1, 0);
            if (lp == (void *)0xE0000000ULL) {
                /* The wine dispatcher's return contract (run 298, rediscovered
                 * in 396-397): it pops [entry_rsp] and RETs to that value
                 * MINUS 0xb, SIGN-EXTENDING the low 32 bits (0xE0000A4B
                 * became 0xFFFFFFFFE0000A40 in 397 — bit31 set = negative
                 * i32).  Wine's own return addrs are never negative, so its
                 * epilogue can sign-extend.  Park the ret on the ENGINE page
                 * instead: pad = 0x7001104b (positive i32), block at
                 * pg+0x11040 (RWX) = stash rax at pg+0x11000, ret to the
                 * true return with rsp at the caller's post-call value. */
                static const u8 stub[0x60] = {
                    /* 00 */ 0x48, 0x83, 0xEC, 0x08,             /* sub rsp,8 */
                    /* 04 */ 0x48, 0xC7, 0x04, 0x24,
                             0x4B, 0x10, 0x01, 0x70,          /* mov qword [rsp],0x7001104b */
                    /* 0c */ 0x65, 0x4C, 0x8B, 0x1C, 0x25,
                             0x70, 0x03, 0x00, 0x00,          /* mov r11,gs:[0x370] */
                    /* 15 */ 0x48, 0x8B, 0x0C, 0x25,
                             0xE8, 0x01, 0x00, 0x70,          /* mov rcx,[TAILEXP] */
                    /* 1d */ 0x4C, 0x39, 0xD9,                /* cmp r11,rcx */
                    /* 20 */ 0x74, 0x11,                      /* je +0x11 -> 0x33 */
                    /* 22 */ 0x65, 0x48, 0x89, 0x0C, 0x25,
                             0x70, 0x03, 0x00, 0x00,          /* mov gs:[0x370],rcx */
                    /* 2b */ 0xF0, 0xFF, 0x04, 0x25,
                             0xE0, 0x01, 0x00, 0x70,          /* lock inc [TAILCNT] */
                    /* 33 */ 0x48, 0x89, 0x04, 0x25,
                             0x08, 0x10, 0x01, 0x70,          /* mov [pg+0x11008],rax (pre) */
                    /* 3b */ 0x4C, 0x8B, 0x5C, 0x24, 0x08,   /* mov r11,[rsp+8] */
                    /* 40 */ 0x4C, 0x89, 0x1C, 0x25,
                             0x10, 0x10, 0x01, 0x70,          /* mov [pg+0x11010],r11 (ret) */
                    /* 48 */ 0x4C, 0x89, 0xD3,                /* mov r11,rdx */
                    /* 4b */ 0xFF, 0x25,
                             0x4F, 0xFC, 0xFF, 0x8F,          /* jmp *[TDT_ORIG] */
                    /* 51 */ 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                             0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                             0x90, 0x90, 0x90                 /* pad to 0x60 */
                };
                /* run 416: stash the landing rsp (pg+0x11018) for the
                 * LPADFAIL walk-out — a stray dispatch that crashes
                 * INSIDE the wine impl loses the true return from its
                 * stack; the stash lets the segv handler fabricate the
                 * dispatch-failed return (rip=ret-stash, rsp=entry+8,
                 * rax=c000001c) = the pre-proxy DERAILHEAL survival. */
                {
                    static const u8 rs[8] = { 0x48, 0x89, 0x24, 0x25,
                                              0x18, 0x10, 0x01, 0x70 };
                    memcpy((void *)0xE0000A51ULL, rs, sizeof(rs));
                    /* retarget the final jmp (now at 0x59): disp32 from
                     * 0x5f to TDT_ORIG (0x700006a0) */
                    static const u8 j2[6] = { 0xFF, 0x25,
                                              0x41, 0xFC, 0xFF, 0x8F };
                    memcpy((void *)0xE0000A59ULL, j2, sizeof(j2));
                }
                memcpy((void *)0xE0000A00ULL, stub, sizeof(stub));
                {   /* the dispatcher's ret target lives on the ENGINE page
                     * (positive under the i32 sign-extension); copy the
                     * 9-byte stash block there too. */
                    static const u8 blk[9] = {
                        0x48, 0x89, 0x04, 0x25,
                        0x00, 0x10, 0x01, 0x70,               /* mov [pg+0x11000],rax */
                        0xC3                                  /* ret */
                    };
                    memcpy((void *)0x70011040ULL, blk, sizeof(blk));
                }
                *(volatile u64 *)((u8 *)engine_page + 0x11000) =
                    0xdeadbeefdeadbeefULL;
                LOGF("lpad: proxy mapped at 0xe0000000, stub 0x49B at "
                     "0xe0000a00 = pad->0x7001104b+tebfix+jmp[TDT_ORIG]; "
                     "stashblk@0x70011040 tailexp=%llx (readback "
                     "%02x%02x%02x)",
                     (unsigned long long)
                     *(volatile u64 *)((u8 *)engine_page + TDT_TAILEXP),
                     *(volatile u8 *)0xE0000A00ULL,
                     *(volatile u8 *)0xE0000A01ULL,
                     *(volatile u8 *)0xE0000A06ULL);
                g_lpad_done = 1;
            } else {
                static u32 lpad_fails;
                if (lpad_fails++ % 32 == 0)
                    LOGF("lpad: mmap 0xe0000000 FAILED errno=%d "
                         "(retrying)", errno);
            }
        }
        /* regt-prefill: fill the module-dir buffers before the init's
         * getter runs (the primary fix; self-gating, retries per beat) */
        regt_prefill_dir();
        /* run 428: the Ldr walker's string-pointer cell (0x14b312448,
         * loaded by mov rdx,[rip+0x3454433] at 0x147ebe00e) — the desc
         * query leaves it 0 on wine and the walker's wchar scan
         * (inc r8; cmp [rdx+r8*2],r13w; jne at 0x147ebe015) then scans
         * from NULL forever (the run-284 unbounded 1-core spin, first
         * reached now that the boundary-spanning fix lets the flow
         * into the walker).  Point it at the prefilled exe path. */
        if (g_prefill_done) {
            static int said;
            u64 cur = 0;
            if (mem_peek(0x14b312448, &cur, 8) == 8 && cur == 0) {
                u64 p = PREFILL_BUF_MAIN;
                if (regt_poke(0x14b312448, &p, 8) && !said++) {
                    LOGF("walker-seed: [448] <- %llx (exe path)",
                         (unsigned long long)p);
                }
            }
        }
        /* desc-seed: keep the desc cells holding {DRM blob base, 0}
         * for the PG3 registration's entry adjustment (run 283/285) */
        desc_seed_dir();
        /* run 434: DQFAIL lazy re-arm — the desc-query wrapper fails
         * once per pass (blob/PG1/PG2 sites); rescue each pass's out
         * struct, capped at 4 hits.  Writing cc from the SIGTRAP
         * handler would re-trap the rewind (rip = the site itself). */
        if (regi_dqfail_rearm && regi_dqfail_idx >= 0) {
            regi_dqfail_rearm = 0;
            {
                static const u8 sig[2] = { 0x33, 0xc0 };
                u8 cur[2];
                if (regt_peek(0x1480b04f4, cur, sizeof(cur)) &&
                    !memcmp(cur, sig, sizeof(cur))) {
                    regi_write(0x1480b04f4, 0xcc);
                    regi_armed[regi_dqfail_idx] = 1;
                    LOGF("regi: DQFAIL re-armed for the next pass");
                } else {
                    LOGF("regi: DQFAIL re-arm skipped (site moved)");
                }
            }
        }
        /* regi: transient int3 probes on the init chain (D2_REGINT3=1;
         * armed once the init's arena is live) */
        regi_arm();
        /* dyni: dispatch-gap probes (run 315: also retried from this
         * beat — [TDT_ORIG] can fill AFTER the one-shot PRETK arm) */
        dyni_arm();
        /* post-mortem snapshot: the deny-storm exit bypasses
         * destructors (runs 321-324), so the beat copies the engine
         * counters + dispatch-logger ring into the shared file while
         * alive — read /tmp/d2_dyni_ring.bin after death */
        if (g_dyni_sh && engine_page) {
            u64 pgx = engine_page;
            struct dyni_snap *s = (struct dyni_snap *)&g_dyni_sh->snap;
            s->tdt_orig = *(volatile u64 *)(pgx + TDT_ORIG);
            s->tailexp = *(volatile u64 *)(pgx + TDT_TAILEXP);
            s->tailcnt = *(volatile u64 *)(pgx + TDT_TAILCNT);
            s->okcnt = *(volatile u64 *)(pgx + TDT_OKCNT);
            s->failcnt = *(volatile u64 *)(pgx + TDT_FAILCNT);
            s->fwdcnt = *(volatile u64 *)(pgx + TDT_FWDCNT);
            s->badssn = *(volatile u64 *)(pgx + TDT_BADSSNCNT);
            s->denycnt = *(volatile u64 *)(pgx + TDT_DENYCNT);
            s->lastssn = *(volatile u64 *)(pgx + TDT_LASTSSN);
            s->dlseq = *(volatile u64 *)(pgx + TDT_DLSEQ);
            for (int _i = 0; _i < 7; _i++) {
                s->glog[_i] = *(volatile u64 *)(pgx + TDT_GLOG + 8 * _i);
                s->g2log[_i] = *(volatile u64 *)(pgx + TDT_G2LOG + 8 * _i);
            }
            memcpy((void *)s->dlring,
                   (const void *)(pgx + TDT_DLRING), 8 * 32);
            static const u16 raws[8] =
                { 0x55, 0x23, 0x63, 0x18, 0x25, 0x85, 0x06, 0x0f };
            for (int _i = 0; _i < 8; _i++)
                s->remap2[_i] =
                    *(volatile u16 *)(pgx + TDT_REMAP2 + raws[_i] * 2);
            s->beats++;
        }
        /* ssnfix: seed the DRM SSN-tree miss path (run 295; kill-switch
         * D2_NOSSNFIX) */
        ssnfix_arm();
        /* regtc: exec-strip the init registration pages once the DRM
         * text carries the expected final bytes (5ms beat, arms once;
         * requires D2_REGTRACE + D2_REGSTRIP — see run 254 wedge) */
        regt_try_arm();
        /* apply a passthrough page's deferred re-strip once the flow
         * has moved on (a segment stopped or nothing is being traced) */
        if (g_regtc_pending && g_regtc_state != 2) {
            for (int _i = 0; _i < 3; _i++) {
                if (!(g_regtc_pending & (1 << _i)) ||
                    (g_regtc_consumed & (1 << _i)))
                    continue;
                if (mprotect((void *)(uintptr_t)regt_pages[_i], 0x1000,
                             PROT_READ) == 0) {
                    g_regtc_pending &= ~(1 << _i);
                    dprintf(regt_fd(), "[%d] regt: pending re-strip pg%d "
                            "applied\n", (int)getpid(), _i);
                }
            }
        }
        /* raw-tail dispatch heal (session 31): game process only, and
         * only once the dthunk has recorded the live dispatcher entry in
         * TDT_ORIG (the heal stub's expected-tables value derives from
         * it).  Gated on g_game_image so decoy wine processes never
         * patch anything.  D2_NOTAIL disables. */
        if (engine_page && g_game_image && g_thunk_installed &&
            !getenv("D2_NOTAIL")) {
            if (!g_tail_heal) {
                u64 orig = *(volatile u64 *)(engine_page + TDT_ORIG);
                if (orig)
                    tail_heal_install((u8 *)(uintptr_t)engine_page);
            }
            if (g_tail_heal)
                tail_scan_patch(engine_page);
        }
        /* keep the engine pointer installed (cheap, idempotent) and log
         * the game's gate_ptr lifecycle — but NEVER touch gate_ptr itself:
         * overriding it trips the protection's tamper checks (the
         * DbgUiRemoteBreakin self-destruct). */
        u64 engine_now = 0;
        int eng_read = mem_peek(ENGINE_SLOT, &engine_now, 8);
        static int eng_churn;
        if (eng_read && engine_now != engine_page + 0x16) {
            eng_churn++;
            int rv = engine_slot_write(engine_page + 0x16);
            u64 back = 0;
            int back_ok = mem_peek(ENGINE_SLOT, &back, 8);
            if (eng_churn <= 3 || (eng_churn & 63) == 0)
                LOGF("engine slot churn #%d: %lx -> repoke rv=%d back_ok=%d back=%lx",
                     eng_churn, engine_now, rv, back_ok, back);
        }
        /* dispatcher thunk: wine writes its dispatch pointer into
         * [0x7ffe1000] during ntdll init — wait for it, then flip the
         * slot to our remap thunk (see install_dispatcher_thunk). */
        if (!g_thunk_installed && !getenv("D2_NODTHUNK")) {
            u64 dprobe = 0;
            if (mem_peek(TDT_SLOT, &dprobe, 8) && dprobe) {
                if (install_dispatcher_thunk((u8 *)(uintptr_t)engine_page) == 0)
                    g_thunk_installed = 1;
            }
        }
        /* deferred console-trampoline arm (game process only: the hook
         * thread set g_cons_arm on its game path; this loop only reaches
         * here where the game's GATE_PTR globals are readable).  Arm the
         * flag only once the CRT console task is spinning — state var
         * [0x14b3187c8] == 1 — and the game has pushed real dispatch
         * volume through the gate (OKCNT >= 100), i.e. all DLL init is
         * long done (run 146: arming during loader init kills the
         * process).  The spin then feeds NtClose dispatches through
         * [0x7ffe1000], the next of which runs try_early_console(). */
        if (g_cons_arm && engine_page && g_game_image) {
            u32 cst = 0;
            u64 dlseq = *(volatile u64 *)(engine_page + TDT_DLSEQ);
            static int arm_beat;
            int want_log = ((arm_beat++) % 40) == 0;
            if (mem_peek(0x14b3187c8ULL, &cst, 4) && cst == 1 &&
                dlseq >= 1000) {
                *(volatile u8 *)(engine_page + TDT_CONS_FLAG) = 1;
                g_cons_arm = 0;
                LOGF("gate-preinstall: console trampoline ARMED at %lx+%x "
                     "(state=1 dlseq=%llu)", engine_page, TDT_CONS_FLAG,
                     (unsigned long long)dlseq);
                /* Run 150 RE: the console task (state machine at
                 * 0x14807211c, retried via the 0x148072290 wrapper) sets
                 * state=1 then runs _initterm_e(0x14828c730..0x14828c758)
                 * — the failing initializer is init4 at 0x1413211a0 (the
                 * CRT conio/stdio init: it calls
                 * api-ms-win-crt-conio!... via IAT 0x1482279c8 -> the
                 * game's ucrtbase, whose console setup fails because no
                 * console exists yet).  On failure the state machine
                 * returns 0xff WITHOUT resetting the state var, and the
                 * retry loop takes the state==1 path (fastfail report at
                 * 0x14807238c — pure user-mode in headless wine) forever:
                 * no dispatches ever again, so the armed trampoline
                 * starves.  Fix: patch the fail gate — the `je +0xa` at
                 * 0x148072179 after `test eax,eax` (0x148072177) — into an
                 * unconditional jmp, so the machine continues to the
                 * C-initializer _initterm and sets state=2; then reset the
                 * state var to 0 so the create path re-runs with the gate
                 * patched.  The armed trampoline still allocates the real
                 * console at the first dispatch after the loop unblocks. */
                {
                    u64 q = 0;
                    /* the je opcode sits at 0x148072179 = byte1 of the
                     * qword at 0x148072178 (byte0 = the `c0` of the
                     * `85 c0` test) — run 151: checked byte0, no patch */
                    if (mem_peek(0x148072178ULL, &q, 8) &&
                        ((q >> 8) & 0xff) == 0x74) {
                        u64 patched = (q & ~0xff00ULL) | 0xEB00;
                        int rv = slot_write(0x148072178ULL, patched);
                        u64 back = 0;
                        int bok = mem_peek(0x148072178ULL, &back, 8);
                        LOGF("console-task: fail-gate patch @148072179 "
                             "74->EB rv=%d back=%llx (want low16=eb0a)",
                             rv, (unsigned long long)back);
                        if (rv == 0 && bok &&
                            ((back >> 8) & 0xff) == 0xEB) {
                            u64 st = 0;
                            int srv = slot_write(0x14b3187c8ULL, 0);
                            LOGF("console-task: state var reset to 0 "
                                 "rv=%d (create path re-runs)", srv);
                        }
                    } else {
                        LOGF("console-task: fail-gate byte not 0x74 "
                             "(q=%llx) — no patch",
                             (unsigned long long)q);
                    }
                }
                /* Run 149: the CONOUT$ spin makes NO slot dispatches —
                 * dlseq froze at the arm point (2224) and never moved in
                 * 60s, so the armed trampoline starves.  Fire it from
                 * here: one wine syscall (NtDelayExecution) from THIS
                 * thread — its ntdll stub calls [0x7ffe1000], the
                 * trampoline sees an ntdll-origin dispatch with the flag
                 * armed and runs try_early_console on this thread.
                 * Only with a valid wine TEB (wine interposes
                 * pthread_create and gives every thread a TEB — verify
                 * gs:0x30 self-pointer via /proc/self/mem, EFAULT-safe,
                 * before any gs-relative access). */
                {
                    unsigned long gsbase = 0;
                    long rc = syscall(158 /*SYS_arch_prctl*/,
                                      0x1004 /*ARCH_GET_GS*/, &gsbase);
                    int teb_ok = 0;
                    if (rc == 0 && gsbase) {
                        int mfd = open("/proc/self/mem", O_RDONLY);
                        if (mfd >= 0) {
                            void *self = 0;
                            ssize_t nr = pread(mfd, &self, 8,
                                               (off_t)(gsbase + 0x30));
                            close(mfd);
                            teb_ok = (nr == 8 && self == (void *)gsbase);
                        }
                    }
                    if (teb_ok) {
                        int (*ntde)(int, void *) = (int (*)(int, void *))
                            pe_export("ntdll.dll", "NtDelayExecution", 0);
                        if (ntde) {
                            long long z = 0;
                            int src = ntde(0, &z);
                            LOGF("console: hook-thread stub fire "
                                 "NtDelayExecution -> %x", src);
                        } else {
                            LOGF("console: hook-thread fire: ntdll!"
                                 "NtDelayExecution not found");
                        }
                    } else {
                        LOGF("console: hook-thread fire skipped: "
                             "rc=%ld gs=%lx teb_ok=%d", rc, gsbase, teb_ok);
                    }
                }
            } else if (want_log) {
                LOGF("gate-preinstall: arm pending state=%u dlseq=%llu "
                     "(need state=1 dlseq>=1000)", cst,
                     (unsigned long long)dlseq);
            }
        }
        /* gate_ptr pre-install: the game's init allocates its gate page
         * THROUGH the gate dispatch (0x80b19d8 -> copy1 tail -> jmp
         * [gate_ptr]), which NULL-derefs until the init completes — the
         * Windows engine resolves this by pre-installing the gate before
         * the game runs.  Aim at the +0 entry: the tail protocol parks
         * the caller's return into r15 and rets into the stale parked
         * value (run 136/137: r15 held 0x7ba1a08d00, unmapped garbage =
         * the rip=0 derailment); the +0 xchg un-parks ([rsp] = return,
         * r15 = caller's old value), the V3 at +0x16 remaps through
         * TDT_REMAP, and the dispatcher's ret lands on the unit's
         * return.  The D2_NOSTATIC magic (c3 90) gives the +0 qword
         * hi16 0x90c3, which passes the UNPATCHED 0x97e7 integrity
         * check (|0x1725) our D2_LETALONE runs run under.
         * Only while gate_ptr is 0 — the init's own successful alloc
         * re-points it and from then on the game owns the gate. */
        if (gp == 0 && !getenv("D2_NOGP")) {
            int grv = slot_write(GATE_PTR_ADDR, engine_page);
            static int gp_logs;
            if (gp_logs < 3 || (gp_logs++ & 255) == 0)
                LOGF("gate-preinstall: gate_ptr 0 -> V3+0 un-park entry %lx (rv=%d)",
                     engine_page, grv);
        }
        if (flag == 0) {
            /* the game's init only stores gate_flag after its own gate
             * setup completes; with our trampoline already serving the
             * gate, mark it ready immediately so later checks (and any
             * init path that bails on a failed alloc) see a live gate */
            static const u8 one = 1;
            static int fl_logs;
            if (mem_poke(GATE_FLAG_ADDR, &one, 1) == 0 && fl_logs++ < 3)
                LOGF("gate-preinstall: gate_flag 0 -> 1");
        }
        u64 gbase = 0;
        mem_peek(GATE_BASE_ADDR, &gbase, 8);
        static u64 last_gbase;
        if (gbase != last_gbase) {
            LOGF("gate-preinstall: game gate page base %llx -> %llx (flag=%x)",
                 (unsigned long long)last_gbase, (unsigned long long)gbase, flag);
            last_gbase = gbase;
        }
        static int beats;
        if (++beats % 400 == 0)
            LOGF("preinstall alive: eng_read=%d eng=%lx gp=%lx gbase=%llx flag=%x peb=%lx "
                 "segvfix=%llu segvfwd=%llu",
                 eng_read, engine_now, gp, (unsigned long long)gbase, flag, g_peb,
                 (unsigned long long)g_segv_fixcnt,
                 (unsigned long long)g_segv_fwdcnt);
        if (gp != last_gp) {
            LOGF("gate-preinstall: gate_ptr %lx -> %lx (flag=%x)", last_gp, gp, flag);
            last_gp = gp;
        }
        /* session 52: arm the dispatch probes the moment the DRM's cc is
         * visible at the reject site (orig+0x368), instead of at AFSTAT —
         * the first dat-open dispatch runs BEFORE the AFSTAT handler arms
         * them, so its reject path was always invisible (run 344). */
        {
            static int early_tried;
            if (!early_tried && engine_page && g_thunk_installed) {
                u64 origv = 0;
                u8 b = 0;
                mem_peek(engine_page + TDT_ORIG, &origv, 8);
                if (origv && mem_peek(origv + 0x368, &b, 1) == 1 && b == 0xcc) {
                    early_tried = 1;
                    dyni_arm_disp();
                    LOGF("dyni: early arm (cc at reject site)");
                }
            }
        }
        peb_housekeeping();
        /* lpad stash (run 402): the proxy serves EVERY landing — the
         * first (dat-open) values get overwritten by later dispatches,
         * so log every CHANGE, rate-limited, not just the first. */
        if (engine_page) {
            static u64 last_stash, last_pre, last_ret;
            static u32 stash_logs;
            u64 stash = 0, pre = 0, reta = 0;
            mem_peek(engine_page + 0x11000, &stash, 8);
            mem_peek(engine_page + 0x11008, &pre, 8);
            mem_peek(engine_page + 0x11010, &reta, 8);
            if ((stash != last_stash || pre != last_pre ||
                 reta != last_ret) &&
                (stash != 0xdeadbeefdeadbeefULL || pre != 0) &&
                stash_logs < 24) {
                LOGF("lpad: #%u stash=%llx pre=%llx ret=%llx",
                     stash_logs,
                     (unsigned long long)stash,
                     (unsigned long long)pre,
                     (unsigned long long)reta);
                last_stash = stash;
                last_pre = pre;
                last_ret = reta;
                stash_logs++;
            }
        }
        /* G2LOG raw diff (run 408): the gate-entry logger stores the
         * RAW value each dispatch feeds the V3 gate (slot 5 = raw-eax).
         * Diff-log changes so we see what every dispatch carries. */
        if (engine_page) {
            static u64 last_raw;
            static u32 raw_logs;
            u64 raw = 0;
            mem_peek(engine_page + TDT_G2LOG + 5 * 8, &raw, 8);
            if (raw != last_raw && raw_logs < 24) {
                LOGF("g2raw: #%u raw=%llx", raw_logs,
                     (unsigned long long)raw);
                last_raw = raw;
                raw_logs++;
            }
        }
        static int diag_beats;
        if (++diag_beats % 400 == 0) {   /* ~every 2s */
            walk_ldr_notifications();
            walk_ldr_modules();
            if (g_thunk_installed && engine_page) {
                u64 okc = 0, failc = 0, fwdc = 0, badc = 0, last = 0;
                mem_peek(engine_page + TDT_OKCNT, &okc, 8);
                mem_peek(engine_page + TDT_FAILCNT, &failc, 8);
                mem_peek(engine_page + TDT_FWDCNT, &fwdc, 8);
                mem_peek(engine_page + TDT_BADSSNCNT, &badc, 8);
                mem_peek(engine_page + TDT_LASTSSN, &last, 8);
                LOGF("dthunk beat: ok=%llu fail=%llu fwd=%llu badssn=%llu "
                     "lastssn=%llx",
                     (unsigned long long)okc, (unsigned long long)failc,
                     (unsigned long long)fwdc, (unsigned long long)badc,
                     (unsigned long long)last);
                /* lpad stash: the call-[TDT_ORIG] proxy stores the raw
                 * NTSTATUS of the landpad continuation at pg+0x11000
                 * (pre-filled 0xdead.. at install); log once when it
                 * takes any other value. */
                if (!g_lpad_stash_seen) {
                    u64 stash = 0;
                    mem_peek(engine_page + 0x11000, &stash, 8);
                    if (stash != 0xdeadbeefdeadbeefULL) {
                        LOGF("lpad: stash=%llx (call-[TDT_ORIG] result)",
                             (unsigned long long)stash);
                        g_lpad_stash_seen = 1;
                    }
                }
            }
        }
    }
}

static NTSTATUS wrap_NtFreeVirtualMemory(HANDLE proc, void **base, u64 *size, u32 type)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, void **, u64 *, u32))
                   hook_orig_by_ssn(0x1e))(proc, base, size, type);
    LOGF("wrap_NtFreeVM(proc=%p base=%p -> %x)", proc, base ? *base : 0, st);
    return st;
}
static NTSTATUS wrap_NtProtectVirtualMemory(HANDLE proc, void **base, u64 *size, u32 newprot, u32 *oldprot)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, void **, u64 *, u32, u32 *))
                   hook_orig_by_ssn(0x50))(proc, base, size, newprot, oldprot);
    if ((u64)(base ? *base : 0) >= 0x7fff00000000ULL && (u64)(base ? *base : 0) < 0x800000000000ULL)
        LOGF("wrap_NtProtectVM *** HIGH BASE *** proc=%p base=%p sz=%lx prot=%x -> %x",
             proc, base ? *base : 0, size ? *size : 0, newprot, st);
    return st;
}

/* ---- debug-attach interception: the protection's helper children
 * debug-attach to the game (NtDebugActiveProcess, SSN 0x8a); wine then
 * delivers a DbgUiRemoteBreakin thread whose int3 (gated on
 * PEB->BeingDebugged) kills the game when the helper dies before
 * consuming the debug event.  Deny the attach by default;
 * D2_ALLOWDEBUG=1 passes it through for experiments. */
static NTSTATUS emu_NtDebugActiveProcess(HANDLE proc, HANDLE dbg)
{
    LOGF("emu_NtDebugActiveProcess(proc=%p dbg=%p)", proc, dbg);
    if (getenv("D2_ALLOWDEBUG")) {
        NTSTATUS st = ((NTSTATUS (*)(HANDLE, HANDLE))hook_orig_by_ssn(0x8a))(proc, dbg);
        LOGF("  NtDebugActiveProcess passthrough -> %08x", st);
        return st;
    }
    return 0xC0000022; /* STATUS_ACCESS_DENIED */
}
static NTSTATUS emu_NtCreateDebugObject(HANDLE *handle, OBJECT_ATTRIBUTES *attr, ULONG flags)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, OBJECT_ATTRIBUTES *, ULONG))
                   hook_orig_by_ssn(0xa6))(handle, attr, flags);
    LOGF("emu_NtCreateDebugObject -> %08x h=%p", st, handle ? *handle : 0);
    return st;
}
static NTSTATUS emu_NtRemoveProcessDebug(HANDLE proc, HANDLE dbg)
{
    LOGF("emu_NtRemoveProcessDebug(proc=%p dbg=%p)", proc, dbg);
    return ((NTSTATUS (*)(HANDLE, HANDLE))hook_orig_by_ssn(0xd4))(proc, dbg);
}

/* ---- BeingDebugged suppression: wine sets PEB->BeingDebugged when a
 * debug port exists; the game's DbgUiRemoteBreakin path int3s on it.
 * wine_capture_peb() runs on a game thread (a wrap/emu entry) and reads
 * TEB->ProcessEnvironmentBlock via gs.  NEVER call wine syscall handlers
 * from lpcemu's own pthreads — they have no TEB and the call wedges the
 * hook thread (seen in run 45: game threads became unptraceable). */
static void wine_capture_peb(void)
{
    if (g_peb) return;
    u64 teb = 0, peb = 0;
    asm volatile("movq %%gs:0x30, %0" : "=r"(teb) :: "memory");
    if (teb < 0x10000 || teb >= 0x800000000000ULL) return;
    if (direct_peek(teb + 0x60, &peb, 8) != 0) return;
    if (peb < 0x10000 || peb >= 0x800000000000ULL) return;
    g_peb = peb;
    LOGF("peb captured at %lx (teb %lx)", peb, teb);
}

/* fallback PEB discovery without a wine TEB: scan writable maps for TEBs
 * (self-pointer at +0x30) and take the PEB pointer their +0x60 slots
 * agree on.  Runs once, from the preinstall thread. */
static void scan_find_peb(void)
{
    if (g_peb) return;
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "rw")) continue;
        u64 lo = 0, hi = 0;
        if (sscanf(line, "%lx-%lx", &lo, &hi) != 2) continue;
        if (hi - lo > 0x4000000) continue;         /* skip huge regions */
        if (hi - lo < 0x1000) continue;
        size_t len = hi - lo;
        u8 *buf = malloc(len);
        if (!buf) continue;
        int fd = open("/proc/self/mem", O_RDONLY);
        if (fd < 0 || pread(fd, buf, len, (off_t)lo) != (ssize_t)len) {
            if (fd >= 0) close(fd);
            free(buf);
            continue;
        }
        close(fd);
        u64 tally = 0;
        int votes = 0;
        for (u64 off = 0; off + 0x68 <= len; off += 8) {
            u64 t;
            memcpy(&t, buf + off, 8);
            if (t != lo + off) continue;           /* TEB self-pointer */
            u64 p;
            memcpy(&p, buf + off + 0x60, 8);
            if (p < 0x10000 || p >= 0x800000000000ULL) continue;
            tally = p;
            votes++;
            if (votes >= 3) break;
        }
        free(buf);
        if (votes) {
            g_peb = tally;
            LOGF("peb found by scan at %lx (%d teb vote(s))", tally, votes);
            break;
        }
    }
    fclose(f);
}

/* housekeeping called every preinstall tick: log BeingDebugged changes;
 * zero it only with D2_ZEROBD (it may be a deliberate game canary —
 * zeroing could itself read as tamper). */
static void peb_housekeeping(void)
{
    if (!g_peb) return;
    u8 bd = 0;
    if (direct_peek(g_peb + 2, &bd, 1) == 0 && bd != 0) {
        static u8 last_bd;
        if (bd != last_bd) {
            LOGF("PEB.BeingDebugged is %02x%s", bd,
                 getenv("D2_ZEROBD") ? " — zeroing" : "");
            last_bd = bd;
        }
        if (getenv("D2_ZEROBD")) {
            u8 z = 0;
            direct_poke(g_peb + 2, &z, 1);
        }
    }
}

/* ---- LDR notification + module churn diagnostics ----
 * Run 69 death: wine reported "stack overflow" with ExceptionAddress at
 * PE ntdll RVA 0x45b0e — inside call_ldr_notifications (RVA 0x459a0),
 * wine's LDR_DLL_NOTIFICATION dispatcher (list head RVA 0x75470, entries
 * {Flink,Blink,callback@0x10,context@0x18}).  A registered callback that
 * re-enters the loader recurses until the stack dies.  Walk the callback
 * list and the PEB module list every ~2s so the run log shows who
 * registered and which module churns. */

/* ntdll_base/end are defined with the derail-heal helpers above */

static void module_of(u64 va, char *out, size_t n)
{
    snprintf(out, n, "?%lx", (unsigned long)va);
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[512], best[256] = "";
    u64 bs = 0;
    while (fgets(line, sizeof(line), f)) {
        u64 s, e; char dash;
        if (sscanf(line, "%lx%c%lx", &s, &dash, &e) != 3 || dash != '-')
            continue;
        if (s <= va && va < e && s >= bs) {
            bs = s;
            char *p = strrchr(line, '/');
            if (p) {
                char *q = strchr(p, '\n');
                if (q) *q = 0;
                snprintf(best, sizeof(best), "%s", p + 1);
            }
        }
    }
    fclose(f);
    if (best[0])
        snprintf(out, n, "%s+0x%lx", best, (unsigned long)(va - bs));
}

static void walk_ldr_notifications(void)
{
    if (!g_ntdll_base) return;
    u64 head = (u64)(uintptr_t)g_ntdll_base + 0x75470;
    u64 e = 0;
    if (mem_peek(head, &e, 8)) return;
    static u64 last[16];
    static int last_n = -1;
    u64 cbs[16] = {0};
    int n = 0;
    while (e != head && n < 16) {
        if (e < 0x10000 || e > 0x7fffffffffffULL) { n = -1; break; }
        u64 cb = 0, nx = 0;
        if (mem_peek(e + 0x10, &cb, 8) || mem_peek(e, &nx, 8)) break;
        cbs[n++] = cb;
        e = nx;
    }
    if (n == last_n && !memcmp(cbs, last, sizeof(u64) * (n > 0 ? n : 1)))
        return;
    last_n = n;
    memcpy(last, cbs, sizeof(last));
    LOGF("ldr-notif list: %d callback(s)", n);
    for (int i = 0; i < n; i++) {
        char where[300];
        module_of(cbs[i], where, sizeof(where));
        LOGF("ldr-notif [%d] cb=%lx (%s)", i, cbs[i], where);
    }
}

static void walk_ldr_modules(void)
{
    if (!g_peb) return;
    u64 ldr = 0;
    if (mem_peek(g_peb + 0x18, &ldr, 8) || !ldr) return;
    u64 head = ldr + 0x10, e = 0;
    if (mem_peek(head, &e, 8) || !e) return;
    static char seen[96][28];
    static int nseen, last_count = -1;
    char news[600] = {0};
    int n = 0;
    while (e != head && n < 512) {
        if (e < 0x10000 || e > 0x7fffffffffffULL) break;
        u16 len = 0;
        u64 buf = 0, nx = 0;
        mem_peek(e + 0x58, &len, 2);
        mem_peek(e + 0x60, &buf, 8);
        if (buf && len && len < 92) {
            u8 raw[92];
            if (!mem_peek(buf, raw, len)) {
                char name[28] = {0};
                int m = 0;
                for (int i = 0; i + 1 < len && m < 23; i += 2) {
                    u8 c = raw[i];
                    name[m++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
                }
                int known = 0;
                for (int i = 0; i < nseen; i++)
                    if (!strcmp(seen[i], name)) { known = 1; break; }
                if (!known && nseen < 96) {
                    snprintf(seen[nseen++], sizeof(seen[0]), "%s", name);
                    size_t l = strlen(news);
                    snprintf(news + l, sizeof(news) - l, " %s", name);
                }
            }
        }
        n++;
        if (mem_peek(e, &nx, 8) || !nx) break;
        e = nx;
    }
    if (n != last_count || news[0]) {
        LOGF("ldr modules: count=%d%s%s", n, news[0] ? " new:" : "", news);
        last_count = n;
    }
}

/* ---- death-path interposition ----
 * Run 69: the process vanished at ~150s with no hooked-syscall traffic,
 * no kernel trap and no wine terminate-log.  Interpose the libc death
 * paths and log the caller before forwarding, so a silent exit names
 * itself.  External SIGKILL remains invisible here (by design). */
static void death_log(const char *what, long code, void *ra)
{
    char where[300] = "unknown";
    if (ra)
        module_of((u64)(uintptr_t)ra, where, sizeof(where));
    fprintf(stderr, "[lpcemu] DEATH-PATH %s(%ld) from %s\n", what, code, where);
    /* module_of offsets can land mid-segment (last matching mapping
     * wins); the raw ra resolves the true site against the unix-ntdll
     * base offline (run 218: _exit(0) after VEHDEL was unresolvable). */
    LOGF("DEATH-PATH %s(%ld) from %s ra=%llx", what, code, where,
         (unsigned long long)(uintptr_t)ra);
}

/* Runs 93-97: the game died SIGSYS on exit(60) with the filter's TRAP
 * delivery landing on SIG_DFL — si_code SYS_SECCOMP in the core, handler
 * never logging, rearm poll never seeing a replacement.  Something resets
 * the SIGSYS disposition (sigaction) between our arm and the exit, faster
 * than any poll.  Defend synchronously: PLT-level sigaction calls aimed at
 * SIGSYS are faked as success without performing them; raw
 * rt_sigaction(SIGSYS) is trapped by the seccomp filter and faked in the
 * sigsys handler. */
int sigaction(int signum, const struct sigaction *act, struct sigaction *old)
{
    static int (*real_sigaction)(int, const struct sigaction *,
                                 struct sigaction *);
    if (!real_sigaction)
        real_sigaction = (int (*)(int, const struct sigaction *,
                                  struct sigaction *))dlsym(RTLD_NEXT,
                                                            "sigaction");
    if (act && signum == SIGSYS && g_tripwire_armed &&
        act->sa_sigaction != gate_sigsys_handler) {
        LOGF("sigaction(SIGSYS -> %p) DROPPED (tripwire handler kept)",
             (void *)(uintptr_t)act->sa_sigaction);
        return 0;
    }
    if (real_sigaction)
        return real_sigaction(signum, act, old);
    return syscall(SYS_rt_sigaction, signum, act, old, sizeof(sigset_t));
}

void exit(int code)
{
    death_log("exit", code, __builtin_return_address(0));
    static void (*real_exit)(int);
    if (!real_exit)
        real_exit = (void (*)(int))dlsym(RTLD_NEXT, "exit");
    if (real_exit)
        real_exit(code);
    syscall(SYS_exit_group, code);
    for (;;) syscall(SYS_exit, code);
}

void _exit(int code)
{
    death_log("_exit", code, __builtin_return_address(0));
    syscall(SYS_exit_group, code);
    for (;;) syscall(SYS_exit, code);
}

void abort(void)
{
    death_log("abort", -1, __builtin_return_address(0));
    static void (*real_abort)(void);
    if (!real_abort)
        real_abort = (void (*)(void))dlsym(RTLD_NEXT, "abort");
    if (real_abort)
        real_abort();
    for (;;) syscall(SYS_exit_group, 134);
}

/* log-only: who creates threads, and with which start address */
static NTSTATUS wrap_NtCreateThreadEx(HANDLE *handle, ACCESS_MASK access,
                                      OBJECT_ATTRIBUTES *attr, HANDLE proc,
                                      void *start, void *arg, ULONG flags,
                                      u64 zero_bits, u64 stack_sz,
                                      u64 max_stack, void *attr_list)
{
    wine_capture_peb();
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *,
                                  HANDLE, void *, void *, ULONG, u64,
                                  u64, u64, void *))
                   hook_orig_by_ssn(0x85))(handle, access, attr, proc, start,
                                           arg, flags, zero_bits, stack_sz,
                                           max_stack, attr_list);
    LOGF("wrap_NtCreateThreadEx(proc=%p start=%p arg=%p flags=%x) -> %08x h=%p",
         proc, start, arg, flags, st, handle ? *handle : 0);
    return st;
}

/* ---- terminate-path forensics (the post-breakin self-destruct) ----
 * fn_array slots hooked here are the GATE_REMAP destinations of the
 * game's 22H2 SSNs: game 0x2c (NtTerminateProcess) -> wine stub 0xf7,
 * game 0x52 (NtTerminateThread) -> wine stub 0xda.  Wine-internal
 * terminates flow through the same slots, so caller RIP distinguishes
 * game image (0x140xxxxxxx) / ntdll (0x6ffffffxxxxx) / lpcemu ELF.
 * Log-only unless D2_NOTERM=1, which refuses process termination (and
 * off-thread thread termination) outright. */
static int g_noterm = -1;
static int g_term_deny_logged;

static NTSTATUS wrap_NtTerminateProcess(HANDLE handle, long exit_code)
{
    if (g_noterm < 0) g_noterm = getenv("D2_NOTERM") ? 1 : 0;
    LOGF("NtTerminateProcess: caller=%p handle=%p code=%lx",
         __builtin_return_address(0), handle, (long)exit_code);
    if (g_noterm) {
        /* The game must never die through this path (any code).  Other
         * wine processes (explorer, services) exit with code 0 routinely
         * — denying those wedges them in a retry storm (run 91: explorer
         * looped NtTerminateProcess(-1,0) 9.6M times) — outside the game
         * only the c0000005 suicide pattern is denied. */
        int deny = g_game_image ||
                   ((unsigned long)exit_code & 0xffffffffUL) == 0xc0000005UL;
        if (deny) {
            if (g_term_deny_logged < 50) {
                g_term_deny_logged++;
                LOGF("NtTerminateProcess: DENIED (D2_NOTERM, #%d, game=%d)",
                     g_term_deny_logged, g_game_image);
            }
            return 0xC0000022; /* STATUS_ACCESS_DENIED */
        }
    }
    u64 f = hook_orig_by_ssn(0x02c);
    if (!f) return 0xC0000001;
    return ((NTSTATUS (*)(HANDLE, long))f)(handle, exit_code);
}

static NTSTATUS wrap_NtTerminateThread(HANDLE handle, long exit_code)
{
    /* run 452: a wedged boot spun this wrapper ~380k times/sec (wine
     * thread-exit retrying) and the unconditional LOGF filled /tmp
     * (tmpfs = RAM) twice in minutes.  Throttle: first 50, then one
     * per 65536th call. */
    static volatile u32 ntt_log_cnt;
    u32 ln = __sync_fetch_and_add(&ntt_log_cnt, 1);
    if (g_noterm < 0) g_noterm = getenv("D2_NOTERM") ? 1 : 0;
    if (ln < 50 || (ln & 0xffff) == 0)
        LOGF("NtTerminateThread: caller=%p handle=%p code=%lx",
             __builtin_return_address(0), handle, (long)exit_code);
    if (g_noterm) {
        int off_thread = handle && handle != (HANDLE)-1 && handle != (HANDLE)-2;
        int suicide = ((unsigned long)exit_code & 0xffffffffUL) == 0xc0000005UL;
        if (g_game_image || off_thread || suicide) {
            if (g_term_deny_logged < 50) {
                g_term_deny_logged++;
                LOGF("NtTerminateThread: DENIED (D2_NOTERM, #%d, game=%d)",
                     g_term_deny_logged, g_game_image);
            }
            return 0xC0000022;
        }
    }
    u64 f = hook_orig_by_ssn(0x053);
    if (!f) return 0xC0000001;
    return ((NTSTATUS (*)(HANDLE, long))f)(handle, exit_code);
}

static struct syscall_entry g_hooks[] = {
    /* LPC family — SSNs are Windows 10 22H2 (j00ru table), matching the
     * game's tree.  is_lpc=1 hooks stay installed even with the gate SSN
     * remap active (the remap table passes these through unchanged so the
     * raw SSN reaches the hooked slot).  The wrap_* entries below are
     * diagnostics only and are skipped while the remap is on.
     * NtListenPort (22H2 0x105), NtRegisterThreadTerminatePort (0x16f) and
     * NtSecureConnectPort (0x187) are OUTSIDE the game's tree (0..258) and
     * cannot be hooked — the game listens via NtReplyWaitReceivePort. */
    { "NtAcceptConnectPort",          0x002, emu_NtAcceptConnectPort, 0, 1 },
    { "NtReplyWaitReceivePort",       0x00b, emu_NtReplyWaitReceivePort, 0, 1 },
    { "NtReplyPort",                  0x00c, emu_NtReplyPort, 0, 1 },
    { "NtImpersonateClientOfPort",    0x01f, emu_NtImpersonateClientOfPort, 0, 1 },
    { "NtRequestWaitReplyPort",       0x022, emu_NtRequestWaitReplyPort, 0, 1 },
    { "NtReplyWaitReceivePortEx",     0x02b, emu_NtReplyWaitReceivePortEx, 0, 1 },
    { "NtReadRequestData",            0x054, emu_NtReadRequestData, 0, 1 },
    { "NtWriteRequestData",           0x057, emu_NtWriteRequestData, 0, 1 },
    /* SSN fields are WINE stub numbers.  The game resolves syscalls from
     * the live ntdll at init (its tree max value = wine's stub count) and
     * dispatches wine SSNs — the engine-page remap is a runtime identity
     * table for exactly that reason.  The old 0x9e/0xa0/0xb8 entries were
     * Win10-19045 numbers left over from the pre-identity design: with the
     * identity table they point at NtInitializeNlsFiles/NtListenPort/
     * NtOpenThread and the emu handlers can never fire.  0x73/0x74/0x81
     * are wine's NtCompleteConnectPort/NtConnectPort/NtCreatePort. */
    { "NtCompleteConnectPort",        0x073, emu_NtCompleteConnectPort, 0, 1 },
    { "NtConnectPort",                0x074, emu_NtConnectPort, 0, 1 },
    { "NtCreatePort",                 0x081, emu_NtCreatePort, 0, 1 },
    { "NtListenPort",                 0x0a0, emu_NtListenPort, 0, 1 },
    { "NtDebugActiveProcess",         0x08a, emu_NtDebugActiveProcess, 0, 1 },
    { "NtCreateDebugObject",          0x0a6, emu_NtCreateDebugObject, 0, 1 },
    { "NtRemoveProcessDebug",         0x0d4, emu_NtRemoveProcessDebug, 0, 1 },
    { "NtCreateThreadEx",             0x085, wrap_NtCreateThreadEx, 0, 1 },
    { "NtTerminateProcess",           0x02c, wrap_NtTerminateProcess, 0, 1 },
    { "NtTerminateThread",            0x053, wrap_NtTerminateThread, 0, 1 },
    { "NtOpenProcess",                0x026, wrap_NtOpenProcess, 0, 0 },
    { "NtQuerySystemInformation",     0x036, wrap_NtQuerySystemInformation, 0, 0 },
    { "NtMapViewOfSection",           0x028, wrap_NtMapViewOfSection, 0, 0 },
    { "NtCreateSection",              0x04a, wrap_NtCreateSection, 0, 0 },
    { "NtDuplicateObject",            0x03c, wrap_NtDuplicateObject, 0, 0 },
    { "NtSetInformationProcess",      0x01c, wrap_NtSetInformationProcess, 0, 0 },
    { "NtOpenSection",                0x037, wrap_NtOpenSection, 0, 0 },
    { "NtCreateFile",                 0x055, wrap_NtCreateFile, 0, 1 },
    { "NtOpenFile",                   0x033, wrap_NtOpenFile, 0, 1 },
    { "NtAllocateVirtualMemory",      0x018, wrap_NtAllocateVirtualMemory, 0, 0 },
    { "NtFreeVirtualMemory",          0x01e, wrap_NtFreeVirtualMemory, 0, 0 },
    { "NtProtectVirtualMemory",       0x050, wrap_NtProtectVirtualMemory, 0, 0 },
};

static int addr_in_ntdll(u64 v) { return v >= g_ntdll_base && v < g_ntdll_end; }

static u64 g_fn_array;
static u64 g_table_addr;

static int patch_entry(u64 fnaddr, void *emu)
{
    /* movabs rax, emu; jmp rax  (12 bytes) */
    u8 patch[12];
    patch[0] = 0x48; patch[1] = 0xB8;
    u64 t = (u64)(uintptr_t)emu;
    memcpy(patch + 2, &t, 8);
    patch[10] = 0xFF; patch[11] = 0xE0;
    FILE *m = fopen("/proc/self/mem", "r+b");
    if (!m) return -1;
    if (fseek(m, (long)fnaddr, SEEK_SET) < 0) { fclose(m); return -1; }
    fwrite(patch, 1, sizeof(patch), m);
    fclose(m);
    /* verify */
    m = fopen("/proc/self/mem", "rb");
    u8 back[12];
    fseek(m, (long)fnaddr, SEEK_SET);
    if (fread(back, 1, 12, m) != 12) { fclose(m); return -1; }
    fclose(m);
    if (memcmp(back, patch, 12) != 0) return -1;
    return 0;
}

/* spawn the fake helper (lsass.exe) inside the same wine session, so the
 * game's Toolhelp process scan finds it during protection init. Called from
 * the hook thread (final image, ~50ms after exec - well before the scan). */
static void spawn_fake_lsass(void)
{
    /* already running? */
    DIR *d = opendir("/proc");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            char pcmd[512] = {0};
            char path[96];
            snprintf(path, sizeof(path), "/proc/%.20s/cmdline", e->d_name);
            FILE *f = fopen(path, "r");
            if (f) { size_t n = fread(pcmd, 1, sizeof(pcmd) - 1, f); (void)n; fclose(f); }
            if (strstr(pcmd, "lsass.exe")) { closedir(d); LOGF("lass already running (pid %.6s)", e->d_name); return; }
        }
        closedir(d);
    }
    /* derive wine64 path from our own preloader path:
     * <proton>/files/lib/wine/x86_64-unix/wine-preloader -> <proton>/files/bin/wine64 */
    char self[512] = {0};
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) return;
    self[n] = 0;
    char *bin = strstr(self, "/lib/wine/");
    if (!bin) return;
    *bin = 0;
    /* self now ends with ".../GDK-Proton-xuser/files" (cut at "/lib/wine/") */
    char wine64[600], lass[600];
    snprintf(wine64, sizeof(wine64), "%s/bin/wine64", self);
    const char *pfx = getenv("WINEPREFIX");
    if (!pfx) pfx = "/home/marley/.local/share/bedrock-on-linux/compatdata/pfx";
    snprintf(lass, sizeof(lass), "%s/drive_c/lpctest/lsass.exe", pfx);
    pid_t p = fork();
    if (p < 0) return;
    if (p == 0) {
        setsid();
        int devnull = open("/tmp/lsass_spawn.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); }
        setenv("WINEDEBUG", "-all", 1);
        execl(wine64, wine64, lass, "/c", "ping", "-n", "100000", "127.0.0.1", (char *)NULL);
        {
            char eb[256];
            int el = snprintf(eb, sizeof(eb), "execl failed: %s errno=%d\n", wine64, errno);
            if (devnull >= 0) (void)!write(devnull, eb, el);
        }
        _exit(127);
    }
    LOGF("spawned fake lsass.exe (unix pid %d)", p);
}

static void spawn_console_holder(void)
{
    /* The game's UI init opens \??\CONOUT$ (console output device symlink).
     * No process in this session ever creates a wine console (all are GUI
     * processes or detached CUI without an inherited console - the fake
     * lsass gets unix-fd passthrough stdout, console_flags=0), so the
     * symlink does not exist and the open returns INVALID_HANDLE right
     * before the game thread dies (run 101 trace).  Keep a headless
     * conhost+cmd alive so a console - and its \??\CONOUT$ - exists
     * session-wide.  The holder inherits the game's WINEDEBUG, so its
     * create_console call is visible in /tmp/d2_conhost.log. */
    if (getenv("D2_NOCONSOLE")) return;
    DIR *d = opendir("/proc");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d))) {
            if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
            char pcmd[512] = {0};
            char path[96];
            snprintf(path, sizeof(path), "/proc/%.20s/cmdline", e->d_name);
            FILE *f = fopen(path, "r");
            if (f) { size_t n = fread(pcmd, 1, sizeof(pcmd) - 1, f); (void)n; fclose(f); }
            if (strstr(pcmd, "conhost.exe") || strstr(pcmd, "system32/ping.exe") ||
                strstr(pcmd, "system32/start.exe")) { closedir(d); LOGF("console holder already running (pid %.6s)", e->d_name); return; }
        }
        closedir(d);
    }
    char self[512] = {0};
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n <= 0) return;
    self[n] = 0;
    char *bin = strstr(self, "/lib/wine/");
    if (!bin) return;
    *bin = 0;
    char wine64[600];
    snprintf(wine64, sizeof(wine64), "%s/bin/wine64", self);
    /* A CUI PE started on a unix terminal gets a tty-backed wine console
     * (create_console -> \??\CONIN$/CONOUT$ symlinks); detached CUI PEs
     * get NO console (runs 99-105: fake lsass/ping are console-less).
     * conhost.exe takes no positional child command (run 103) and cmd's
     * `start` did not pass CREATE_NEW_CONSOLE (run 105, flags=4 only), so
     * host ping.exe directly on a pty: ping loops ~forever and the pty
     * buffer self-throttles its output.  Run 104: a bare "cmd.exe" argv
     * never reaches new_process - always pass the full prefix path. */
    /* wine's start.exe (standalone PE, not cmd's builtin which passed
     * flags=4 only in run 105) is the canonical console creator:
     * CreateProcess(CREATE_NEW_CONSOLE) -> kernel32 spawns a headless
     * conhost -> create_console -> \??\CONIN$/CONOUT$ symlinks exist
     * session-wide.  ping.exe loops ~forever so the console stays. */
    const char *pfx2 = getenv("WINEPREFIX");
    if (!pfx2) pfx2 = "/home/marley/.local/share/bedrock-on-linux/compatdata/pfx";
    char startp[700], pingp[700];
    snprintf(startp, sizeof(startp), "%s/drive_c/windows/system32/start.exe", pfx2);
    snprintf(pingp, sizeof(pingp), "%s/drive_c/windows/system32/ping.exe", pfx2);
    pid_t p = fork();
    if (p < 0) return;
    if (p == 0) {
        setsid();
        int devnull = open("/tmp/d2_conhost.log", O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); }
        /* run 109: a unix path arg (leading '/') parses as an unknown
         * option in start.exe; bare "ping.exe" resolves via the loader
         * path (the fake lsass's bare "ping" worked in run 101). */
        execl(wine64, wine64, startp, "/min", "ping.exe",
              "-n", "100000", "127.0.0.1", (char *)NULL);
        _exit(127);
    }
    LOGF("spawned console holder via start.exe (unix pid %d)", p);
}

static u64 hook_orig_by_ssn(u32 ssn)
{
    for (size_t i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++)
        if (g_hooks[i].ssn == ssn) return g_hooks[i].orig;
    return 0;
}

static void hook_all(void)
{
    /* map the game's "driver channel" page at 0x7fff00003000: on Windows the
     * anti-cheat driver places its shared page right above KSH; under wine
     * nothing maps there and the game's probe loop spins forever. Skipped in
     * reduced-hook mode: non-game processes need neither the channel page nor
     * a fake lsass. */
    if (!g_reduced_hooks) {
        {
            void *p = mmap((void *)0x7fff00003000, 0x2000, PROT_READ | PROT_WRITE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            LOGF("channel page mmap(0x7fff00003000) -> %p errno=%d", p, p == MAP_FAILED ? errno : 0);
        }
        /* runs 115/116: the game also derefs 0x7fff00000000+ (fault addr
         * 0x7fff00000006, 0x...016, 0x...44b on the storming thread's
         * stack): the driver-shared region starts 0x3000 BELOW the known
         * channel page.  Map the whole span so the marshalled syscall
         * buffers exist; content stays zero-filled for now. */
        {
            void *p = mmap((void *)0x7fff00000000, 0x3000, PROT_READ | PROT_WRITE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            LOGF("ksh-low page mmap(0x7fff00000000) -> %p errno=%d", p, p == MAP_FAILED ? errno : 0);
        }
        /* run 405: the marshalled-syscall buffers also live at
         * 0x7fff08000000 (a wine impl write-faulted there,
         * DERAILREJECT-storming the thread — the healer rightly
         * refuses a plain missing mapping).  Map the span like the
         * channel pages above. */
        {
            void *p = mmap((void *)0x7fff08000000, 0x20000, PROT_READ | PROT_WRITE,
                           MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            LOGF("channel-hi page mmap(0x7fff08000000) -> %p errno=%d", p, p == MAP_FAILED ? errno : 0);
        }
        spawn_fake_lsass();
        spawn_console_holder();
    }
    /* locate ntdll mappings and the syscall table */
    {
        FILE *fm = fopen("/proc/self/maps", "r");
        char line[512];
        u64 data_start = 0, data_end = 0;
        u64 lowest = ~0ULL, highest = 0;
        while (fgets(line, sizeof(line), fm)) {
            if (strstr(line, "/lpcemu.so")) {
                u64 a, b; char perms[8];
                if (sscanf(line, "%lx-%lx %4s", &a, &b, perms) == 3 &&
                    perms[2] == 'x') {
                    if (!g_lpbase || a < g_lpbase) g_lpbase = a;
                    if (b > g_lpend) g_lpend = b;
                }
                continue;
            }
            if (!strstr(line, "/ntdll.so")) continue;
            u64 a, b; char perms[8];
            if (sscanf(line, "%lx-%lx %4s", &a, &b, perms) != 3) continue;
            if (a < lowest) lowest = a;
            if (b > highest) highest = b;
            if (perms[0] == 'r' && perms[1] == 'w' && !data_start) { data_start = a; data_end = b; }
        }
        fclose(fm);
        if (!data_start) { LOGF("hook: ntdll data not found"); return; }
        g_ntdll_base = lowest;
        g_ntdll_end = highest;

        FILE *m = fopen("/proc/self/mem", "rb");
        for (u64 p = data_start; p < data_end - 0x18; p += 8) {
            u64 v0, v1, v2;
            if (fseek(m, (long)p, SEEK_SET) < 0) continue;
            if (fread(&v0, 8, 1, m) != 1) continue;
            if (v0 < lowest || v0 > lowest + 0x400000) continue;
            if (fseek(m, (long)(p + 8), SEEK_SET) < 0) continue;
            if (fread(&v1, 8, 1, m) != 1) continue;
            if (v1 != 0) continue;
            if (fseek(m, (long)(p + 0x10), SEEK_SET) < 0) continue;
            if (fread(&v2, 8, 1, m) != 1) continue;
            if (v2 != 0x102) continue;
            g_table_addr = p;
            g_fn_array = v0;
            break;
        }
        fclose(m);
    }
    if (!g_fn_array) { LOGF("hook: syscall table not found"); return; }
    LOGF("hook: table=%lx fn_array=%lx", g_table_addr, g_fn_array);

    /* redirect the syscall table entries themselves: the table lives in
     * writable data; saving the original pointer lets wrap hooks call it */
    int ok = 0;
    FILE *m = fopen("/proc/self/mem", "r+b");
    for (size_t i = 0; i < sizeof(g_hooks) / sizeof(g_hooks[0]); i++) {
        /* With the gate SSN remap active the game's non-LPC calls land on
         * wine's real handlers directly — keep the diagnostic wrap_*
         * hooks off (they would hijack wine functions at Windows-numbered
         * slots).  The LPC family hooks stay: the engine-page table is a
         * runtime IDENTITY map (the game dispatches wine SSNs it resolved
         * from live ntdll at init), so the game's raw wine SSN reaches
         * the hooked slot directly and the port emulation handles the
         * handshake end-to-end. */
        if (getenv("D2_NO_LPCH")) continue;   /* diag: hooks off entirely */
        /* D2_LPCH_ONLY=2,a0,b8: install only the listed LPC hooks.
         * The debug-attach hooks (0x8a/0xa6/0xd4) install regardless —
         * the attach comes from helper children, not the gated game. */
        const char *only = getenv("D2_LPCH_ONLY");
        int is_dbg_hook = (g_hooks[i].ssn == 0x8a || g_hooks[i].ssn == 0xa6 ||
                           g_hooks[i].ssn == 0xd4 || g_hooks[i].ssn == 0x85);
        if (only && only[0] && !is_dbg_hook) {
            char buf[128];
            snprintf(buf, sizeof(buf), "%s", only);
            int found = 0;
            for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
                u32 v = (u32)strtoul(tok, NULL, 16);
                if (v == g_hooks[i].ssn) { found = 1; break; }
            }
            if (!found) continue;
        }
        /* Reduced-hook mode (non-game wine processes): only the debug-chain
         * hooks (0x8a deny / 0xa6 / 0xd4) plus the two terminate wrappers
         * (0x2c/0x53 — pass non-game exits, deny 0xc0000005). */
        if (g_reduced_hooks && !(g_hooks[i].ssn == 0x8a || g_hooks[i].ssn == 0xa6 ||
                                 g_hooks[i].ssn == 0xd4 || g_hooks[i].ssn == 0x2c ||
                                 g_hooks[i].ssn == 0x53)) continue;
        if (g_gate_remap && !g_hooks[i].is_lpc) continue;
        u64 entry_addr = g_fn_array + 8ULL * g_hooks[i].ssn;
        u64 cfn = 0;
        if (fseek(m, (long)entry_addr, SEEK_SET) < 0) continue;
        if (fread(&cfn, 8, 1, m) != 1 || !cfn) continue;
        if (!addr_in_ntdll(cfn)) { LOGF("hook: %s: fn[%x]=%lx not in ntdll", g_hooks[i].name, g_hooks[i].ssn, cfn); continue; }
        u8 code[4];
        if (fseek(m, (long)cfn, SEEK_SET) < 0 || fread(code, 1, 4, m) != 4) continue;
        int already = (code[0] == 0x48 && code[1] == 0xB8);
        if (already) { LOGF("hook: %s: already redirected", g_hooks[i].name); ok++; continue; }
        g_hooks[i].orig = cfn;
        u64 emu = (u64)(uintptr_t)g_hooks[i].emu;
        if (fseek(m, (long)entry_addr, SEEK_SET) < 0) continue;
        if (fwrite(&emu, 8, 1, m) != 1) { LOGF("hook: %s: table write FAILED", g_hooks[i].name); continue; }
        LOGF("hook: %s: fn[%x] %lx -> %lx (table redirect)", g_hooks[i].name, g_hooks[i].ssn, cfn, emu);
        ok++;
    }
    fclose(m);
    LOGF("hook: %zu/%zu hooks installed", ok, sizeof(g_hooks) / sizeof(g_hooks[0]));
}

/* ---------------- fake-client launcher ---------------- */
/* After NtCreatePort succeeds, spawn the fake helper client so the game's
 * NtListenPort unblocks. Runs once. */
static pthread_once_t g_fc_once = PTHREAD_ONCE_INIT;
static void start_fake_client(void) { pthread_t t; pthread_create(&t, NULL, fake_client_thread, NULL); }

/* wrap: intercept CreatePort success to start the fake client */
static NTSTATUS emu_NtCreatePort_hooked(HANDLE *handle, OBJECT_ATTRIBUTES *attr, ULONG info_len, ULONG data_len, ULONG *reserved)
{
    engine_maintain();
    wine_capture_peb();
    NTSTATUS st = emu_NtCreatePort(handle, attr, info_len, data_len, reserved);
    if (st == STATUS_SUCCESS) pthread_once(&g_fc_once, start_fake_client);
    return st;
}


/* ---------------- init ---------------- */
static int g_active;

/* D2_PROBE_ALLOC: in-process diagnosis of the gate init's failing
 * VirtualAlloc.  Calls the game's own wrapper and wine's fn[0x18]
 * directly, dumps dispatcher state (no /proc EIO from inside), and
 * repeats to distinguish transient from persistent failure.
 * Every risky step is SIGSEGV/SIGILL-guarded: a probe fault must never
 * kill the host process. */
static __thread sigjmp_buf g_probe_env;
static volatile int g_probe_armed;
static void probe_fault(int sig)
{
    (void)sig;
    if (g_probe_armed)
        siglongjmp(g_probe_env, 1);
    _exit(42);
}

static void *probe_alloc_thread(void *arg)
{
    (void)arg;
    if (!getenv("D2_PROBE_ALLOC")) return NULL;
    for (int i = 0; i < 2000; i++) {
        u16 mz = 0;
        if (mem_peek(0x140000000ULL, &mz, 2) == 0 && mz == 0x5A4D) break;
        usleep(10000);
    }
    usleep(2000000);    /* let the game's own init run first */
    struct sigaction sa, old_segv, old_ill, old_bus, old_sys;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = probe_fault;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, &old_segv);
    sigaction(SIGILL, &sa, &old_ill);
    sigaction(SIGBUS, &sa, &old_bus);
    sigaction(SIGSYS, &sa, &old_sys);
    u64 frame = 0;
    long ar = syscall(158 /*SYS_arch_prctl*/, 0x1004 /*ARCH_GET_GS*/, &frame);
    LOGF("probe: ARCH_GET_GS -> %ld gs_base=%lx", ar, frame);
    for (int round = 0; round < 8; round++) {
        if (g_fn_array) {
            static const u32 ssns[4] = {0x18, 0x2, 0xa0, 0xb8};
            for (int k = 0; k < 4; k++) {
                u64 cfn = 0;
                mem_peek(g_fn_array + 8ULL * ssns[k], &cfn, 8);
                u8 code[16] = {0};
                if (cfn) mem_peek(cfn, code, sizeof(code));
                LOGF("probe: fn[%02x] = %lx  %02x %02x %02x %02x %02x %02x %02x %02x",
                     ssns[k], cfn, code[0], code[1], code[2], code[3],
                     code[4], code[5], code[6], code[7]);
            }
        }
        u64 base = 0;
        g_probe_armed = 1;
        if (sigsetjmp(g_probe_env, 1) == 0) {
            base = ((u64 (*)(u64, u64, u32, u32))0x1400b08c4ULL)(0, 0x1000, 0x3000, 4);
            LOGF("probe: game wrapper -> base=%lx (round %d)", base, round);
        } else {
            LOGF("probe: game wrapper CRASHED (round %d)", round);
        }
        u64 sz = 0x2000;
        void *bp = NULL;
        NTSTATUS st2 = 0xC0000001;
        u64 cfn = 0;
        if (g_fn_array && !mem_peek(g_fn_array + 8ULL * 0x18, &cfn, 8) && cfn) {
            if (sigsetjmp(g_probe_env, 1) == 0) {
                st2 = ((NTSTATUS (*)(HANDLE, void **, void **, u64 *, u32, u32))
                       cfn)((HANDLE)-1, &bp, NULL, &sz, 0x3000, 4);
                LOGF("probe: wine fn[0x18] direct -> st=%x base=%lx",
                     st2, (u64)(uintptr_t)bp);
            } else {
                LOGF("probe: wine fn[0x18] direct CRASHED");
            }
        }
        g_probe_armed = 0;
        u64 gp = 0, gb = 0;
        u8 fl = 0;
        mem_peek(GATE_PTR_ADDR, &gp, 8);
        mem_peek(GATE_BASE_ADDR, &gb, 8);
        mem_peek(GATE_FLAG_ADDR, &fl, 1);
        LOGF("probe: gate_ptr=%lx gate_base=%lx flag=%x", gp, gb, fl);
        if (base) break;
        sleep(2);
    }
    sigaction(SIGSEGV, &old_segv, NULL);
    sigaction(SIGILL, &old_ill, NULL);
    sigaction(SIGBUS, &old_bus, NULL);
    sigaction(SIGSYS, &old_sys, NULL);
    park_thread();
}


static void *hook_thread(void *arg)
{
    (void)arg;
    int is_game_map_ready = 0;
    /* Decide the mode from the cmdline BEFORE waiting: argv names the exe
     * this wine process runs. The game — and protection children that
     * re-run the game exe — carry Dungeons-WinGDK-Shipping.exe in argv;
     * wineboot, services, explorer and other wine children do not. The
     * game image itself maps ~2s after the wine process starts, so "is it
     * mapped now" cannot discriminate at hook time. */
    int cmd_game = 0;
    char cmd[1024] = {0};
    {
        FILE *cf = fopen("/proc/self/cmdline", "rb");
        size_t n = 0;
        if (cf) { n = fread(cmd, 1, sizeof(cmd) - 1, cf); fclose(cf); }
        for (size_t k = 0; k < n; k++)
            if (cmd[k] == '\0') cmd[k] = ' ';
        if (strstr(cmd, "Dungeons-WinGDK-Shipping.exe")) cmd_game = 1;
    }
    LOGF("hook-thread: up tid=%d cmd_game=%d cmd=%.70s",
         (int)syscall(SYS_gettid), cmd_game, cmd);
    /* wait for ntdll.so (and, for the game path, the game PE image) to be
     * mapped. Wine re-execs during startup, so the constructor fires before
     * the game image maps. NOTE: the game image maps as
     * "/dev/shm/bol-* (deleted)" - the exe filename never appears in maps. */
    int ntdll_up = 0;
    for (int i = 0; i < 2000; i++) {
        FILE *f = fopen("/proc/self/maps", "r");
        char line[512];
        int found = 0, game = 0;
        while (f && fgets(line, sizeof(line), f)) {
            if (strstr(line, "/ntdll.so")) found = 1;
            if (strstr(line, "Dungeons-WinGDK-Shipping.exe") ||
                strstr(line, "/dev/shm/bol-"))
                game = 1;
            if (found) break;
        }
        if (f) fclose(f);
        is_game_map_ready = game;
        ntdll_up = found;
        if (found) break;
        usleep(5000);
    }
    if (!ntdll_up) park_thread();
    /* Wine process that will never host the game (cmdline names no game
     * exe and the image never mapped): reduced hook set right away — the
     * protection's helper children need the 0x8a denial within tens of ms
     * of their start. */
    if (!cmd_game && !is_game_map_ready) {
        g_reduced_hooks = 1;
        usleep(50000);
        LOGF("hook-thread: reduced install tid=%d", (int)syscall(SYS_gettid));
        hook_all();
        park_thread();
    }
    /* cmd_game but the image is not mapped yet (the game's own wine
     * process ~2s into boot): wait for it, then take the full game path. */
    if (cmd_game) spawn_console_holder();
    for (int i = 0; i < 2000 && !is_game_map_ready; i++) {
        FILE *f = fopen("/proc/self/maps", "r");
        char line[512];
        while (f && fgets(line, sizeof(line), f)) {
            if (strstr(line, "Dungeons-WinGDK-Shipping.exe") ||
                strstr(line, "/dev/shm/bol-")) {
                is_game_map_ready = 1;
                break;
            }
        }
        if (f) fclose(f);
        if (is_game_map_ready) break;
        usleep(5000);
    }
    if (!is_game_map_ready) {
        LOGF("hook-thread: image wait timeout, reduced fallback tid=%d",
             (int)syscall(SYS_gettid));
        g_reduced_hooks = 1;
        hook_all();
        park_thread();
    }
    /* give the loader a moment to finish mapping */
    usleep(50000);
    LOGF("hook-thread: maps ready, installing tid=%d game=1",
         (int)syscall(SYS_gettid));
    /* Neuter the tamper sweep's int3 self-destruct before anything else
     * can spawn the breakin thread (PE ntdll.dll is mapped by now). */
    nopbreak_patch();
    /* install hooks; NtCreatePort is hooked to the wrapper that also
     * starts the fake client */
    g_hooks[10].emu = emu_NtCreatePort_hooked; /* index of NtCreatePort */
    hook_all();
    /* request the console-trampoline arm — do NOT arm here.  Run 146: the
     * flag set at "maps ready" fired AllocConsole ~34ms later, still
     * inside loader init; kernelbase's DLL_PROCESS_ATTACH then failed to
     * allocate its global handle table (status c000001c, err:heap:
     * init_global_data) and the process died in a c0000025 raise loop.
     * The gate-preinstall loop arms only once the game's CRT console
     * task is actually spinning on CreateFileW(CONOUT$) (state var
     * [0x14b3187c8] == 1): every DLL is fully attached by then and the
     * spin keeps dispatching NtClose through [0x7ffe1000]. */
    g_cons_arm = 1;
    LOGF("hook-thread: console trampoline arm REQUESTED (waits for "
         "console-task state==1)");
    /* pre-install the VEH syscall gate page (see gate_preinstall_thread) */
    {
        pthread_t gt;
        if (pthread_create(&gt, NULL, gate_preinstall_thread, NULL) == 0)
            pthread_detach(gt);
    }
    {
        pthread_t pt;
        if (pthread_create(&pt, NULL, probe_alloc_thread, NULL) == 0)
            pthread_detach(pt);
    }
    park_thread();
}

__attribute__((constructor))
static void lpcemu_init(void)
{
    /* unconditional probe: every process this lib is preloaded into reports
     * its cmdline + which env vars survived, to /tmp/lpcemu_probe.log */
    {
        FILE *pf = fopen("/tmp/lpcemu_probe.log", "a");
        if (pf) {
            char cmd[1024] = {0};
            FILE *f = fopen("/proc/self/cmdline", "r");
            if (f) { size_t n = fread(cmd, 1, sizeof(cmd) - 1, f); (void)n; fclose(f); }
            fprintf(pf, "pid=%d emu=%s log=%s preload=%s cmd=%.400s\n",
                    getpid(),
                    getenv("D2_LPCEMU") ? getenv("D2_LPCEMU") : "-",
                    getenv("D2_LPCEMU_LOG") ? getenv("D2_LPCEMU_LOG") : "-",
                    getenv("LD_PRELOAD") ? getenv("LD_PRELOAD") : "-",
                    cmd);
            fclose(pf);
        }
    }
    /* only activate where the env var is set; the hook thread itself gates
     * on the game image being mapped (cmdline is rewritten later by wine) */
    if (!getenv("D2_LPCEMU")) return;
    char cmd[1024] = {0};
    FILE *f = fopen("/proc/self/cmdline", "r");
    if (f) { size_t n = fread(cmd, 1, sizeof(cmd) - 1, f); (void)n; fclose(f); }
    /* NUL-separated argv -> spaces so the full command (the exe being run
     * by wine children) is visible in the logs; %.200s on the raw buffer
     * stopped at the first NUL and hid every wine child's identity */
    for (char *p = cmd; p < cmd + sizeof(cmd) - 1; p++)
        if (*p == '\0') {
            char *end = p;
            while (end < cmd + sizeof(cmd) - 1 && *end == '\0')
                *end++ = ' ';
            if (end >= cmd + sizeof(cmd) - 1 || !*end)
                break;
            p = end - 1;
        }
    g_active = 1;
    const char *log = getenv("D2_LPCEMU_LOG");
    if (log) g_log = fopen(log, "a");
    LOGF("lpcemu active pid=%d cmd=%.80s", (int)getpid(), cmd);
    pthread_t t;
    pthread_create(&t, NULL, hook_thread, NULL);
    /* gate preinstall runs its own MZ-gated loop, so it can start in every
     * D2_LPCEMU process; it no-ops where the game image is not mapped and
     * must not wait for hook_thread's full maps scan */
    {
        pthread_t gt;
        if (pthread_create(&gt, NULL, gate_preinstall_thread, NULL) == 0)
            pthread_detach(gt);
    }
}

__attribute__((destructor))
static void lpcemu_fini(void) { (void)g_active; }
