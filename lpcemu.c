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
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    fputc('\n', g_log);
    fflush(g_log);
    va_end(ap);
    pthread_mutex_unlock(&g_log_mtx);
}
#define LOGF(...) do { if (g_log) L(__VA_ARGS__); } while (0)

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
static pthread_mutex_t g_pend_mtx = PTHREAD_MUTEX_INITIALIZER;

/* accepted (server-side comm) connections: fd kept in handle table */

/* ---------------- emulated NT functions (SysV, same sigs as wine's) ---- */

/* NtCreatePort(PHANDLE, OBJECT_ATTRIBUTES*, ULONG info_len, ULONG data_len, ULONG *reserved) */
static NTSTATUS emu_NtCreatePort(HANDLE *handle, OBJECT_ATTRIBUTES *attr, ULONG info_len, ULONG data_len, ULONG *reserved)
{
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
    pthread_mutex_unlock(&g_pend_mtx);
    LOGF("emu_NtCreatePort -> handle=%p fd=%d", handle ? *handle : 0, fd);
    return STATUS_SUCCESS;
}

/* NtListenPort(HANDLE, LPC_MESSAGE*) — accept one connection, deliver its
 * connection-request message. Blocks until a client connects. */
static NTSTATUS emu_NtListenPort(HANDLE h, PORT_MSG *msg)
{
    HENTRY *e = ht_get(h);
    LOGF("emu_NtListenPort(h=%p)", h);
    if (!e || e->type != HT_SERVER_PORT) return STATUS_INVALID_HANDLE;
    int cfd = accept4(e->fd, NULL, NULL, SOCK_CLOEXEC);
    if (cfd < 0) return STATUS_NOT_IMPLEMENTED;

    u32 tag, len;
    static u8 buf[4096];
    if (recv_frame(cfd, &tag, buf, sizeof(buf), &len) < 0 || tag != TAG_CONN) {
        LOGF("emu_NtListenPort: bad connect frame tag=%08x", tag);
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
        LOGF("emu_NtListenPort: conn_id=%u pid=%u tid=%u dlen=%u", cid, pid, tid, dl);
    }
    return STATUS_SUCCESS;
}

/* NtAcceptConnectPort(PHANDLE, ULONG id, LPC_MESSAGE*, BOOLEAN accept, LPC_SECTION_WRITE*, LPC_SECTION_READ*) */
static NTSTATUS emu_NtAcceptConnectPort(HANDLE *handle, ULONG id, PORT_MSG *msg, u8 accept,
                                        LPC_SECTION_WRITE *write_view, LPC_SECTION_READ *read_view)
{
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
    LOGF("emu_NtCompleteConnectPort(h=%p)", h);
    return STATUS_SUCCESS;
}

/* NtReplyWaitReceivePort(HANDLE, ULONG *id, LPC_MESSAGE *reply, LPC_MESSAGE *msg) */
typedef struct { u32 LowPart; s32 HighPart; } LI;

static NTSTATUS emu_NtReplyWaitReceivePort_impl(HANDLE h, ULONG *id, PORT_MSG *reply, PORT_MSG *msg, const LI *timeout)
{
    HENTRY *e = ht_get(h);
    if (!e || e->type != HT_COMM_PORT) {
        LOGF("emu_NtReplyWaitReceivePort: bad handle %p", h);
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
    LOGF("emu_NtReplyWaitReceivePort(h=%p reply=%p)", h, reply);
    return emu_NtReplyWaitReceivePort_impl(h, id, reply, msg, NULL);
}

static NTSTATUS emu_NtReplyWaitReceivePortEx(HANDLE h, ULONG *id, PORT_MSG *reply, PORT_MSG *msg, const LI *timeout)
{
    LOGF("emu_NtReplyWaitReceivePortEx(h=%p timeout=%p)", h, timeout);
    return emu_NtReplyWaitReceivePort_impl(h, id, reply, msg, timeout);
}

/* NtConnectPort(PHANDLE, UNICODE_STRING*, SEC_QOS*, LPC_SECTION_WRITE*, LPC_SECTION_READ*, ULONG*, void *info, ULONG *info_len) */
static NTSTATUS emu_NtConnectPort_impl(HANDLE *handle, UNICODE_STRING *name, void *qos,
                                       LPC_SECTION_WRITE *write_view, LPC_SECTION_READ *read_view,
                                       ULONG *max_len, void *info, ULONG *info_len, u8 secure)
{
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
    HENTRY *e = ht_get(h);
    LOGF("emu_NtRequestWaitReplyPort(h=%p dlen=%u)", h, in ? in->DataSize : 0);
    if (!e) return STATUS_INVALID_HANDLE;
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
    LOGF("emu_NtReplyPort(h=%p)", h);
    if (!e) return STATUS_INVALID_HANDLE;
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
    LOGF("emu_NtImpersonateClientOfPort(h=%p)", h);
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtReadRequestData(HANDLE h, PORT_MSG *req, u32 id, void *buf, u32 len, ULONG *retlen)
{
    LOGF("emu_NtReadRequestData(h=%p id=%u)", h, id);
    if (retlen) *retlen = 0;
    return STATUS_SUCCESS;
}

static NTSTATUS emu_NtWriteRequestData(HANDLE h, PORT_MSG *req, u32 id, void *buf, u32 len, ULONG *retlen)
{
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
static void *fake_client_thread(void *arg)
{
    (void)arg;
    sleep(1);
    pthread_mutex_lock(&g_pend_mtx);
    char absname[128];
    snprintf(absname, sizeof(absname), "%s", g_last_port[0] ? g_last_port : PORT_NS_PREFIX "fixed");
    pthread_mutex_unlock(&g_pend_mtx);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return NULL;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    sa.sun_path[0] = 0;
    memcpy(sa.sun_path + 1, absname, strlen(absname));
    socklen_t alen = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(absname);
    if (connect(fd, (struct sockaddr *)&sa, alen) < 0) {
        LOGF("fake_client: connect failed errno=%d", errno);
        close(fd);
        return NULL;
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
struct syscall_entry { const char *name; u32 ssn; void *emu; u64 orig; };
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
static NTSTATUS wrap_NtCreateFile(HANDLE *h, ACCESS_MASK am, OBJECT_ATTRIBUTES *attr, void *iosb, void *alloc, u32 fa, u32 sh, u32 disp, u32 opt, void *ea, u32 ealen)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, void *, void *, u32, u32, u32, u32, void *, u32))
                   hook_orig_by_ssn(0x55))(h, am, attr, iosb, alloc, fa, sh, disp, opt, ea, ealen);
    /* log the file name from the object attributes */
    const char *nm = "?";
    if (attr && attr->ObjectName) nm = "";
    LOGF("wrap_NtCreateFile(am=%x -> %x)", am, st);
    return st;
}
static NTSTATUS wrap_NtAllocateVirtualMemory(HANDLE proc, void **base, u64 zero_bits, u64 *size, u32 type, u32 prot)
{
    NTSTATUS st = ((NTSTATUS (*)(HANDLE, void **, u64, u64 *, u32, u32))
                   hook_orig_by_ssn(0x18))(proc, base, zero_bits, size, type, prot);
    LOGF("wrap_NtAllocVM(proc=%p base=%p sz=%lx type=%x prot=%x -> %x)%s",
         proc, base ? *base : 0, size ? *size : 0, type, prot, st,
         (base && *base && (u64)*base >= 0x7fff00000000ULL && (u64)*base < 0x800000000000ULL) ? " *** HIGH BASE ***" : "");
    return st;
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

static struct syscall_entry g_hooks[] = {
    { "NtAcceptConnectPort",          0x002, emu_NtAcceptConnectPort },
    { "NtReplyWaitReceivePort",       0x00b, emu_NtReplyWaitReceivePort },
    { "NtReplyPort",                  0x00c, emu_NtReplyPort },
    { "NtImpersonateClientOfPort",    0x01f, emu_NtImpersonateClientOfPort },
    { "NtRequestWaitReplyPort",       0x022, emu_NtRequestWaitReplyPort },
    { "NtReplyWaitReceivePortEx",     0x02b, emu_NtReplyWaitReceivePortEx },
    { "NtReadRequestData",            0x054, emu_NtReadRequestData },
    { "NtWriteRequestData",           0x057, emu_NtWriteRequestData },
    { "NtCompleteConnectPort",        0x073, emu_NtCompleteConnectPort },
    { "NtConnectPort",                0x074, emu_NtConnectPort },
    { "NtCreatePort",                 0x081, emu_NtCreatePort },
    { "NtListenPort",                 0x0a0, emu_NtListenPort },
    { "NtRegisterThreadTerminatePort",0x0d1, emu_NtRegisterThreadTerminatePort },
    { "NtSecureConnectPort",          0x0dd, emu_NtSecureConnectPort },
    { "NtOpenProcess",                0x026, wrap_NtOpenProcess },
    { "NtQuerySystemInformation",     0x036, wrap_NtQuerySystemInformation },
    { "NtMapViewOfSection",           0x028, wrap_NtMapViewOfSection },
    { "NtCreateSection",              0x04a, wrap_NtCreateSection },
    { "NtDuplicateObject",            0x03c, wrap_NtDuplicateObject },
    { "NtSetInformationProcess",      0x01c, wrap_NtSetInformationProcess },
    { "NtOpenSection",                0x037, wrap_NtOpenSection },
    { "NtCreateFile",                 0x055, wrap_NtCreateFile },
    { "NtAllocateVirtualMemory",      0x018, wrap_NtAllocateVirtualMemory },
    { "NtFreeVirtualMemory",          0x01e, wrap_NtFreeVirtualMemory },
    { "NtProtectVirtualMemory",       0x050, wrap_NtProtectVirtualMemory },
};

static void *g_ntdll_base;
static u64   g_ntdll_end;

static int addr_in_ntdll(u64 v) { return v >= (u64)g_ntdll_base && v < g_ntdll_end; }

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
     * nothing maps there and the game's probe loop spins forever. */
    {
        void *p = mmap((void *)0x7fff00003000, 0x2000, PROT_READ | PROT_WRITE,
                       MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        LOGF("channel page mmap(0x7fff00003000) -> %p errno=%d", p, p == MAP_FAILED ? errno : 0);
    }
    spawn_fake_lsass();
    /* locate ntdll mappings and the syscall table */
    {
        FILE *fm = fopen("/proc/self/maps", "r");
        char line[512];
        u64 data_start = 0, data_end = 0;
        u64 lowest = ~0ULL, highest = 0;
        while (fgets(line, sizeof(line), fm)) {
            if (!strstr(line, "/ntdll.so")) continue;
            u64 a, b; char perms[8];
            if (sscanf(line, "%lx-%lx %4s", &a, &b, perms) != 3) continue;
            if (a < lowest) lowest = a;
            if (b > highest) highest = b;
            if (perms[0] == 'r' && perms[1] == 'w' && !data_start) { data_start = a; data_end = b; }
        }
        fclose(fm);
        if (!data_start) { LOGF("hook: ntdll data not found"); return; }
        g_ntdll_base = (void *)lowest;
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
    NTSTATUS st = emu_NtCreatePort(handle, attr, info_len, data_len, reserved);
    if (st == STATUS_SUCCESS) pthread_once(&g_fc_once, start_fake_client);
    return st;
}


/* ---------------- init ---------------- */
static int g_active;

static void *hook_thread(void *arg)
{
    (void)arg;
    /* wait for ntdll.so AND the game PE image to be mapped. Wine re-execs
     * during startup, so the constructor fires before the cmdline shows the
     * game exe; gate on maps instead. Non-game wine processes never match.
     * NOTE: the game image maps as "/dev/shm/bol-* (deleted)" - the exe
     * filename never appears in maps, so also check cmdline. */
    for (int i = 0; i < 2000; i++) {
        FILE *f = fopen("/proc/self/maps", "r");
        char line[512];
        int found = 0, game = 0;
        while (f && fgets(line, sizeof(line), f)) {
            if (strstr(line, "/ntdll.so")) found = 1;
            if (strstr(line, "Dungeons-WinGDK-Shipping.exe") ||
                strstr(line, "/dev/shm/bol-"))
                game = 1;
            if (found && game) break;
        }
        if (f) fclose(f);
        if (found && game) break;
        usleep(5000);
    }
    /* give the loader a moment to finish mapping */
    usleep(50000);
    /* install hooks; NtCreatePort is hooked to the wrapper that also
     * starts the fake client */
    g_hooks[10].emu = emu_NtCreatePort_hooked; /* index of NtCreatePort */
    hook_all();
    return NULL;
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
            fprintf(pf, "pid=%d emu=%s log=%s preload=%s cmd=%.200s\n",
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
    g_active = 1;
    const char *log = getenv("D2_LPCEMU_LOG");
    if (log) g_log = fopen(log, "a");
    pthread_t t;
    pthread_create(&t, NULL, hook_thread, NULL);
}

__attribute__((destructor))
static void lpcemu_fini(void) { (void)g_active; }
