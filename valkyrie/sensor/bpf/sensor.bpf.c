// SPDX-License-Identifier: GPL-2.0
//
// Valkyrie kernel sensor — process, file and network telemetry.
//
// Six tracepoint programs feeding one ring buffer:
//
//   sched_process_exec      every exec, in order, parent resolvable
//   sched_process_exit      keeps the agent's live-PID table honest
//   sys_enter_openat        file writes, and reads of watched paths
//   sys_enter_renameat2     renames  (ransomware encrypts by rename)
//   sys_enter_unlinkat      deletes
//   inet_sock_set_state     outbound TCP connects and listens
//
// The hard problem here is not hooking, it is VOLUME. A build machine opens
// tens of thousands of files a second; shipping all of that to userspace would
// cost more CPU than the rest of the product combined and would drown the ring.
// So this program filters in the kernel, and it distinguishes three different
// things that all look like "we didn't send it":
//
//   filtered   deliberately not interesting (a read we do not watch, a write
//              under /proc). Not a loss; the policy working.
//   throttled  a process exceeded its per-second budget. A policy decision,
//              recorded, and visible — the events existed and we chose not to
//              ship them.
//   dropped    the ring buffer was full. A genuine failure, and the number
//              that must stay at zero.
//
// Conflating those three is how a sensor ends up claiming health while blind.
//
// Read filtering uses a coarse two-length gate map (8- and 16-byte prefixes)
// populated from userspace. It is deliberately coarse: the kernel's job is to
// cut volume by orders of magnitude cheaply, and precise matching happens in
// userspace where it costs nothing. A gate that tried to be exact would need
// unbounded string work in a context that must stay under a microsecond.
//
// CO-RE with minimal struct declarations, so no vmlinux.h and no bpftool.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define VK_EV_EXEC        1
#define VK_EV_EXIT        2
#define VK_EV_FILE_WRITE  3
#define VK_EV_FILE_READ   4
#define VK_EV_FILE_RENAME 5
#define VK_EV_FILE_DELETE 6
#define VK_EV_NET_CONNECT 7
#define VK_EV_NET_LISTEN  8

#define VK_COMM_LEN 16
#define VK_PATH_LEN 256
#define VK_GATE8    8
#define VK_GATE16   16

// stats indices
#define ST_DROPPED   0
#define ST_EMITTED   1
#define ST_THROTTLED 2
#define ST_FILTERED  3

// config indices
#define CFG_RATE_PER_SEC 0      // per-pid file events per second (0 = unlimited)
#define CFG_WATCH_READS  1      // non-zero enables the read gate at all

// open flags (asm-generic values; identical on every arch Linux supports for
// these four bits)
#define O_WRONLY 00000001
#define O_RDWR   00000002
#define O_CREAT  00000100
#define O_TRUNC  00001000
#define O_APPEND 00002000

#define AF_INET  2
#define AF_INET6 10
#define IPPROTO_TCP 6
#define TCP_SYN_SENT 2
#define TCP_LISTEN   10

struct task_struct {
    int pid;
    int tgid;
    int exit_code;
    struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct vk_event {
    __u64 ts_ns;                 //  0  CLOCK_MONOTONIC
    __u32 type;                  //  8
    __u32 pid;                   // 12
    __u32 tid;                   // 16
    __u32 ppid;                  // 20
    __u32 uid;                   // 24
    __u32 gid;                   // 28
    __s32 aux;                   // 32  exit code | open flags | rename flags
    __u32 dport;                 // 36
    __u32 sport;                 // 40
    __u16 family;                // 44
    __u16 protocol;              // 46
    __u8  daddr[16];             // 48  v4 in the first 4 bytes
    char  comm[VK_COMM_LEN];     // 64
    char  path[VK_PATH_LEN];     // 80
};                               // 336

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} vk_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} vk_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} vk_config SEC(".maps");

// Watched read prefixes, populated by userspace. Two lengths because a single
// fixed length cannot express both "/root/.ssh" (short directory, many files
// beneath it) and "/home/alice/.ssh" (long directory, same requirement).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __uint(key_size, VK_GATE8);
    __uint(value_size, 1);
} vk_gate8 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 256);
    __uint(key_size, VK_GATE16);
    __uint(value_size, 1);
} vk_gate16 SEC(".maps");

// Per-pid token bucket for file events.
struct vk_bucket { __u64 window_ns; __u32 count; __u32 _pad; };
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct vk_bucket);
} vk_rate SEC(".maps");

// Scratch: the path is read here first so the decision to emit happens BEFORE
// a ring reservation. Reserving and discarding on every uninteresting open
// would put ring pressure on exactly the events we filter out.
struct vk_scratch { char path[VK_PATH_LEN]; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vk_scratch);
} vk_scratch_map SEC(".maps");

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

static __always_inline void vk_bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&vk_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline __u64 vk_cfg(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&vk_config, &idx);
    return v ? *v : 0;
}

// Directories whose churn is machinery, not behaviour. Checked on the already-
// copied path so this costs four byte compares, not a helper call.
static __always_inline int vk_noisy(const char *p)
{
    if (p[0] != '/')
        return 0;
    if (p[1] == 'p' && p[2] == 'r' && p[3] == 'o' && p[4] == 'c')
        return 1;
    if (p[1] == 's' && p[2] == 'y' && p[3] == 's' && p[4] == '/')
        return 1;
    if (p[1] == 'd' && p[2] == 'e' && p[3] == 'v' && p[4] == '/')
        return 1;
    if (p[1] == 'r' && p[2] == 'u' && p[3] == 'n' && p[4] == '/')
        return 1;
    return 0;
}

// Per-pid rate limit. Returns 1 when the caller should drop this event.
// A limit exists so that one pathological process cannot fill the ring and
// blind the sensor to everything else happening on the machine.
static __always_inline int vk_throttled(__u32 pid, __u64 now)
{
    __u64 limit = vk_cfg(CFG_RATE_PER_SEC);
    if (!limit)
        return 0;
    struct vk_bucket *b = bpf_map_lookup_elem(&vk_rate, &pid);
    if (!b) {
        struct vk_bucket fresh = { .window_ns = now, .count = 1 };
        bpf_map_update_elem(&vk_rate, &pid, &fresh, BPF_ANY);
        return 0;
    }
    if (now - b->window_ns > 1000000000ULL) {
        b->window_ns = now;
        b->count = 1;
        return 0;
    }
    __sync_fetch_and_add(&b->count, 1);
    return b->count > (__u32)limit;
}

static __always_inline int vk_watched(const char *p)
{
    char k8[VK_GATE8]  = {};
    char k16[VK_GATE16] = {};

#pragma unroll
    for (int i = 0; i < VK_GATE8; i++) {
        char c = p[i];
        if (!c) break;
        k8[i] = c;
    }
    if (bpf_map_lookup_elem(&vk_gate8, k8))
        return 1;

#pragma unroll
    for (int i = 0; i < VK_GATE16; i++) {
        char c = p[i];
        if (!c) break;
        k16[i] = c;
    }
    return bpf_map_lookup_elem(&vk_gate16, k16) ? 1 : 0;
}

static __always_inline void vk_fill_common(struct vk_event *e, __u32 type,
                                           __u64 now)
{
    __u64 id   = bpf_get_current_pid_tgid();
    __u64 ugid = bpf_get_current_uid_gid();
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e->ts_ns    = now;
    e->type     = type;
    e->pid      = id >> 32;
    e->tid      = (__u32)id;
    e->ppid     = BPF_CORE_READ(task, real_parent, tgid);
    e->uid      = (__u32)ugid;
    e->gid      = ugid >> 32;
    e->aux      = 0;
    e->dport    = 0;
    e->sport    = 0;
    e->family   = 0;
    e->protocol = 0;
    __builtin_memset(e->daddr, 0, sizeof(e->daddr));
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
}

// Copy a path from the per-CPU scratch buffer into the event.
static __always_inline void vk_copy_path(struct vk_event *e, const char *src)
{
    __builtin_memset(e->path, 0, VK_PATH_LEN);
#pragma unroll
    for (int i = 0; i < VK_PATH_LEN; i++) {
        char c = src[i];
        if (!c) break;
        e->path[i] = c;
    }
}

// ---------------------------------------------------------------------------
// process lifecycle
// ---------------------------------------------------------------------------

struct vk_exec_ctx {
    __u64 __pad;
    __u32 filename_loc;      // __data_loc: low 16 bits = offset
    __s32 pid;
    __s32 old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int vk_handle_exec(struct vk_exec_ctx *ctx)
{
    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, VK_EV_EXEC, bpf_ktime_get_ns());
    __u32 off = ctx->filename_loc & 0xFFFF;
    bpf_probe_read_kernel_str(&e->path, sizeof(e->path), (void *)ctx + off);

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int vk_handle_exit(void *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    if ((id >> 32) != (__u32)id)          // thread exit, not process exit
        return 0;

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, VK_EV_EXIT, bpf_ktime_get_ns());
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->aux = BPF_CORE_READ(task, exit_code);
    e->path[0] = 0;

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}

// ---------------------------------------------------------------------------
// file activity
// ---------------------------------------------------------------------------

struct vk_openat_ctx {
    __u64 __pad;
    __s32 __syscall_nr;
    __u32 __pad2;
    __u64 dfd;
    __u64 filename;
    __u64 flags;
    __u64 mode;
};

static __always_inline struct vk_scratch *vk_scratch(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&vk_scratch_map, &zero);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int vk_handle_openat(struct vk_openat_ctx *ctx)
{
    struct vk_scratch *s = vk_scratch();
    if (!s)
        return 0;
    if (bpf_probe_read_user_str(s->path, VK_PATH_LEN,
                                (const char *)ctx->filename) < 0)
        return 0;

    __s32 flags = (__s32)ctx->flags;
    int writing = flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND);

    if (writing) {
        if (vk_noisy(s->path)) { vk_bump(ST_FILTERED); return 0; }
    } else {
        if (!vk_cfg(CFG_WATCH_READS)) return 0;
        if (!vk_watched(s->path))     { vk_bump(ST_FILTERED); return 0; }
    }

    __u64 now = bpf_ktime_get_ns();
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (vk_throttled(pid, now)) { vk_bump(ST_THROTTLED); return 0; }

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, writing ? VK_EV_FILE_WRITE : VK_EV_FILE_READ, now);
    e->aux = flags;
    vk_copy_path(e, s->path);

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}

struct vk_rename_ctx {
    __u64 __pad;
    __s32 __syscall_nr;
    __u32 __pad2;
    __u64 olddfd;
    __u64 oldname;
    __u64 newdfd;
    __u64 newname;
    __u64 flags;
};

SEC("tracepoint/syscalls/sys_enter_renameat2")
int vk_handle_rename(struct vk_rename_ctx *ctx)
{
    struct vk_scratch *s = vk_scratch();
    if (!s)
        return 0;
    // The NEW name is the interesting one: ransomware is identified by what
    // files become, not by what they were.
    if (bpf_probe_read_user_str(s->path, VK_PATH_LEN,
                                (const char *)ctx->newname) < 0)
        return 0;
    if (vk_noisy(s->path)) { vk_bump(ST_FILTERED); return 0; }

    __u64 now = bpf_ktime_get_ns();
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (vk_throttled(pid, now)) { vk_bump(ST_THROTTLED); return 0; }

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, VK_EV_FILE_RENAME, now);
    e->aux = (__s32)ctx->flags;
    vk_copy_path(e, s->path);

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}

struct vk_unlink_ctx {
    __u64 __pad;
    __s32 __syscall_nr;
    __u32 __pad2;
    __u64 dfd;
    __u64 pathname;
    __u64 flag;
};

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int vk_handle_unlink(struct vk_unlink_ctx *ctx)
{
    struct vk_scratch *s = vk_scratch();
    if (!s)
        return 0;
    if (bpf_probe_read_user_str(s->path, VK_PATH_LEN,
                                (const char *)ctx->pathname) < 0)
        return 0;
    if (vk_noisy(s->path)) { vk_bump(ST_FILTERED); return 0; }

    __u64 now = bpf_ktime_get_ns();
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (vk_throttled(pid, now)) { vk_bump(ST_THROTTLED); return 0; }

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, VK_EV_FILE_DELETE, now);
    vk_copy_path(e, s->path);

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}

// ---------------------------------------------------------------------------
// network
// ---------------------------------------------------------------------------

struct vk_sock_ctx {
    __u64 __pad;
    __u64 skaddr;
    __s32 oldstate;
    __s32 newstate;
    __u16 sport;
    __u16 dport;
    __u16 family;
    __u16 protocol;
    __u8  saddr[4];
    __u8  daddr[4];
    __u8  saddr_v6[16];
    __u8  daddr_v6[16];
};

SEC("tracepoint/sock/inet_sock_set_state")
int vk_handle_sock_state(struct vk_sock_ctx *ctx)
{
    if (ctx->protocol != IPPROTO_TCP)
        return 0;

    __u32 type;
    if (ctx->newstate == TCP_SYN_SENT)
        type = VK_EV_NET_CONNECT;     // connect(): process context, pid valid
    else if (ctx->newstate == TCP_LISTEN)
        type = VK_EV_NET_LISTEN;
    else
        return 0;                     // other transitions run in softirq where
                                      // the current pid is not the socket owner

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) { vk_bump(ST_DROPPED); return 0; }

    vk_fill_common(e, type, bpf_ktime_get_ns());
    e->dport    = ctx->dport;         // the tracepoint stores host byte order
    e->sport    = ctx->sport;
    e->family   = ctx->family;
    e->protocol = ctx->protocol;
    if (ctx->family == AF_INET6)
        __builtin_memcpy(e->daddr, ctx->daddr_v6, 16);
    else
        __builtin_memcpy(e->daddr, ctx->daddr, 4);
    e->path[0] = 0;

    bpf_ringbuf_submit(e, 0);
    vk_bump(ST_EMITTED);
    return 0;
}
