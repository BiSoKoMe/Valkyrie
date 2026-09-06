// SPDX-License-Identifier: GPL-2.0
//
// Valkyrie exec/exit sensor — the first kernel-grade collector.
//
// Replaces the userland psutil poller for process lifecycle. A poller samples
// the process table on an interval and therefore cannot see:
//
//   * processes that start and exit between samples (most droppers, most
//     living-off-the-land one-liners),
//   * the ORDER of execs within one PID — `env true` execs twice in the same
//     PID, and a poller reports at most one of them, chosen by luck,
//   * a parent that has already exited by sample time, which is precisely the
//     lineage an attacker relies on being invisible.
//
// This attaches to the sched_process_exec and sched_process_exit tracepoints,
// so every exec is observed at the moment it happens, with the parent still
// resolvable.
//
// CO-RE without vmlinux.h: only the task_struct fields actually read are
// declared, with preserve_access_index, so libbpf relocates their offsets
// against the running kernel's BTF. That keeps the build free of bpftool and
// of kernel headers, and keeps one object portable across kernel versions.
//
// Why exit events matter as much as exec: PIDs are reused. Without an exit
// signal the agent's live-PID table goes stale and starts attributing a new
// process's events to a dead one's lineage — the failure mode that makes a
// behavior graph produce confident nonsense.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define VK_EV_EXEC 1
#define VK_EV_EXIT 2

#define VK_COMM_LEN 16
#define VK_PATH_LEN 256

// Minimal CO-RE view of task_struct: only what we read.
struct task_struct {
    int pid;
    int tgid;
    int exit_code;
    struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct vk_event {
    __u64 ts_ns;                    // CLOCK_MONOTONIC nanoseconds
    __u32 type;                     // VK_EV_*
    __u32 pid;                      // thread group id (the "process" pid)
    __u32 tid;                      // thread id
    __u32 ppid;                     // parent's tgid, read at event time
    __u32 uid;
    __u32 gid;
    __s32 exit_code;
    char  comm[VK_COMM_LEN];
    char  filename[VK_PATH_LEN];
};

// Ring buffer: the modern (5.8+) transport. Single shared buffer, MPSC,
// ordered, and it reports its own consumption so userspace can measure lag.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);   // 4 MiB; overridden from userspace
} vk_events SEC(".maps");

// Drop counter. A sensor that loses events silently is worse than no sensor,
// because it produces confident-looking gaps. Every failed reservation is
// counted here and surfaced as first-class telemetry.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);         // [0] = drops, [1] = emitted
    __type(key, __u32);
    __type(value, __u64);
} vk_stats SEC(".maps");

static __always_inline void vk_bump(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&vk_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Tracepoint context for sched/sched_process_exec. Layout comes from the
// kernel's own format file and has been stable for a decade:
//   offset 8  __data_loc char[] filename   (low 16 bits = offset, high = len)
//   offset 12 pid_t pid
//   offset 16 pid_t old_pid
struct vk_exec_ctx {
    __u64 __pad;
    __u32 filename_loc;
    __s32 pid;
    __s32 old_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int vk_handle_exec(struct vk_exec_ctx *ctx)
{
    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) {
        vk_bump(0);
        return 0;
    }

    __u64 id  = bpf_get_current_pid_tgid();
    __u64 ugid = bpf_get_current_uid_gid();

    e->ts_ns     = bpf_ktime_get_ns();
    e->type      = VK_EV_EXEC;
    e->pid       = id >> 32;
    e->tid       = (__u32)id;
    e->uid       = (__u32)ugid;
    e->gid       = ugid >> 32;
    e->exit_code = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);

    // __data_loc: the string lives at ctx + (loc & 0xFFFF).
    __u32 off = e->type ? (ctx->filename_loc & 0xFFFF) : 0;
    bpf_probe_read_kernel_str(&e->filename, sizeof(e->filename),
                              (void *)ctx + off);

    bpf_ringbuf_submit(e, 0);
    vk_bump(1);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int vk_handle_exit(void *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;
    __u32 tid  = (__u32)id;

    // Thread exits are noise for process lifecycle; only report the last one.
    if (tgid != tid)
        return 0;

    struct vk_event *e = bpf_ringbuf_reserve(&vk_events, sizeof(*e), 0);
    if (!e) {
        vk_bump(0);
        return 0;
    }

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();

    e->ts_ns     = bpf_ktime_get_ns();
    e->type      = VK_EV_EXIT;
    e->pid       = tgid;
    e->tid       = tid;
    e->ppid      = BPF_CORE_READ(task, real_parent, tgid);
    e->uid       = (__u32)bpf_get_current_uid_gid();
    e->gid       = 0;
    e->exit_code = BPF_CORE_READ(task, exit_code);
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    e->filename[0] = 0;

    bpf_ringbuf_submit(e, 0);
    vk_bump(1);
    return 0;
}
