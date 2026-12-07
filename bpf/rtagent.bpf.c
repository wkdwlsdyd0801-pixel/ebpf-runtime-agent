// SPDX-License-Identifier: GPL-2.0
/* rtagent.bpf.c - kernel side of the runtime agent.
 *
 * Six tracepoint programs fill one `struct rt_event` each and push it to a
 * BPF ring buffer. Everything is "observe only": no program blocks or alters a
 * syscall, so a bug here can lose events but cannot break the workload.
 *
 * CO-RE without vmlinux.h: instead of dumping the whole kernel type database
 * (bpftool btf dump ... > vmlinux.h, ~3 MB), we declare only the few fields we
 * read and mark the structs `preserve_access_index`. libbpf then rewrites every
 * field offset at load time against the running kernel's BTF
 * (/sys/kernel/btf/vmlinux), so one .o runs on many kernel versions.
 */
#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "events.h"

/* GPL is required: bpf_probe_read_* and most tracing helpers are GPL-only. */
char LICENSE[] SEC("license") = "GPL";

#define AF_UNIX  1
#define AF_INET  2
#define AF_INET6 10
#define O_WRONLY 01
#define O_RDWR   02
#define O_CREAT  0100

/* ---- minimal CO-RE type stubs (names must match the kernel's BTF) ---- */
struct task_struct {
    int tgid;
    int exit_code;
    struct task_struct *real_parent;
} __attribute__((preserve_access_index));

struct trace_entry {
    unsigned short type;
    unsigned char flags;
    unsigned char preempt_count;
    int pid;
} __attribute__((preserve_access_index));

/* Context of every raw syscalls:sys_enter_* tracepoint. */
struct trace_event_raw_sys_enter {
    struct trace_entry ent;
    long id;
    unsigned long args[6];
} __attribute__((preserve_access_index));

/* sched:sched_process_exec. The filename lives at a dynamic offset
 * (__data_loc): low 16 bits = offset from ctx, high 16 bits = length. */
struct trace_event_raw_sched_process_exec {
    struct trace_entry ent;
    __u32 __data_loc_filename;
    int pid;
    int old_pid;
} __attribute__((preserve_access_index));

/* ---- maps ---- */

/* One shared ring buffer (not per-CPU perf buffers): events from all CPUs
 * arrive in near-global order and memory is not wasted on idle CPUs. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); /* 1 MiB; size must be a power of two */
} events SEC(".maps");

/* Counts events dropped because the ring buffer was full. A detector that
 * silently loses events gives a false sense of safety, so the loader reports
 * this number and the benchmark milestone measures it under load. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

/* Set by the loader before load (.rodata is frozen afterwards, so a
 * compromised user-space process cannot flip it to hide itself). */
const volatile __u32 self_tgid = 0;

/* ---- helpers ---- */

static __always_inline void count_drop(void)
{
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&drops, &zero);
    if (n)
        (*n)++; /* per-CPU slot: no atomic needed */
}

/* Reserve a record and fill the fields every event kind shares.
 * Returns NULL if the event must be skipped (our own pid, or buffer full). */
static __always_inline struct rt_event *new_event(__u32 kind)
{
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tgid = id >> 32;

    /* WHY: the loader's own write()/openat() calls would otherwise generate
     * events about printing events - an endless feedback loop under load. */
    if (self_tgid && tgid == self_tgid)
        return NULL;

    struct rt_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        count_drop();
        return NULL;
    }
    /* Ring-buffer memory is not zeroed; clear it so stale bytes from an
     * earlier record never leak into strings or address fields. */
    __builtin_memset(e, 0, sizeof(*e));

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->ts_ns = bpf_ktime_get_ns();
    e->kind = kind;
    e->pid = tgid;
    /* CO-RE read: real_parent->tgid offset is relocated for this kernel. */
    e->ppid = BPF_CORE_READ(task, real_parent, tgid);
    e->uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    return e;
}

/* Compare a NUL-terminated buffer with a fixed prefix. Loop bound is a
 * compile-time constant, so the verifier can prove it terminates. */
static __always_inline int has_prefix(const char *s, const char *p, int n)
{
#pragma unroll
    for (int i = 0; i < 24; i++) {
        if (i >= n)
            return 1;
        if (s[i] != p[i])
            return 0;
    }
    return 1;
}
#define PREFIX(s, lit) has_prefix((s), (lit), sizeof(lit) - 1)

/* ---- programs ---- */

SEC("tracepoint/sched/sched_process_exec")
int tp_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct rt_event *e = new_event(RT_EXEC);
    if (!e)
        return 0;
    /* Exec'ed filename as the kernel resolved it - not argv[0], which the
     * attacker can set to anything (a classic masquerading trick, T1036). */
    __u32 off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(e->path, sizeof(e->path), (void *)ctx + off);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_exit(void *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    /* Only the thread-group leader's exit ends the process; per-thread exits
     * would flood user space with no detection value. */
    if ((__u32)id != (__u32)(id >> 32))
        return 0;
    struct rt_event *e = new_event(RT_EXIT);
    if (!e)
        return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    e->arg = BPF_CORE_READ(task, exit_code) >> 8; /* WEXITSTATUS */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_connect(struct trace_event_raw_sys_enter *ctx)
{
    const void *uaddr = (const void *)ctx->args[1];
    __u16 family = 0;
    /* The sockaddr is in *user* memory and chosen by the process: read it
     * with the user helper; a bad pointer just fails, it cannot fault us. */
    if (bpf_probe_read_user(&family, sizeof(family), uaddr))
        return 0;
    if (family != AF_INET && family != AF_INET6 && family != AF_UNIX)
        return 0; /* netlink, packet sockets...: not useful for these rules */

    struct rt_event *e = new_event(RT_CONNECT);
    if (!e)
        return 0;
    e->family = family;
    if (family == AF_INET) {
        /* struct sockaddr_in: u16 family, be16 port, be32 addr */
        __u16 port = 0;
        bpf_probe_read_user(&port, 2, uaddr + 2);
        bpf_probe_read_user(e->daddr, 4, uaddr + 4);
        e->dport = bpf_ntohs(port);
    } else if (family == AF_INET6) {
        /* struct sockaddr_in6: family, port, u32 flowinfo, 16-byte addr */
        __u16 port = 0;
        bpf_probe_read_user(&port, 2, uaddr + 2);
        bpf_probe_read_user(e->daddr, 16, uaddr + 8);
        e->dport = bpf_ntohs(port);
    } else {
        /* AF_UNIX: path right after the family. Abstract sockets start with
         * NUL and read as an empty string here - a documented blind spot. */
        bpf_probe_read_user_str(e->path, 108, uaddr + 2);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct trace_event_raw_sys_enter *ctx)
{
    struct rt_event *e = new_event(RT_OPEN);
    if (!e)
        return 0;
    __u32 flags = (__u32)ctx->args[2];
    bpf_probe_read_user_str(e->path, sizeof(e->path), (const char *)ctx->args[1]);

    /* In-kernel filter: openat is the hottest syscall on most hosts, so only
     * paths that matter for detection cross into user space.
     *   - credential/config reads: /etc/, /root/, k8s service-account secrets
     *   - any *write* under /tmp or /dev/shm: typical dropper staging dirs */
    int writes = flags & (O_WRONLY | O_RDWR | O_CREAT);
    if (PREFIX(e->path, "/etc/") || PREFIX(e->path, "/root/") ||
        PREFIX(e->path, "/var/run/secrets/") || PREFIX(e->path, "/run/secrets/") ||
        (writes && (PREFIX(e->path, "/tmp/") || PREFIX(e->path, "/dev/shm/")))) {
        e->arg = flags;
        bpf_ringbuf_submit(e, 0);
    } else {
        /* discard: the slot is released without waking user space */
        bpf_ringbuf_discard(e, 0);
    }
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    struct rt_event *e = new_event(RT_PTRACE);
    if (!e)
        return 0;
    e->arg = (__u32)ctx->args[0]; /* request: PTRACE_ATTACH=16, POKETEXT=4 ... */
    e->aux = (__u32)ctx->args[1]; /* target pid: who is being injected into */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Privilege changes. These are *attempts* (sys_enter): success is not known
 * yet, which is fine for detection - a failed setuid(0) is suspicious too. */
static __always_inline int emit_setuid(__u32 new_uid)
{
    if (new_uid == (__u32)-1)
        return 0; /* -1 means "leave unchanged" in setreuid/setresuid */
    if (new_uid == (__u32)bpf_get_current_uid_gid())
        return 0; /* no-op drop to the same uid: common, not interesting */
    struct rt_event *e = new_event(RT_SETUID);
    if (!e)
        return 0;
    e->arg = new_uid;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int tp_setuid(struct trace_event_raw_sys_enter *ctx)
{
    return emit_setuid((__u32)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int tp_setreuid(struct trace_event_raw_sys_enter *ctx)
{
    return emit_setuid((__u32)ctx->args[1]); /* effective uid decides privilege */
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int tp_setresuid(struct trace_event_raw_sys_enter *ctx)
{
    return emit_setuid((__u32)ctx->args[1]);
}
