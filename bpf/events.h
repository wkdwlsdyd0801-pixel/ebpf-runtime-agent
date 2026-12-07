/* events.h - wire format shared by the BPF programs and the libbpf loader.
 *
 * Every probe writes exactly one `struct rt_event` into a BPF ring buffer.
 * The loader turns it into one JSON line whose keys match
 * rtagent/events.py, so the Python detector never has to know C layouts.
 *
 * WHY a single fixed-size record instead of one struct per probe:
 *   - the ring buffer reserve/submit path stays branch-free in the kernel,
 *   - user space can decode any record with one memcpy and a switch on kind,
 *   - the size is a compile-time constant, so the verifier can bound every
 *     write (no variable-length copies into the buffer).
 */
#ifndef RT_EVENTS_H
#define RT_EVENTS_H

#define RT_COMM_LEN 16   /* same as TASK_COMM_LEN in the kernel */
#define RT_PATH_LEN 256  /* truncated: enough for detection, bounded for the verifier */

/* Event kinds. Keep in sync with EventKind in rtagent/events.py. */
enum rt_kind {
    RT_EXEC    = 1, /* sched_process_exec: a new program image was loaded   */
    RT_EXIT    = 2, /* sched_process_exit: lets user space drop pid state   */
    RT_CONNECT = 3, /* sys_enter_connect: outbound socket connection        */
    RT_OPEN    = 4, /* sys_enter_openat: file opened (filtered in-kernel)   */
    RT_PTRACE  = 5, /* sys_enter_ptrace: process injection / debugging      */
    RT_SETUID  = 6, /* sys_enter_setuid family: privilege change            */
};

struct rt_event {
    unsigned long long ts_ns;  /* bpf_ktime_get_ns(): monotonic, for ordering/latency */
    unsigned int  kind;        /* enum rt_kind */
    unsigned int  pid;         /* tgid as user space sees it */
    unsigned int  ppid;        /* parent tgid: needed for process-tree rules */
    unsigned int  uid;         /* real uid at event time */
    unsigned int  arg;         /* kind-specific: open flags, ptrace request, new uid, exit code */
    unsigned int  aux;         /* kind-specific: ptrace target pid (0 otherwise) */
    unsigned short family;     /* RT_CONNECT: AF_INET / AF_INET6 / AF_UNIX */
    unsigned short dport;      /* RT_CONNECT: host byte order */
    unsigned char daddr[16];   /* RT_CONNECT: IPv4 in first 4 bytes, or full IPv6 */
    char comm[RT_COMM_LEN];    /* task->comm (process name, attacker-controlled!) */
    char path[RT_PATH_LEN];    /* exec filename / opened path / unix socket path */
};

#endif /* RT_EVENTS_H */
