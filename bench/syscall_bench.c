/*
 * syscall_bench.c - per-syscall cost of the hooks the agent attaches to.
 *
 *   syscall_bench <op> <iterations>      prints: <op> <iterations> <ns_per_op>
 *
 * ops (each one is a hooked syscall path, chosen to isolate one cost):
 *   open_skip   openat(O_RDONLY) of an ordinary file: the BPF program runs but
 *               the in-kernel filter discards it, so this is the *common-case*
 *               overhead every process on the host pays.
 *   open_emit   openat(O_WRONLY) under /tmp: passes the filter, so a ring-buffer
 *               record is reserved, filled and consumed by the loader.
 *   connect     socket + connect to a closed 127.0.0.1 port + close: every
 *               AF_INET connect emits a record.
 *   exec        fork + execve(/bin/true) + wait: exec and exit tracepoints.
 *
 * Written in C (not Python) so interpreter overhead does not hide the
 * microsecond-scale differences being measured.  Timing uses CLOCK_MONOTONIC
 * around the whole loop; the Python driver repeats runs and takes the median.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static int op_open_skip(void)
{
    /* /etc/hostname-like files exist everywhere; /proc/self/stat always does. */
    int fd = open("/proc/self/stat", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    return close(fd);
}

static char emit_path[64];

static int op_open_emit(void)
{
    /* O_WRONLY under /tmp matches the staging-dir filter -> one event. */
    int fd = open(emit_path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    return close(fd);
}

static int op_connect(void)
{
    struct sockaddr_in sa;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return -1;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons(9);          /* discard port; nothing listens -> ECONNREFUSED */
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    (void)connect(s, (struct sockaddr *)&sa, sizeof sa);   /* failure is expected */
    return close(s);
}

static int op_exec(void)
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char *const argv[] = {"true", NULL};
        execv("/bin/true", argv);
        _exit(127);
    }
    int st;
    return waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: %s open_skip|open_emit|connect|exec <iterations>\n", argv[0]);
        return 2;
    }
    long n = strtol(argv[2], NULL, 10);
    int (*fn)(void) = NULL;
    if (!strcmp(argv[1], "open_skip")) fn = op_open_skip;
    else if (!strcmp(argv[1], "open_emit")) fn = op_open_emit;
    else if (!strcmp(argv[1], "connect")) fn = op_connect;
    else if (!strcmp(argv[1], "exec")) fn = op_exec;
    if (!fn || n <= 0) {
        fprintf(stderr, "bad op or iteration count\n");
        return 2;
    }
    /* Per-process file name so parallel runs never share (or race on) one path. */
    snprintf(emit_path, sizeof emit_path, "/tmp/rtagent-bench-%d", (int)getpid());

    /* Warm-up: page cache, dentry cache, first-touch page faults. */
    for (int i = 0; i < 100 && i < n; i++)
        if (fn() < 0) { perror(argv[1]); return 1; }

    double t0 = now_ns();
    for (long i = 0; i < n; i++)
        if (fn() < 0) { perror(argv[1]); return 1; }
    double dt = now_ns() - t0;

    unlink(emit_path);
    printf("%s %ld %.1f\n", argv[1], n, dt / (double)n);
    return 0;
}
