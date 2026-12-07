// SPDX-License-Identifier: MIT
/* rtagent_loader.c - user-space half of the agent.
 *
 * Opens build/rtagent.bpf.o with libbpf, tells it our own pid (so we do not
 * trace ourselves), loads + attaches every tracepoint program, then drains the
 * ring buffer and prints one JSON object per event (JSONL) for rtagent/.
 *
 * Usage:
 *   sudo ./build/rtagent_loader [-o events.jsonl] [-d seconds] [-n max_events] [-b obj.o]
 *   ./build/rtagent_loader --selftest   # no root/BPF: prints crafted events
 *
 * WHY no skeleton (bpftool gen skeleton): the generic bpf_object__open_file()
 * API keeps the build down to clang + libbpf, with no bpftool dependency.
 */
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "jsonl.h"

static volatile sig_atomic_t stop;
static unsigned long long n_out, max_events;
static FILE *out;

static void on_signal(int sig) { (void)sig; stop = 1; }

static int on_event(void *ctx, void *data, size_t size)
{
    (void)ctx;
    if (size < sizeof(struct rt_event))
        return 0; /* truncated record: never read past the buffer */
    print_event(out, data);
    n_out++;
    if (max_events && n_out >= max_events)
        stop = 1;
    return 0;
}

static unsigned long long sum_drops(struct bpf_object *obj)
{
    struct bpf_map *m = bpf_object__find_map_by_name(obj, "drops");
    int ncpu = libbpf_num_possible_cpus();
    unsigned long long total = 0, *vals;
    __u32 zero = 0;

    if (!m || ncpu <= 0 || !(vals = calloc(ncpu, sizeof(*vals))))
        return 0;
    if (!bpf_map_lookup_elem(bpf_map__fd(m), &zero, vals))
        for (int i = 0; i < ncpu; i++)
            total += vals[i];
    free(vals);
    return total;
}

int main(int argc, char **argv)
{
    const char *obj_path = "build/rtagent.bpf.o", *out_path = NULL;
    double duration = 0;
    static const struct option longopts[] = {
        {"selftest", no_argument, 0, 'S'}, {0, 0, 0, 0}};
    int opt;

    while ((opt = getopt_long(argc, argv, "b:o:d:n:", longopts, NULL)) != -1) {
        switch (opt) {
        case 'S': return jsonl_selftest();
        case 'b': obj_path = optarg; break;
        case 'o': out_path = optarg; break;
        case 'd': duration = atof(optarg); break;
        case 'n': max_events = strtoull(optarg, NULL, 10); break;
        default:
            fprintf(stderr, "usage: %s [-b obj] [-o out.jsonl] [-d sec] [-n max] | --selftest\n", argv[0]);
            return 2;
        }
    }
    out = out_path ? fopen(out_path, "w") : stdout;
    if (!out) {
        perror(out_path);
        return 1;
    }

    struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
    if (!obj) {
        fprintf(stderr, "open %s: %s\n", obj_path, strerror(errno));
        return 1;
    }

    /* Write self_tgid into .rodata *before* load; after load the map is
     * frozen read-only, and the verifier treats the value as a constant. */
    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *name = bpf_map__name(map);
        size_t n = strlen(name), sz = 0;
        if (n >= 7 && !strcmp(name + n - 7, ".rodata")) {
            __u32 *self = bpf_map__initial_value(map, &sz);
            if (self && sz >= sizeof(*self))
                *self = (__u32)getpid();
        }
    }

    int err = bpf_object__load(obj);
    if (err) {
        fprintf(stderr, "load failed (%d): need root/CAP_BPF and a kernel with BTF\n", err);
        return 1;
    }

    /* Attach one by one: a missing tracepoint (e.g. setreuid on an arch
     * that lacks it) disables only that probe, not the whole agent. */
    struct bpf_program *prog;
    int attached = 0, total = 0;
    bpf_object__for_each_program(prog, obj) {
        total++;
        if (bpf_program__attach(prog))
            attached++;
        else
            fprintf(stderr, "warn: attach %s failed\n", bpf_program__name(prog));
    }
    fprintf(stderr, "rtagent: %d/%d probes attached, self pid %d\n", attached, total, getpid());

    struct ring_buffer *rb = ring_buffer__new(
        bpf_map__fd(bpf_object__find_map_by_name(obj, "events")), on_event, NULL, NULL);
    if (!rb) {
        fprintf(stderr, "ring_buffer__new failed\n");
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (!stop) {
        err = ring_buffer__poll(rb, 100 /* ms: bounds shutdown latency */);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "poll error %d\n", err);
            break;
        }
        fflush(out); /* consumers (tail -f, the detector) see events promptly */
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (duration > 0 && (now.tv_sec - t0.tv_sec) + (now.tv_nsec - t0.tv_nsec) / 1e9 >= duration)
            break;
    }
    ring_buffer__consume(rb); /* drain what is already queued */

    /* Report drops on stderr so they never pollute the JSONL stream. */
    fprintf(stderr, "rtagent: %llu events written, %llu dropped (ring buffer full)\n",
            n_out, sum_drops(obj));
    ring_buffer__free(rb);
    bpf_object__close(obj); /* detaches every program */
    if (out != stdout)
        fclose(out);
    return 0;
}
