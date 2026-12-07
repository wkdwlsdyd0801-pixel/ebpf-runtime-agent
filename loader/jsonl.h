/* jsonl.h - rt_event -> JSON line encoder (no libbpf dependency). */
#ifndef RT_JSONL_H
#define RT_JSONL_H
#include <stdio.h>
#include "../bpf/events.h"

/* Print one event as a single JSON line. Unknown kinds are skipped. */
void print_event(FILE *f, const struct rt_event *e);

/* Print crafted events (incl. hostile strings) to stdout; used by tests. */
int jsonl_selftest(void);

#endif
