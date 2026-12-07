// SPDX-License-Identifier: MIT
/* jsonl.c - turns kernel records into JSONL for rtagent/events.py.
 *
 * Kept separate from the libbpf loader so the encoder - the part that
 * handles attacker-controlled strings - can be built and tested anywhere
 * (CI, macOS, no root) with just a C compiler: see tests/test_loader.py.
 */
#include <arpa/inet.h>
#include <string.h>
#include "jsonl.h"

/* Write a kernel string as a JSON string literal.
 * comm and path are chosen by the monitored process, so this is the agent's
 * main injection surface: a process named `x","kind":"exit` must not be able
 * to forge fields. We therefore
 *   - escape '"', '\\' and every control byte (\n would split the JSONL line),
 *   - pass valid UTF-8 through unchanged,
 *   - replace each invalid byte with '?' (1 byte, so the byte-length limits
 *     checked by rtagent/events.py still hold) and report lossy=1. */
static int put_json_str(FILE *f, const char *s, size_t max)
{
    const unsigned char *p = (const unsigned char *)s;
    /* Never trust the copy to be NUL-terminated, and keep at most max-1
     * bytes: the kernel always reserves one byte for NUL, and events.py
     * rejects anything longer as forged. */
    size_t len = strnlen(s, max - 1);
    int lossy = 0;

    fputc('"', f);
    for (size_t i = 0; i < len;) {
        unsigned char c = p[i];
        if (c == '"' || c == '\\') {
            fprintf(f, "\\%c", c);
            i++;
        } else if (c < 0x20 || c == 0x7f) {
            fprintf(f, "\\u%04x", c);
            i++;
        } else if (c < 0x80) {
            fputc(c, f);
            i++;
        } else {
            /* Validate one UTF-8 sequence (rejects overlongs and surrogates). */
            size_t n = c >= 0xf0 && c <= 0xf4 ? 4 : c >= 0xe0 ? 3 : c >= 0xc2 && c <= 0xdf ? 2 : 0;
            int ok = n && i + n <= len;
            for (size_t k = 1; ok && k < n; k++)
                ok = (p[i + k] & 0xc0) == 0x80;
            if (ok && n == 3 && ((c == 0xe0 && p[i + 1] < 0xa0) || (c == 0xed && p[i + 1] >= 0xa0)))
                ok = 0;
            if (ok && n == 4 && ((c == 0xf0 && p[i + 1] < 0x90) || (c == 0xf4 && p[i + 1] >= 0x90)))
                ok = 0;
            if (ok) {
                fwrite(p + i, 1, n, f);
                i += n;
            } else {
                fputc('?', f);
                lossy = 1;
                i++;
            }
        }
    }
    fputc('"', f);
    return lossy;
}

static const char *kind_name(unsigned int k)
{
    /* Same strings as EventKind in rtagent/events.py. */
    switch (k) {
    case RT_EXEC: return "exec";
    case RT_EXIT: return "exit";
    case RT_CONNECT: return "connect";
    case RT_OPEN: return "open";
    case RT_PTRACE: return "ptrace";
    case RT_SETUID: return "setuid";
    default: return NULL;
    }
}

void print_event(FILE *f, const struct rt_event *e)
{
    const char *kind = kind_name(e->kind);
    if (!kind)
        return; /* unknown kind: object/loader version mismatch, skip */

    int lossy = 0;
    fprintf(f, "{\"ts_ns\":%llu,\"kind\":\"%s\",\"pid\":%u,\"ppid\":%u,\"uid\":%u,\"arg\":%u,\"comm\":",
            e->ts_ns, kind, e->pid, e->ppid, e->uid, e->arg);
    lossy |= put_json_str(f, e->comm, sizeof(e->comm));
    fputs(",\"path\":", f);
    lossy |= put_json_str(f, e->path, sizeof(e->path));

    if (e->kind == RT_CONNECT) {
        char ip[INET6_ADDRSTRLEN] = "";
        const char *fam = "";
        if (e->family == AF_INET) {
            fam = "inet";
            inet_ntop(AF_INET, e->daddr, ip, sizeof(ip));
        } else if (e->family == AF_INET6) {
            fam = "inet6";
            inet_ntop(AF_INET6, e->daddr, ip, sizeof(ip));
        } else if (e->family == AF_UNIX) {
            fam = "unix";
        }
        /* ip comes from inet_ntop: only [0-9a-f.:], safe to print raw. */
        fprintf(f, ",\"family\":\"%s\",\"daddr\":\"%s\",\"dport\":%u", fam, ip, e->dport);
    }
    if (e->kind == RT_PTRACE)
        fprintf(f, ",\"target_pid\":%u", e->aux);
    if (lossy)
        fputs(",\"lossy\":1", f);
    fputs("}\n", f);
}

/* Crafted events, including hostile strings, exercised by tests/test_loader.py
 * so the JSON encoder is tested in CI without root or a BPF-capable kernel. */
int jsonl_selftest(void)
{
    struct rt_event e;

    memset(&e, 0, sizeof(e));
    e.ts_ns = 1; e.kind = RT_EXEC; e.pid = 10; e.ppid = 1; e.uid = 1000;
    strcpy(e.comm, "bash");
    strcpy(e.path, "/usr/bin/bash");
    print_event(stdout, &e);

    memset(&e, 0, sizeof(e));
    e.ts_ns = 2; e.kind = RT_EXEC; e.pid = 11; e.ppid = 10;
    /* forged-field attempt + newline + invalid UTF-8 + valid UTF-8 */
    strcpy(e.comm, "x\",\"kind\":\"exit");
    strcpy(e.path, "/tmp/a\nb\\c\xff\xfe-\xed\x95\x9c");
    print_event(stdout, &e);

    memset(&e, 0, sizeof(e));
    e.ts_ns = 3; e.kind = RT_CONNECT; e.pid = 11; e.ppid = 10;
    strcpy(e.comm, "curl");
    e.family = AF_INET; e.dport = 443;
    unsigned char v4[4] = {93, 184, 216, 34};
    memcpy(e.daddr, v4, 4);
    print_event(stdout, &e);

    memset(&e, 0, sizeof(e));
    e.ts_ns = 4; e.kind = RT_CONNECT; e.pid = 11; e.ppid = 10;
    strcpy(e.comm, "ssh");
    e.family = AF_INET6; e.dport = 22;
    inet_pton(AF_INET6, "2001:db8::1", e.daddr);
    print_event(stdout, &e);

    memset(&e, 0, sizeof(e));
    e.ts_ns = 5; e.kind = RT_PTRACE; e.pid = 12; e.ppid = 10; e.arg = 16; e.aux = 11;
    strcpy(e.comm, "gdb");
    print_event(stdout, &e);

    /* comm filled to the brim without NUL: strnlen must stop at 16 bytes */
    memset(&e, 0, sizeof(e));
    e.ts_ns = 6; e.kind = RT_SETUID; e.pid = 13; e.ppid = 1; e.uid = 1000; e.arg = 0;
    memset(e.comm, 'A', sizeof(e.comm));
    print_event(stdout, &e);
    return 0;
}


#ifdef JSONL_MAIN
/* Standalone test binary: build/jsonl_selftest */
int main(void) { return jsonl_selftest(); }
#endif
