# Architecture

The kernel side only **collects**; every decision is made in user space on
JSON lines, so the same detector runs on a live stream, a recorded trace, a
synthetic benchmark stream and in unit tests without root.

```
 kernel (trusted, CO-RE)                 user space (root)              user space (any user)
┌──────────────────────────┐  ringbuf  ┌──────────────────┐  JSONL   ┌───────────────────────┐
│ bpf/rtagent.bpf.c        ├──────────►│ loader/           ├────────►│ rtagent detect        │──► alerts
│ tracepoints: exec, exit, │  struct   │ rtagent_loader.c │ stdout   │ events.py  validate   │   (rule, ATT&CK,
│ connect, openat, ptrace, │  event    │ jsonl.c escape   │  / file  │ rules.py   8 rules,   │    severity, pid)
│ set*uid                  │           │ self-pid in      │          │            LRU state  │
│ in-kernel openat filter  │  drops[]  │ .rodata, drops   │          └──────────▲────────────┘
└──────────────────────────┘ (percpu)  └──────────────────┘                     │ same format
                                                                               │
 offline / no root:  scripts/strace2jsonl.py ──► samples/*.jsonl ──────────────┤
                     scripts/synth_trace.py  ──► seeded streams  ──────────────┘
```

## Components

| Path | Role |
| --- | --- |
| `bpf/events.h` | the single fixed-size `struct event` shared by BPF and loader (mirrored and size-checked in `rtagent/events.py`) |
| `bpf/rtagent.bpf.c` | tracepoint programs; own `preserve_access_index` stubs instead of `vmlinux.h`; drops `openat` that no rule can use before it reaches the ring buffer |
| `loader/rtagent_loader.c` | libbpf: open/load/attach, freeze own pid into `.rodata`, poll ring buffer, print JSONL, report drops on exit |
| `loader/jsonl.c` | JSON escaping of attacker-controlled strings (`comm`, paths), with a self-test for forged names, newlines, non-UTF-8 |
| `rtagent/events.py` | schema + validation; `--lenient` skips bad lines instead of aborting |
| `rtagent/rules.py` | 5 single-event + 3 correlated rules, ATT&CK mapping, bounded per-process / per-file state, de-duplication, counters |
| `rtagent/cli.py` | `stats`, `detect` (stdin streaming, `--json`, `--window`, `--min-severity`, `--fail-on-alert`, `--lab-net`), `rules` |
| `scripts/scenarios.py`, `benign.py` | safe local attack simulations (refuse root, loopback only) and benign look-alikes |
| `scripts/record_samples.py`, `strace2jsonl.py` | record each scenario into `samples/` with ground truth in `manifest.json` |
| `scripts/bench_*.py`, `synth_trace.py` | accuracy, throughput/memory, per-syscall overhead -> `results/*.csv` |
| `scripts/falco_compare.py` | `predict` (modelled Falco rule conditions vs measured rtagent) and `run`/`score` (live, root) |

## Key decisions

1. **Collect in the kernel, decide in user space.** Rules change far more
   often than hooks; Python rules are testable from recorded traces and a
   bug in them cannot crash or stall the kernel. Cost: every kept event
   crosses the ring buffer, so the in-kernel `openat` filter matters most.
2. **One record type.** A fixed-size struct with a `kind` field keeps the
   ring-buffer protocol, the C encoder and the Python validator in lock-step;
   `tests/test_loader.py` checks the kind codes and string lengths agree.
3. **Trust nothing from the monitored process.** `comm` is settable with
   `prctl`, paths are arbitrary bytes: they are escaped in C, validated in
   Python, and allowlists match the exec *path* recorded at `exec`, never `comm`.
4. **Bounded state, counted loss.** Correlation state is LRU-capped per
   process and per file, cleared on `exit` (pid reuse), and alerts are capped
   per process. Every eviction, suppression and ring-buffer drop is a counter,
   so an attacker can blind the agent only *visibly*.
5. **Same pipeline for every input.** strace recordings apply the same
   `openat` filter and tgid folding as the BPF program, so samples, synthetic
   streams and live capture exercise identical detector code.

## Trust boundaries

- Kernel, BPF verifier and the loader (root, started before the workload) are trusted.
- Everything inside an event's string fields is attacker-controlled.
- The detector can run unprivileged on a copy of the stream; only the loader needs root.

## CI

`ci/ci.yml` (moved to `.github/workflows/` on upload) has two jobs:
`test` (unprivileged: pytest, JSON encoder self-test, `make repro` smoke) and
`live` (root on an Ubuntu runner: build BPF + loader, real load, loader tests,
`bench_overhead --sensors ebpf`, Falco side-by-side run; logs as artifacts).
