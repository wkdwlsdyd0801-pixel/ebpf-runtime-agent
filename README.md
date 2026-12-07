# ebpf-runtime-agent

A small **eBPF runtime-security agent** for Linux: CO-RE BPF programs loaded
with libbpf collect process, network and file events into a ring buffer, and a
Python detector matches them against rules mapped to **MITRE ATT&CK**, then is
compared against **Falco** on the same attack scenarios.

**Results at a glance** (details in §4; `make -f build.mk repro` regenerates every non-root number):
9/9 attack scenarios detected across 8 ATT&CK techniques; precision 0.90 / recall 1.00
on an 850-instance mixed stream (every FP is one documented look-alike); detector
~430k events/s with bounded memory; Falco's default rules catch 1/9 of the same
scenarios on a bare host (3/9 in a container) for documented, design-level reasons.

> Safety: `scripts/scenarios.py` contains harmless, local-only attack
> *simulations* (failed credential reads, `ptrace` of its own child, a
> "reverse shell" to its own 127.0.0.1 listener). It refuses to run as root.
> Run it in a throwaway VM, never on systems you do not own.

## 1. Problem
Static hardening (seccomp, capabilities, read-only filesystems) narrows what a
workload *can* do; runtime detection answers what it *is* doing. Questions:

1. Which ATT&CK techniques can a minimal set of kernel hooks detect? *(§1 answer below, §4)*
2. What does it cost (per-syscall overhead, events/s, memory)? *(§4: user-space detector and strace sensor measured; eBPF column from CI)*
3. How does coverage and alert latency compare with Falco? *(§4: coverage modelled from the upstream rules; live time-to-alert from CI)*

**Answer to Q1.** Six tracepoint families (`sched_process_exec/exit`,
`sys_enter_connect/openat/ptrace/set*uid`) are enough for 8 techniques in 6
tactics: credential access (T1003.008, T1552.001, T1552.004), defence evasion
(T1055.008), privilege escalation (T1548.001), command and control (T1105),
execution (T1059.004) and persistence (T1505.003). Three of them only become
detectable by *correlating* hooks over time (drop->exec, shell->connect,
service->shell); no single event is suspicious on its own.

## 2. Threat model
- **Attacker**: code execution as an unprivileged user or inside a container
  (reverse shell, dropper, credential reads, `ptrace` injection, privilege change).
- **Trusted**: kernel, BPF verifier, the agent process (root, loaded before the attack).
- **Out of scope**: attackers who are already root (they can unload the agent),
  kernel rootkits, encrypted-payload inspection.
- Every string from the monitored process (`comm`, paths) is attacker-controlled
  and is validated before rules see it (`rtagent/events.py`).

## 3. Design (see [ARCHITECTURE.md](ARCHITECTURE.md))
```
bpf/*.bpf.c --(libbpf, ring buffer)--> loader --JSONL--> rtagent detector --> alerts (ATT&CK IDs)
                                                  \--> recorded traces --> replay / tests / CI
```
- One fixed-size record type (`bpf/events.h`) for every hook: tracepoints
  `sched_process_exec/exit`, `sys_enter_connect/openat/ptrace/setuid`.
- CO-RE without `vmlinux.h`: the BPF program declares only the struct fields it
  reads with `preserve_access_index`; libbpf relocates them against the running
  kernel's BTF at load time.
- `openat` is filtered in-kernel (credential paths, writes to `/tmp`, `/dev/shm`)
  and discarded records never wake user space; ring-buffer drops are counted.
- The loader skips its own pid (set in frozen `.rodata`) and JSON-escapes every
  attacker-controlled string (`loader/jsonl.c`, tested with forged names).
- Detection runs in user space on JSONL, so rules are unit-testable without root.

### Detection rules (`rtagent/rules.py`)
| Rule | ATT&CK | Tactic | Severity | Type | Detects |
| --- | --- | --- | --- | --- | --- |
| RT001 | T1003.008 | credential-access | high | single | Shadow/sudoers file read by a non-allowlisted program |
| RT002 | T1552.001 | credential-access | high | single | Kubernetes service-account token read |
| RT003 | T1552.004 | credential-access | high | single | Root SSH private key read |
| RT004 | T1055.008 | defense-evasion | high | single | ptrace attach / memory write into another process |
| RT005 | T1548.001 | privilege-escalation | critical | single | Non-root process requested uid 0 outside setuid allowlist |
| RT101 | T1105 | command-and-control | high | correlated | File dropped in /tmp or /dev/shm and then executed |
| RT102 | T1059.004 | execution | critical | correlated | Shell with outbound network connection (reverse shell) |
| RT103 | T1505.003 | persistence | critical | correlated | Network service spawned a shell (web shell / RCE) |

- *Correlated* rules keep bounded per-process state (exe path, parent, last
  public connect) and a per-path record of writes to staging dirs; everything
  expires after `--window` seconds (default 300) and is cleared on process exit
  so a reused pid never inherits a dead process's history.
- Allowlists match the **exec path**, never `comm` (forgeable via `prctl`);
  processes that started before the agent are treated as not allowlisted.
- Only publicly routable destinations count as "outbound" (loopback, RFC 1918,
  link-local, documentation ranges and IPv4-mapped private IPv6 are ignored).
- Alerts are deduplicated per (rule, pid, key) so a loop cannot flood the output.

## 4. Results
### Detection matrix (recorded traces, `samples/manifest.json`)
Each scenario / look-alike is recorded into its own trace by
`scripts/record_samples.py` (strace sensor with the same syscall set and the
same in-kernel `openat` filter as the BPF loader; CI re-records with libbpf).

| Trace set | Traces | Expected alerts raised | Unexpected alerts |
| --- | --- | --- | --- |
| Attack scenarios (`attack_*`, all 8 rules) | 9 | 9 / 9 | 0 |
| Benign look-alikes (`benign_*`) | 8 | - | 1 (known FP) |

- Known false positive: `benign_build_in_tmp` (compile in `/tmp`, run the
  binary) is byte-for-byte the RT101 dropper pattern and alerts by design.
- RT102 scenarios connect only to loopback, so they are evaluated with
  `--lab-net 127.0.0.1/32`; without it the same traces are (correctly) quiet.

### Precision / recall at scale (`scripts/bench_accuracy.py`, `results/accuracy.csv`)
Every trace above replayed 50x as independent instances (fresh pids, private
`/tmp` names, random start offsets) and merged into **one** stream for one
engine: 850 instances, 11,200 events.

| Mode | TP | FP (known FP) | FN | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| isolated (back-to-back) | 450 | 50 (50) | 0 | 0.90 | 1.00 |
| interleaved (overlapping) | 450 | 50 (50) | 0 | 0.90 | 1.00 |
| interleaved, excl. known FP | 450 | 0 | 0 | 1.00 | 1.00 |

- Identical results in both modes: correlated rules (RT101-RT103) never
  stitched events from unrelated processes together. Every FP is the
  documented `build_in_tmp` -> RT101 case (RT101 precision 0.50).
- Caveat: the benign set is look-alikes, not a real host's background
  traffic, so these numbers bound *rule logic* errors, not field FP rates.

### Detector throughput and memory (`scripts/bench_throughput.py`, `results/bench_throughput.csv`)
Synthetic post-filter streams (`scripts/synth_trace.py`, seeded), median of 3,
Python 3.13, 2 vCPU cloud container.

| Profile | Events | Parse ev/s | Detect ev/s | End-to-end ev/s | Peak heap | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| normal | 200k | 101,833 | 431,524 | 82,390 | 2.8 MiB | 114 live procs |
| flood (caps 4096 procs / 1024 files) | 200k | 104,597 | 258,940 | 74,502 | 4.2 MiB | 163,366 proc + 53,859 file evictions, all counted |
| alerting (1 proc, 100k distinct key paths) | 100k | 106,547 | 798,544 | 94,005 | 0.02 MiB | 64 alerts, 99,935 suppressed |

- JSON parsing + validation, not rule matching, is the bottleneck (~4x slower).
- The benchmark found a real bug: alert de-dup keys lived in one global set,
  so the `alerting` profile grew it without bound (9.8 MiB and 24,999 alerts
  after only 25k events) and every `exit` rebuilt it (O(alerts)). Keys now
  live on the process, are freed in O(1) on exit, and are capped per process
  (`max_alerts_per_proc=64`); the rest are counted in `alerts_suppressed`.

### Sensor overhead per syscall (`scripts/bench_overhead.py`, `results/bench_overhead.csv`)
C microbenchmark (`bench/syscall_bench.c`), median of 5 runs, same container.

| Operation | No sensor | strace sensor | eBPF loader |
| --- | --- | --- | --- |
| `openat` filtered out (common case) | 1.04 us | 108.9 us (105x) | *CI (root)* |
| `openat` O_WRONLY in /tmp (event emitted) | 0.76 us | 107.1 us (141x) | *CI (root)* |
| `connect` 127.0.0.1 (event emitted) | 6.6 us | 175.9 us (27x) | *CI (root)* |
| `fork + execve + wait` | 1.05 ms | 2.94 ms (2.8x) | *CI (root)* |

- strace stops the tracee twice per traced syscall and filters in user space,
  so even syscalls the rules ignore pay ~100x; this is why it is only used to
  record samples, and why the production sensor filters in the kernel.

### Comparison with Falco (`scripts/falco_compare.py`, `results/falco_compare.csv`)
Same 9 scenarios. The rtagent column is **measured** (replay of `samples/`);
the Falco columns are **predicted** by evaluating a model of the upstream rule
conditions (`falcosecurity/rules`: `falco_rules.yaml` = stable, loaded by
default; `falco-incubating_rules.yaml` = opt-in) against each scenario's
syscall footprint. Every verdict cites its deciding clause in the CSV, and
tests check each footprint against the recorded trace.

| Scenario | ATT&CK | rtagent | Falco counterpart | Falco host (stable / +incubating) | Falco container (stable / +incubating) |
| --- | --- | --- | --- | --- | --- |
| shadow | T1003.008 | RT001 yes | Read sensitive file untrusted | - / - | - / - |
| sa_token | T1552.001 | RT002 yes | *(none)* | - / - | - / - |
| ssh_key | T1552.004 | RT003 yes | Read ssh information (incubating) | - / - | - / - |
| ptrace | T1055.008 | RT004 yes | PTRACE attached to process | hit / hit | hit / hit |
| setuid | T1548.001 | RT005 yes | Non sudo setuid (incubating) | - / hit | - / hit |
| drop_exec | T1105 | RT101 yes | Drop and execute new binary in container | - / - | hit / hit |
| revshell_bash | T1059.004 | RT102 yes | Redirect STDOUT/STDIN to Network Connection in Container | - / - | - / - |
| revshell_exec | T1059.004 | RT102 yes | (same) | - / - | hit / hit |
| service_shell | T1505.003 | RT103 yes | Run shell untrusted | - / - | - / - |
| **Total** | | **9 / 9** | | **1 / 2** | **3 / 4** |

Why the gaps are design choices, not bugs (each isolated by a variant row
that flips one clause, `predict --variants`, pinned by tests):
- **Attempt vs success.** Falco's `open_read` requires `fd.num>=0` (it
  evaluates the syscall *exit*), so refused credential reads are silent;
  rtagent hooks `sys_enter` and alerts on the attempt. As root (read
  succeeds) Falco fires too. Trade-off: attempt-based rules are noisier on
  hosts where scanners probe these paths.
- **Host vs container.** Three stable rules require `container`; on a bare
  host only ptrace matches. rtagent rules have no container precondition.
- **Exact fd.** The stdio-redirect rule needs the socket on fd 0-2; bash
  `/dev/tcp` on fd 3 evades it even in a container. rtagent's RT102 keys on
  "shell + public connect", independent of the fd number.
- **Name lists.** Both tools allowlist parent names: Falco's
  `protected_shell_spawning_binaries` has no `gunicorn`; renamed to `nginx`
  it fires. rtagent's list misses other names the same way.
- **Coverage in the other direction.** Falco ships far more rules (container
  escapes, kernel modules, `memfd_create`, K8s audit) than these 8; this
  table measures only the techniques rtagent targets.

Live time-to-alert (`sudo python3 scripts/falco_compare.py run`, both tools
on one CLOCK_REALTIME, alert lines timestamped on receipt, measured from the
scenario's own "start" line) needs root, Falco and the BPF loader, so the CI `live` job measures it on a
GitHub-hosted runner and uploads `falco_measured.csv` and
`bench_overhead_ebpf.csv` as build artifacts (shared runners are noisy, so
those numbers are indicative, not committed as results).

## 5. Limitations
- **Path strings, not inodes.** `sys_enter_openat` sees the path the caller
  passed: relative paths, symlinks, hard links or `/proc/self/root/...` can
  dodge the credential rules. An LSM hook (`security_file_open`, BPF-LSM)
  would see the resolved file.
- **Syscall-entry TOCTOU.** The path is read from user memory at entry; a
  second thread can rewrite it before the kernel copies it. Fine for
  detection of naive tooling, not a guarantee against a racing attacker.
- **Unhooked routes.** `openat2`, `io_uring`, `memfd_create`+`fexecve`,
  UDP `sendto` and `process_vm_writev` are not covered; each is one more
  hook, but every hook adds overhead and needs its own look-alike tests.
- **Blinding.** A flood can fill the ring buffer; drops and state evictions
  are counted and reported, not prevented. A root attacker can unload the agent.
- **Benign data.** False-positive rates come from 8 look-alike traces, not
  from a production host's background activity; attempt-based rules
  (alerting on *refused* reads) will be noisier where scanners probe these paths.
- **Falco numbers are a model.** Coverage columns are predicted from the
  upstream rule conditions; only the CI job runs the real Falco.

## Run
```bash
docker build -t ebpf-runtime-agent . && docker run --rm ebpf-runtime-agent   # tests + non-root results
make -f build.mk repro                                 # same, natively (python3, cc; strace optional)

pip install -r requirements-dev.txt
python -m rtagent stats samples/benign_session.jsonl   # replay a recorded trace
python -m rtagent detect samples/benign_session.jsonl  # run the ATT&CK rules (--json, --fail-on-alert)
python -m rtagent rules                                # print the rule table
python -m pytest -q                                    # schema, rules, detection matrix, bench smoke

# benchmarks -> results/*.csv
python3 scripts/bench_accuracy.py --rounds 50          # precision/recall on a mixed stream
python3 scripts/bench_throughput.py                    # events/s, heap, eviction counters
python3 scripts/bench_overhead.py                      # ns/op: none vs strace
sudo python3 scripts/bench_overhead.py --sensors none,strace,ebpf   # after make -f build.mk
python3 scripts/falco_compare.py predict --variants    # coverage vs Falco rules -> results/falco_compare.csv
sudo python3 scripts/falco_compare.py run --user "$USER" \
     --falco-arg=-r --falco-arg=/etc/falco/falco_rules.yaml \
     --falco-arg=-r --falco-arg=/etc/falco/falco-incubating_rules.yaml   # live; -r replaces defaults, so list both

# attack simulations (unprivileged user, throwaway VM)
python3 scripts/scenarios.py --list
python3 scripts/record_samples.py                      # re-record samples/ via strace
python -m rtagent detect --lab-net 127.0.0.1/32 samples/attack_revshell_bash.jsonl

# live capture (Linux >= 5.8 with BTF; deps: clang llvm libbpf-dev libelf-dev)
make -f build.mk
sudo ./build/rtagent_loader -d 10 -o events.jsonl      # 10 s capture, drops reported on stderr
sudo ./build/rtagent_loader | python -m rtagent detect --lenient -   # live alerts
```
