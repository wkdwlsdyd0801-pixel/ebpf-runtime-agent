#!/usr/bin/env python3
"""Deterministic synthetic event streams for throughput / memory benchmarks.

    python3 scripts/synth_trace.py -n 100000 --seed 1 > big.jsonl

Recorded samples/ are tiny (tens of events); a detector must also keep up with
a busy host.  This generator emits a *post-filter* event mix (what actually
leaves the kernel after the in-kernel openat filter) with realistic process
lifetimes: every process execs, does some work, and usually exits, so the
engine's per-process state grows and shrinks like on a real machine.

Profiles:
  normal   steady mix of short-lived processes (exit rate ~= exec rate)
  flood    adversarial: unique pids that never exit plus unique /tmp writes,
           to show that state stays bounded (LRU) and evictions are counted
  alerting adversarial: one process reads thousands of distinct root SSH-key
           paths, to show alert de-dup state stays bounded per process
Seeded `random.Random`, so the same (profile, n, seed) is byte-identical.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from typing import Iterator

BIN = ["/usr/bin/python3", "/usr/bin/ls", "/usr/bin/cat", "/usr/bin/grep",
       "/usr/bin/git", "/usr/bin/curl", "/usr/sbin/nginx", "/bin/bash", "/usr/bin/sudo"]
READ_PATHS = ["/etc/shadow", "/etc/sudoers"]          # only these survive the read filter
PUBLIC_IPS = ["93.184.216.34", "140.82.112.3", "151.101.1.69", "2606:4700::1111"]
PRIVATE_IPS = ["10.0.0.5", "192.168.1.10", "127.0.0.1", "172.17.0.2"]


def _ev(ts, kind, pid, ppid, uid, comm, **kw) -> dict:
    d = {"ts_ns": ts, "kind": kind, "pid": pid, "ppid": ppid, "uid": uid, "comm": comm}
    d.update(kw)
    return d


def generate(n: int, seed: int = 1, profile: str = "normal") -> Iterator[dict]:
    """Yield exactly n event dicts in timestamp order."""
    rng = random.Random(seed)
    ts = 1_000_000_000
    live: dict[int, tuple[int, str]] = {}      # pid -> (ppid, exe)
    next_pid = 1000
    emitted = 0

    def tick():
        nonlocal ts
        ts += rng.randint(1_000, 50_000)        # 1-50 us between events
        return ts

    while emitted < n:
        if profile == "alerting":
            # One long-lived process reading a new key path every event.
            if not live:
                live[next_pid] = (1, "/usr/bin/python3")
                yield _ev(tick(), "exec", next_pid, 1, 1000, "python3", path="/usr/bin/python3")
                emitted += 1
                continue
            pid = next(iter(live))
            yield _ev(tick(), "open", pid, 1, 1000, "python3",
                      path=f"/root/.ssh/id_{emitted:08d}", arg=0)
            emitted += 1
            continue

        r = rng.random()
        spawn = (profile == "flood" and r < 0.5) or len(live) < 8 or r < 0.15
        if spawn:
            # exec: new pid (flood never reuses or exits -> state pressure)
            pid, next_pid = next_pid, next_pid + 1
            ppid = rng.choice(list(live)) if live else 1
            exe = rng.choice(BIN)
            live[pid] = (ppid, exe)
            yield _ev(tick(), "exec", pid, ppid, 1000, exe.rsplit("/", 1)[1], path=exe)
        elif profile == "normal" and r < 0.30 and len(live) > 8:
            pid = rng.choice(list(live))
            ppid, exe = live.pop(pid)
            yield _ev(tick(), "exit", pid, ppid, 1000, exe.rsplit("/", 1)[1])
        else:
            pid = rng.choice(list(live))
            ppid, exe = live[pid]
            comm = exe.rsplit("/", 1)[1]
            k = rng.random()
            if k < 0.55:
                # Writes to staging dirs are the bulk of post-filter opens.
                name = f"/tmp/f{rng.randrange(10**9) if profile == 'flood' else rng.randrange(64)}"
                yield _ev(tick(), "open", pid, ppid, 1000, comm, path=name, arg=0o101)
            elif k < 0.60:
                yield _ev(tick(), "open", pid, ppid, 1000, comm,
                          path=rng.choice(READ_PATHS), arg=0)
            elif k < 0.95:
                ip = rng.choice(PUBLIC_IPS + PRIVATE_IPS)
                fam = "inet6" if ":" in ip else "inet"
                yield _ev(tick(), "connect", pid, ppid, 1000, comm,
                          family=fam, daddr=ip, dport=rng.choice([80, 443, 5432, 4444]))
            elif k < 0.98:
                yield _ev(tick(), "setuid", pid, ppid, 1000, comm, arg=rng.choice([0, 1000]))
            else:
                yield _ev(tick(), "ptrace", pid, ppid, 1000, comm, arg=rng.choice([0, 16]),
                          target_pid=rng.choice(list(live)))
        emitted += 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-n", type=int, default=100_000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--profile", choices=["normal", "flood", "alerting"], default="normal")
    args = ap.parse_args(argv)
    out = sys.stdout
    for ev in generate(args.n, args.seed, args.profile):
        out.write(json.dumps(ev, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
