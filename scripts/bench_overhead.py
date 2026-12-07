#!/usr/bin/env python3
"""Syscall overhead of each sensor: none vs. strace vs. the eBPF loader.

    python3 scripts/bench_overhead.py                     # none + strace
    sudo python3 scripts/bench_overhead.py --sensors none,strace,ebpf   # CI / VM

For every (sensor, op) pair the C microbenchmark (bench/syscall_bench.c) is run
`--repeats` times and the MEDIAN ns/op is kept: medians resist the scheduler
noise of shared CI runners far better than means.  Overhead is reported as a
ratio to the no-sensor baseline measured in the same invocation, so numbers
from different machines are comparable in shape even if not in absolute ns.

Why strace is in the table at all: it is the sensor used to record samples/
without root, and the comparison shows *why* production needs eBPF (strace
stops the tracee on every hooked syscall; BPF runs in-kernel without a
context switch).
"""

from __future__ import annotations

import argparse
import csv
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
BENCH_SRC = ROOT / "bench" / "syscall_bench.c"
BENCH_BIN = BUILD / "syscall_bench"
LOADER = BUILD / "rtagent_loader"
sys.path.insert(0, str(ROOT / "scripts"))
from strace2jsonl import STRACE_EXPR  # noqa: E402  same syscall set as the BPF hooks

# exec is ~1000x more expensive than open, so it gets fewer iterations to keep
# every cell in the same wall-clock ballpark (~0.1-1 s).
DEFAULT_ITERS = {"open_skip": 200_000, "open_emit": 100_000, "connect": 50_000, "exec": 1_000}


def build_bench() -> Path:
    """Compile the microbenchmark once; -O2 without sanitizers (we time syscalls)."""
    BUILD.mkdir(exist_ok=True)
    if not BENCH_BIN.exists() or BENCH_BIN.stat().st_mtime < BENCH_SRC.stat().st_mtime:
        cc = os.environ.get("CC", "cc")
        subprocess.run([cc, "-O2", "-Wall", "-o", str(BENCH_BIN), str(BENCH_SRC)], check=True)
    return BENCH_BIN


def _parse(out: str) -> float:
    # Last line is "<op> <n> <ns_per_op>"; strace never writes to our stdout (-o).
    return float(out.strip().splitlines()[-1].split()[2])


def run_once(sensor: str, op: str, iters: int) -> float:
    cmd = [str(BENCH_BIN), op, str(iters)]
    if sensor == "none":
        return _parse(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
    if sensor == "strace":
        # Same flags as the recorder, but output discarded: we time the tracing,
        # not disk writes.  -f follows the exec benchmark's children.
        full = ["strace", "-f", "-qq", "-e", STRACE_EXPR, "-o", os.devnull] + cmd
        return _parse(subprocess.run(full, check=True, capture_output=True, text=True).stdout)
    if sensor == "ebpf":
        # Loader runs system-wide for the duration of one benchmark process; its
        # JSONL goes to /dev/null so we measure hook + ring-buffer cost only.
        loader = subprocess.Popen([str(LOADER), "-o", os.devnull],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.0)          # programs attached before the first timed syscall
            if loader.poll() is not None:
                raise RuntimeError("loader exited early: " + loader.stderr.read())
            return _parse(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)
        finally:
            loader.terminate()
            loader.wait(timeout=10)
    raise ValueError(f"unknown sensor {sensor!r}")


def available(sensor: str) -> str | None:
    """Return a reason the sensor cannot run here, or None if it can."""
    if sensor == "strace" and not shutil.which("strace"):
        return "strace not installed"
    if sensor == "ebpf":
        if os.geteuid() != 0:
            return "needs root"
        if not LOADER.exists():
            return "build/rtagent_loader missing (make -f build.mk)"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sensors", default="none,strace", help="comma list: none,strace,ebpf")
    ap.add_argument("--ops", default=",".join(DEFAULT_ITERS))
    ap.add_argument("--repeats", type=int, default=5)
    ap.add_argument("--scale", type=float, default=1.0,
                    help="multiply iteration counts (0.01 for a quick smoke run)")
    ap.add_argument("-o", "--out", default=str(ROOT / "results" / "bench_overhead.csv"))
    args = ap.parse_args(argv)

    build_bench()
    sensors = [s for s in args.sensors.split(",") if s]
    ops = [o for o in args.ops.split(",") if o]
    rows, base = [], {}
    for sensor in sensors:                       # "none" first -> baseline exists
        why = available(sensor)
        if why:
            print(f"skip {sensor}: {why}", file=sys.stderr)
            continue
        for op in ops:
            iters = max(10, int(DEFAULT_ITERS[op] * args.scale))
            samples = [run_once(sensor, op, iters) for _ in range(args.repeats)]
            med = statistics.median(samples)
            if sensor == "none":
                base[op] = med
            ratio = med / base[op] if op in base else float("nan")
            rows.append({"sensor": sensor, "op": op, "iterations": iters,
                         "repeats": args.repeats, "median_ns_per_op": round(med, 1),
                         "min_ns_per_op": round(min(samples), 1),
                         "max_ns_per_op": round(max(samples), 1),
                         "overhead_x": round(ratio, 2)})
            print(f"{sensor:7s} {op:10s} {med:12.1f} ns/op  x{ratio:.2f}", flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0]) if rows else ["sensor"])
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
