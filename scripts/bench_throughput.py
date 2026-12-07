#!/usr/bin/env python3
"""Detector throughput (events/s) and bounded-memory behaviour under flooding.

    python3 scripts/bench_throughput.py                 # -> results/bench_throughput.csv

Three stages are timed separately so a regression points at its cause:
  parse   JSONL text -> validated Event objects (rtagent.events.read_jsonl)
  detect  Events -> alerts (rtagent.rules.Engine), on pre-parsed events
  total   both, which is what `rtagent_loader | rtagent detect -` sustains
Each cell is the median of `--repeats` runs.  Peak Python heap during `detect`
is measured in a *separate* run with tracemalloc (tracing slows the
interpreter, so it must not share a run with the timing).

Profiles come from scripts/synth_trace.py; the `flood` and `alerting`
profiles are adversarial and run with small state caps to prove that memory
stays bounded and that evictions / suppressed alerts are counted, not silent.
"""

from __future__ import annotations

import argparse
import csv
import json
import platform
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from rtagent.events import read_jsonl  # noqa: E402
from rtagent.rules import Engine  # noqa: E402
from synth_trace import generate  # noqa: E402

# (profile, events, engine kwargs). Caps for adversarial runs are deliberately
# small so eviction is exercised many times within a short benchmark.
CASES = [
    ("normal", 200_000, {}),
    ("flood", 200_000, {"max_procs": 4096, "max_files": 1024}),
    ("alerting", 100_000, {}),
]


def _time(fn) -> float:
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0


def bench_case(profile: str, n: int, kw: dict, repeats: int, seed: int) -> dict:
    lines = [json.dumps(e, sort_keys=True) for e in generate(n, seed, profile)]
    events = list(read_jsonl(lines))

    parse_s = statistics.median(_time(lambda: list(read_jsonl(lines))) for _ in range(repeats))

    def run_detect():
        eng = Engine(**kw)
        return eng, eng.run(events)

    detect_s = statistics.median(_time(run_detect) for _ in range(repeats))
    eng, alerts = run_detect()

    tracemalloc.start()
    run_detect()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    st = eng.stats
    return {
        "profile": profile, "events": n,
        "parse_events_per_s": round(n / parse_s),
        "detect_events_per_s": round(n / detect_s),
        "total_events_per_s": round(n / (parse_s + detect_s)),
        "detect_us_per_event": round(detect_s / n * 1e6, 2),
        "peak_heap_mib": round(peak / 2**20, 2),
        "alerts": len(alerts),
        "procs_tracked": st["procs_tracked"], "procs_evicted": st["procs_evicted"],
        "files_tracked": st["files_tracked"], "files_evicted": st["files_evicted"],
        "alerts_suppressed": st.get("alerts_suppressed", 0),
        "python": platform.python_version(),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--scale", type=float, default=1.0, help="multiply event counts")
    ap.add_argument("-o", "--out", default=str(ROOT / "results" / "bench_throughput.csv"))
    args = ap.parse_args(argv)

    rows = []
    for profile, n, kw in CASES:
        row = bench_case(profile, max(100, int(n * args.scale)), kw, args.repeats, args.seed)
        rows.append(row)
        print(" ".join(f"{k}={v}" for k, v in row.items()), flush=True)

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
