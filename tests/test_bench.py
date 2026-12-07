"""Benchmarks are code too: smoke-test them at tiny scale and pin their claims.

The full runs (results/*.csv) take minutes; these take about a second and
guard the properties the README states: synthetic traces are deterministic,
state and alert de-dup stay bounded under flooding, and mixing many concurrent
trace copies does not create or hide alerts.
"""

import os
import shutil
import sys
from pathlib import Path

import pytest

from rtagent.events import Event, EventKind, read_jsonl
from rtagent.rules import Engine

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bench_accuracy  # noqa: E402
import bench_overhead  # noqa: E402
import bench_throughput  # noqa: E402
from synth_trace import generate  # noqa: E402


def test_synth_is_deterministic_and_schema_valid():
    import json
    a = [json.dumps(e, sort_keys=True) for e in generate(2000, seed=3)]
    b = [json.dumps(e, sort_keys=True) for e in generate(2000, seed=3)]
    assert a == b and len(a) == 2000
    evs = list(read_jsonl(a))                  # strict: every line passes validation
    assert all(x.ts_ns < y.ts_ns for x, y in zip(evs, evs[1:]))


def test_flood_state_is_bounded_and_evictions_counted():
    eng = Engine(max_procs=128, max_files=64)
    eng.run(read_jsonl(__import__("json").dumps(e) for e in generate(5000, 1, "flood")))
    s = eng.stats
    assert s["procs_tracked"] <= 128 and s["files_tracked"] <= 64
    assert s["procs_evicted"] > 0 and s["files_evicted"] > 0


def test_alert_keys_are_capped_per_process():
    eng = Engine(max_alerts_per_proc=8)
    alerts = eng.run(read_jsonl(__import__("json").dumps(e)
                                for e in generate(500, 1, "alerting")))
    assert len(alerts) == 8
    assert eng.stats["alerts_suppressed"] == 499 - 8      # 1 exec + 499 key reads


def _ev(ts, kind, pid, **kw):
    return Event(ts_ns=ts, kind=kind, pid=pid, ppid=1, uid=1000, comm="x", **kw)


def test_dedup_survives_exec_and_resets_on_exit():
    eng = Engine()
    shadow = dict(path="/etc/shadow", arg=0)
    seq = [_ev(1, EventKind.EXEC, 50, path="/usr/bin/a"),
           _ev(2, EventKind.OPEN, 50, **shadow),
           _ev(3, EventKind.EXEC, 50, path="/usr/bin/b"),   # same process, new image
           _ev(4, EventKind.OPEN, 50, **shadow),            # still one incident
           _ev(5, EventKind.EXIT, 50),
           _ev(6, EventKind.EXEC, 50, path="/usr/bin/c"),   # pid reused by a new process
           _ev(7, EventKind.OPEN, 50, **shadow)]            # new incident
    assert [a.ts_ns for a in eng.run(seq)] == [2, 7]


def test_accuracy_mixed_stream_matches_manifest():
    samples = bench_accuracy.load_samples()
    results = {}
    for mode in ("isolated", "interleaved"):
        stream, owner, inst = bench_accuracy.build_stream(samples, 3, mode, seed=1)
        per_rule, n_alerts, stray, _ = bench_accuracy.score(stream, owner, inst, 300.0)
        tot = sum((c for c in per_rule.values()), __import__("collections").Counter())
        assert stray == 0 and tot["fn"] == 0
        assert tot["fp"] == tot["known_fp"] == 3          # only the documented FP, once/round
        results[mode] = dict(tot)
    assert results["isolated"] == results["interleaved"]  # no cross-process contamination


def test_throughput_case_smoke():
    row = bench_throughput.bench_case("normal", 1000, {}, repeats=1, seed=1)
    assert row["events"] == 1000 and row["detect_events_per_s"] > 0


@pytest.mark.skipif(not shutil.which(os.environ.get("CC", "cc")), reason="needs a C compiler")
def test_overhead_microbench_runs(tmp_path):
    out = tmp_path / "o.csv"
    assert bench_overhead.main(["--sensors", "none", "--ops", "open_skip,connect",
                                "--repeats", "1", "--scale", "0.001", "-o", str(out)]) == 0
    assert "open_skip" in out.read_text()
