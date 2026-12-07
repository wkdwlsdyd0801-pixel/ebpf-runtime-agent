#!/usr/bin/env python3
"""Precision / recall at scale: many concurrent copies of every recorded trace.

    python3 scripts/bench_accuracy.py --rounds 50        # -> results/accuracy.csv

samples/ holds one recording per attack scenario and benign look-alike, with
ground truth in samples/manifest.json.  Testing each trace alone (pytest)
cannot show what happens on a busy host, where correlated rules (RT101-RT103)
must not stitch together events from *unrelated* processes.  So this script:

  1. replays every trace `--rounds` times as independent "instances";
  2. gives each instance fresh pids (consistently remapped, incl. ppid and
     ptrace target), its own /tmp and /dev/shm names (real programs use
     mkdtemp), and a random start offset so instances overlap in time;
  3. merges everything into ONE time-ordered stream and runs ONE engine;
  4. attributes each alert to its instance by pid and scores it against the
     manifest: expected rule = TP, any other alert = FP, missing = FN.

Lab network: the reverse-shell recordings connect to the analyst's own
127.0.0.1 listener.  In the mixed stream that loopback address is rewritten
(for those traces only) to 198.18.0.1 from the RFC 2544 benchmark range, and
the engine treats 198.18.0.0/15 as external - so benign traces that really
use loopback are still judged with the production rule.

The known false positive (benign_build_in_tmp -> RT101) is counted as an FP,
not excused: the "excluding known FP" row is reported separately.
`--mode isolated` replays instances back-to-back with no overlap, as a
control: any difference from `interleaved` is cross-process contamination.
"""

from __future__ import annotations

import argparse
import collections
import csv
import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rtagent.events import parse_event, read_jsonl  # noqa: E402
from rtagent.rules import RULES, Engine  # noqa: E402

SAMPLES = ROOT / "samples"
LAB_C2 = "198.18.0.1"
LAB_NET = "198.18.0.0/15"
STAGING = ("/tmp/", "/dev/shm/")
PID_BASE = 10_000            # above every pid in samples/, below PID_MAX_LIMIT


def load_samples() -> dict[str, tuple[dict, list[dict]]]:
    manifest = json.loads((SAMPLES / "manifest.json").read_text())
    out = {}
    for name, spec in sorted(manifest.items()):
        with open(SAMPLES / name, encoding="utf-8") as fp:
            # Validate through the real schema, then keep plain dicts to rewrite.
            out[name] = (spec, [json.loads(e.to_json()) for e in read_jsonl(fp)])
    return out


class Instance:
    """One replay of one trace with private pids, paths and time base."""

    def __init__(self, idx: int, name: str, spec: dict, next_pid: int):
        self.idx, self.name, self.spec = idx, name, spec
        self.pids: dict[int, int] = {}
        self.next_pid = next_pid

    def pid(self, old: int) -> int:
        if old in (0, 1):                    # "unknown parent" and init stay as-is
            return old
        if old not in self.pids:
            self.pids[old] = self.next_pid
            self.next_pid += 1
        return self.pids[old]

    def path(self, p: str) -> str:
        for d in STAGING:
            if p.startswith(d):
                return f"{d}i{self.idx}_{p[len(d):]}"
        return p

    def rewrite(self, ev: dict, t0: int, offset: int) -> dict:
        ev = dict(ev)
        ev["ts_ns"] = ev["ts_ns"] - t0 + offset
        ev["pid"], ev["ppid"] = self.pid(ev["pid"]), self.pid(ev["ppid"])
        if "target_pid" in ev:
            ev["target_pid"] = self.pid(ev["target_pid"])
        if ev.get("path"):
            ev["path"] = self.path(ev["path"])
        if self.spec["lab_nets"] and ev["kind"] == "connect" and ev.get("daddr") == "127.0.0.1":
            ev["daddr"] = LAB_C2
        return ev


def build_stream(samples, rounds: int, mode: str, seed: int):
    rng = random.Random(seed)
    stream, owner, instances = [], {}, []
    next_pid, clock = PID_BASE, 1_000_000_000
    for r in range(rounds):
        for name, (spec, events) in samples.items():
            inst = Instance(len(instances), name, spec, next_pid)
            t0 = events[0]["ts_ns"]
            span = events[-1]["ts_ns"] - t0
            if mode == "interleaved":
                # Start somewhere in a window ~ as long as all traces together,
                # so on average every instance overlaps several others.
                offset = 1_000_000_000 + rng.randrange(max(1, span) * len(samples))
            else:
                offset, clock = clock, clock + span + 1_000_000
            for ev in events:
                stream.append(inst.rewrite(ev, t0, offset))
            next_pid = inst.next_pid
            for new in inst.pids.values():
                owner[new] = inst
            instances.append(inst)
    stream.sort(key=lambda e: e["ts_ns"])      # one global, kernel-like order
    return stream, owner, instances


def score(stream, owner, instances, window_s: float):
    eng = Engine(window_s=window_s, lab_nets=(LAB_NET,))
    alerts = eng.run(parse_event(e) for e in stream)
    got = collections.defaultdict(set)
    stray = 0
    for a in alerts:
        inst = owner.get(a.pid)
        if inst is None:
            stray += 1                          # alert on a pid no instance owns
            continue
        got[inst.idx].add(a.rule_id)

    per_rule = {r: collections.Counter() for r in RULES}
    for inst in instances:
        expect = set(inst.spec["expect"]) if inst.spec["label"] == "attack" else set()
        known_fp = set(inst.spec["expect"]) if inst.spec.get("known_fp") else set()
        raised = got[inst.idx]
        for r in raised & expect:
            per_rule[r]["tp"] += 1
        for r in expect - raised:
            per_rule[r]["fn"] += 1
        for r in raised - expect:
            per_rule[r]["fp"] += 1
            if r in known_fp:
                per_rule[r]["known_fp"] += 1
    return per_rule, len(alerts), stray, eng.stats


def _pr(tp, fp, fn):
    prec = tp / (tp + fp) if tp + fp else float("nan")
    rec = tp / (tp + fn) if tp + fn else float("nan")
    return round(prec, 4), round(rec, 4)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rounds", type=int, default=50)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--window", type=float, default=300.0)
    ap.add_argument("-o", "--out", default=str(ROOT / "results" / "accuracy.csv"))
    args = ap.parse_args(argv)

    samples = load_samples()
    rows = []
    for mode in ("isolated", "interleaved"):
        stream, owner, instances = build_stream(samples, args.rounds, mode, args.seed)
        per_rule, n_alerts, stray, stats = score(stream, owner, instances, args.window)
        tot = collections.Counter()
        for rule_id, c in per_rule.items():
            tot.update(c)
            p, r = _pr(c["tp"], c["fp"], c["fn"])
            rows.append({"mode": mode, "rule": rule_id, "technique": RULES[rule_id].technique,
                         "tp": c["tp"], "fp": c["fp"], "fn": c["fn"],
                         "known_fp": c["known_fp"], "precision": p, "recall": r})
        p, r = _pr(tot["tp"], tot["fp"], tot["fn"])
        rows.append({"mode": mode, "rule": "ALL", "technique": "", "tp": tot["tp"],
                     "fp": tot["fp"], "fn": tot["fn"], "known_fp": tot["known_fp"],
                     "precision": p, "recall": r})
        p2, r2 = _pr(tot["tp"], tot["fp"] - tot["known_fp"], tot["fn"])
        rows.append({"mode": mode, "rule": "ALL_excl_known_fp", "technique": "",
                     "tp": tot["tp"], "fp": tot["fp"] - tot["known_fp"], "fn": tot["fn"],
                     "known_fp": 0, "precision": p2, "recall": r2})
        print(f"{mode:11s} instances={len(instances)} events={len(stream)} alerts={n_alerts} "
              f"stray={stray} tp={tot['tp']} fp={tot['fp']} (known {tot['known_fp']}) "
              f"fn={tot['fn']} precision={p} recall={r} evicted={stats['procs_evicted']}")
        if stray:
            print(f"WARNING: {stray} alerts on unowned pids", file=sys.stderr)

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
