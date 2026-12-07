"""Command-line entry point: `python -m rtagent <command>`.

`replay`, `stats` and `detect` read a recorded JSONL trace ("-" = stdin, so
the libbpf loader can be piped straight in); `rules` prints the ATT&CK table.
Live mode uses the same reader and engine, so everything tested on recorded
traces is exactly what runs in production.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys

from .events import load_file, read_jsonl
from .rules import SEVERITY_ORDER, Engine, rules_table_markdown


def _open(path: str):
    return sys.stdin if path == "-" else open(path, encoding="utf-8")


def cmd_replay(args: argparse.Namespace) -> int:
    with open(args.trace, encoding="utf-8") as fp:
        events = load_file(fp, strict=not args.lenient)
    for ev in events:
        print(ev.to_json())
    return 0


def cmd_stats(args: argparse.Namespace) -> int:
    with open(args.trace, encoding="utf-8") as fp:
        events = load_file(fp, strict=not args.lenient)
    counts = collections.Counter(ev.kind.value for ev in events)
    span_ms = (events[-1].ts_ns - events[0].ts_ns) / 1e6 if events else 0.0
    print(f"events={len(events)} span_ms={span_ms:.3f}")
    for kind, n in sorted(counts.items()):
        print(f"  {kind:8s} {n}")
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    eng = Engine(window_s=args.window, lab_nets=tuple(args.lab_net))
    floor = SEVERITY_ORDER[args.min_severity]
    fp = _open(args.trace)
    try:
        # A file is sorted once (per-CPU reordering); stdin is streamed so live
        # alerts are printed as soon as the triggering event arrives.
        events = (iter(load_file(fp, strict=not args.lenient)) if args.trace != "-"
                  else read_jsonl(fp, strict=not args.lenient))
        n = 0
        for ev in events:
            for alert in eng.process(ev):
                if SEVERITY_ORDER[alert.rule.severity] < floor:
                    continue
                n += 1
                if args.json:
                    print(json.dumps(alert.to_dict(), sort_keys=True), flush=True)
                else:
                    r = alert.rule
                    print(f"[{r.severity.upper():8s}] {r.rule_id} {r.technique:10s} "
                          f"pid={alert.pid} {alert.detail}", flush=True)
    finally:
        if fp is not sys.stdin:
            fp.close()
    print(f"# alerts={n} " + " ".join(f"{k}={v}" for k, v in eng.stats.items()),
          file=sys.stderr)
    # Non-zero exit lets CI fail a job when a "benign" trace starts alerting.
    return 1 if (args.fail_on_alert and n) else 0


def cmd_rules(args: argparse.Namespace) -> int:
    print(rules_table_markdown())
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="rtagent", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn, help_ in (("replay", cmd_replay, "validate and re-emit a trace"),
                            ("stats", cmd_stats, "count events per kind")):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("trace", help="JSONL trace file")
        sp.add_argument("--lenient", action="store_true",
                        help="skip malformed lines instead of failing")
        sp.set_defaults(func=fn)
    dp = sub.add_parser("detect", help="run detection rules over a trace")
    dp.add_argument("trace", help="JSONL trace file, or - for stdin (live)")
    dp.add_argument("--lenient", action="store_true", help="skip malformed lines")
    dp.add_argument("--json", action="store_true", help="emit alerts as JSONL")
    dp.add_argument("--window", type=float, default=300.0,
                    help="correlation window in seconds (default 300)")
    dp.add_argument("--lab-net", action="append", default=[], metavar="CIDR",
                    help="treat CIDR as external (lab only, e.g. 127.0.0.1/32 for the "
                         "reverse-shell scenario); repeatable")
    dp.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="low")
    dp.add_argument("--fail-on-alert", action="store_true",
                    help="exit 1 if any alert is raised")
    dp.set_defaults(func=cmd_detect)
    rp = sub.add_parser("rules", help="print the rule / ATT&CK table (markdown)")
    rp.set_defaults(func=cmd_rules)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
