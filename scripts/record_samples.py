#!/usr/bin/env python3
"""Re-record every sample trace (attack scenarios + benign look-alikes).

Run as an UNPRIVILEGED user (scenarios refuse root). Each scenario/workload is
recorded into its own file so the detection matrix can attribute every alert
to exactly one ground-truth label in samples/manifest.json.

    python3 scripts/record_samples.py            # strace sensor (no root needed)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

import benign  # noqa: E402
import scenarios  # noqa: E402
from strace2jsonl import record  # noqa: E402

PY = "/usr/bin/python3"
# The reverse-shell scenarios only ever talk to our own 127.0.0.1 listener, so
# their ground truth is evaluated with loopback opted in as a "lab C2 net".
LAB_NETS = ["127.0.0.1/32"]


def main() -> int:
    samples = ROOT / "samples"
    manifest = {}
    for name, (rule, _fn) in scenarios.SCENARIOS.items():
        out = f"attack_{name}.jsonl"
        (samples / out).write_text(record([PY, str(HERE / "scenarios.py"), "--gap", "0", name],
                                          header=f"attack scenario '{name}' (expect {rule}); "
                                                 "recorded by scripts/record_samples.py"))
        manifest[out] = {"label": "attack", "expect": [rule],
                         "lab_nets": LAB_NETS if rule == "RT102" else []}
    for name in benign.WORKLOADS:
        out = f"benign_{name}.jsonl"
        (samples / out).write_text(record([PY, str(HERE / "benign.py"), name],
                                          header=f"benign look-alike '{name}'; "
                                                 "recorded by scripts/record_samples.py"))
        # build_in_tmp IS the dropper pattern; it is a documented known FP.
        expect = ["RT101"] if name == "build_in_tmp" else []
        manifest[out] = {"label": "benign", "expect": expect, "lab_nets": [],
                         **({"known_fp": True} if expect else {})}
    # Hand-written trace from milestone 1, kept as a regression sample.
    manifest["benign_session.jsonl"] = {"label": "benign", "expect": [], "lab_nets": []}
    (samples / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"recorded {len(manifest)} traces into {samples}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
