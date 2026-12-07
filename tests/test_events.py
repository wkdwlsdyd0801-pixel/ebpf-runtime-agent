"""Schema tests: the detector must accept loader output and reject forged input."""

import json
from pathlib import Path

import pytest

from rtagent.cli import main
from rtagent.events import EventKind, SchemaError, load_file, parse_event, read_jsonl

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "benign_session.jsonl"
BASE = {"ts_ns": 1, "kind": "exec", "pid": 10, "ppid": 1, "uid": 0,
        "comm": "sh", "path": "/bin/sh"}


def test_sample_trace_parses_and_is_sorted():
    with open(SAMPLE, encoding="utf-8") as fp:
        events = load_file(fp)
    assert len(events) == 7
    assert [e.ts_ns for e in events] == sorted(e.ts_ns for e in events)
    assert events[5].kind is EventKind.CONNECT and events[5].dport == 443


def test_numeric_kind_from_c_loader():
    ev = parse_event({**BASE, "kind": 5, "arg": 16})  # 5 = RT_PTRACE, 16 = PTRACE_ATTACH
    assert ev.kind is EventKind.PTRACE and ev.arg == 16


def test_roundtrip_json():
    ev = parse_event(BASE)
    assert parse_event(json.loads(ev.to_json())) == ev


@pytest.mark.parametrize("patch", [
    {"kind": "teleport"},                 # unknown kind
    {"pid": True},                        # bool masquerading as int
    {"pid": 0},                           # pid 0 is the idle task, never a user process
    {"comm": "x" * 16},                   # longer than TASK_COMM_LEN-1
    {"path": "/tmp/a\x00/bin/ls"},        # NUL could hide the real suffix from rules
    {"kind": "connect", "family": "inet", "daddr": "not-an-ip"},
    {"dport": 70000},
])
def test_forged_events_rejected(patch):
    with pytest.raises(SchemaError):
        parse_event({**BASE, **patch})


def test_lenient_mode_skips_bad_lines():
    lines = [json.dumps(BASE), "{broken", json.dumps({**BASE, "ts_ns": 2})]
    assert len(list(read_jsonl(lines, strict=False))) == 2
    with pytest.raises(SchemaError, match="line 2"):
        list(read_jsonl(lines, strict=True))


def test_unknown_keys_kept_as_extra():
    ev = parse_event({**BASE, "cgroup": "docker-abc"})
    assert ev.extra == {"cgroup": "docker-abc"}


def test_cli_stats(capsys):
    assert main(["stats", str(SAMPLE)]) == 0
    out = capsys.readouterr().out
    assert "events=7" in out and "connect  1" in out
