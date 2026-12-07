"""Falco comparison: the model must match the scenarios, and scoring must be exact.

The Falco verdicts in results/falco_compare.csv are *predictions* from a model
of upstream rule conditions; these tests pin (a) that each footprint really
describes what the recorded trace contains, (b) the clauses that decide each
verdict, and (c) the live-run scorer on a small hand-written log (synthetic,
in Falco's JSON output format - not a real Falco capture).
"""

import csv
import json
import posixpath
import sys
from pathlib import Path

import pytest

from rtagent.events import EventKind, load_file

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import falco_compare as fc  # noqa: E402
from scenarios import SCENARIOS  # noqa: E402

FP = {f.scenario: f for f in fc.SCENARIO_FOOTPRINTS + fc.VARIANT_FOOTPRINTS}


def _events(name):
    with open(ROOT / "samples" / f"attack_{name}.jsonl", encoding="utf-8") as fp:
        return load_file(fp)


def test_footprints_cover_every_scenario_with_its_rule():
    assert [f.scenario for f in fc.SCENARIO_FOOTPRINTS] == list(SCENARIOS)
    for f in fc.SCENARIO_FOOTPRINTS:
        assert SCENARIOS[f.scenario][0] == f.rtagent_rule


@pytest.mark.parametrize("name", ["shadow", "sa_token", "ssh_key"])
def test_credential_footprints_match_recorded_traces(name):
    # The recording shows the open attempt on that exact path, as a non-root uid.
    evs = [e for e in _events(name) if e.kind == EventKind.OPEN and e.path == FP[name].open_path]
    assert evs and all(e.uid != 0 for e in evs)
    assert FP[name].open_ok is False


def test_exec_footprints_match_recorded_traces():
    drop = [e for e in _events("drop_exec") if e.kind == EventKind.EXEC]
    assert any(e.path.startswith("/tmp/") and posixpath.basename(e.path) == "stage2.sh"
               for e in drop)
    svc = _events("service_shell")
    exe = {e.pid: e.path for e in svc if e.kind == EventKind.EXEC}
    shells = [e for e in svc if e.kind == EventKind.EXEC and e.path.endswith("/sh")]
    assert any(posixpath.basename(exe.get(e.ppid, "")) == "gunicorn" for e in shells)


def test_replay_measures_rtagent_on_all_nine():
    rows = fc.build_rows()
    assert all(r["rtagent_detected"] == "yes" for r in rows)
    assert fc.summary(rows) == {"scenarios": 9, "rtagent": 9, "falco_host_stable": 1,
                                "falco_host_all": 2, "falco_container_stable": 3,
                                "falco_container_all": 4}


def test_committed_csv_is_reproducible(tmp_path):
    out = tmp_path / "x.csv"
    fc.write_csv(fc.build_rows(), out)
    assert out.read_text() == (ROOT / "results" / "falco_compare.csv").read_text()


@pytest.mark.parametrize("variant,base,rule,container", [
    # Each variant flips exactly one clause and turns a miss into a hit:
    ("v_shadow_read_succeeds", "shadow", "Read sensitive file untrusted", False),
    ("v_service_named_nginx", "service_shell", "Run shell untrusted", False),
    ("v_revshell_dup_to_stdio", "revshell_bash",
     "Redirect STDOUT/STDIN to Network Connection in Container", True),
])
def test_variants_isolate_the_deciding_clause(variant, base, rule, container):
    tiers = ("stable", "incubating")
    assert rule not in fc.predict_falco(FP[base], container, tiers)[0]
    assert rule in fc.predict_falco(FP[variant], container, tiers)[0]


def test_container_only_rules_never_fire_on_host():
    for f in fc.SCENARIO_FOOTPRINTS + fc.VARIANT_FOOTPRINTS:
        fired, _ = fc.predict_falco(f, False, ("stable", "incubating"))
        assert not any("container" in r.lower() for r in fired)


def test_incubating_rules_need_opt_in():
    assert "Non sudo setuid" not in fc.predict_falco(FP["setuid"], False)[0]
    assert "Non sudo setuid" in fc.predict_falco(FP["setuid"], False,
                                                 ("stable", "incubating"))[0]


def test_parse_falco_time_keeps_nanoseconds():
    assert fc.parse_falco_time("1970-01-01T00:00:01.000000123Z") == 1_000_000_123
    assert fc.parse_falco_time("2026-12-06T00:00:00.5Z") % 10**9 == 500_000_000


def _falco(rule, pid=7):
    return json.dumps({"output": "x", "priority": "Warning", "rule": rule,
                       "time": "2026-12-06T00:00:00.000000001Z",
                       "output_fields": {"proc.pid": pid}, "tags": []})


def test_parse_alert_line_ignores_banners_and_other_tools():
    assert fc.parse_alert_line("falco", 1, "Falco version: 0.39.0") is None
    assert fc.parse_alert_line("falco", 1, '{"rule_id": "RT001"}') is None
    r = fc.parse_alert_line("falco", 5, _falco("PTRACE attached to process", 42))
    assert (r.rule, r.pid, r.recv_ns) == ("PTRACE attached to process", 42, 5)
    a = fc.parse_alert_line("rtagent", 9, json.dumps({"rule_id": "RT004", "pid": 3}))
    assert (a.tool, a.rule, a.pid) == ("rtagent", "RT004", 3)


def test_score_windows_and_latency():
    ms = 1_000_000
    windows = [{"scenario": "ptrace", "rtagent_rule": "RT004", "start_ns": 0, "end_ns": 1000 * ms},
               {"scenario": "shadow", "rtagent_rule": "RT001",
                "start_ns": 1000 * ms, "end_ns": 2000 * ms}]
    got = [fc.parse_alert_line("rtagent", 12 * ms, json.dumps({"rule_id": "RT004"})),
           fc.parse_alert_line("falco", 30 * ms, _falco("PTRACE attached to process")),
           fc.parse_alert_line("falco", 40 * ms, _falco("Some unrelated noise")),
           fc.parse_alert_line("rtagent", 1005 * ms, json.dumps({"rule_id": "RT001"})),
           # wrong rule in the window is not credited to rtagent
           fc.parse_alert_line("rtagent", 1006 * ms, json.dumps({"rule_id": "RT005"}))]
    rows = {(r["scenario"], r["tool"]): r for r in fc.score(windows, got)}
    assert rows["ptrace", "rtagent"]["time_to_alert_ms"] == 12.0
    assert rows["ptrace", "falco"]["time_to_alert_ms"] == 30.0
    assert rows["ptrace", "falco"]["other_alerts"] == "Some unrelated noise"
    assert rows["shadow", "rtagent"]["detected"] == "yes"
    assert rows["shadow", "rtagent"]["other_alerts"] == "RT005"
    assert rows["shadow", "falco"]["detected"] == "no"
    s = fc.latency_summary(list(rows.values()))
    assert s["rtagent"] == {"detected": 2, "median_ms": 8.5, "max_ms": 12.0}
    assert s["falco"]["detected"] == 1


def test_run_refuses_without_root(monkeypatch):
    # The live harness loads BPF and starts Falco; it must fail fast, not half-run.
    monkeypatch.setattr(fc.os, "geteuid", lambda: 1000)
    assert fc.main(["run"]) == 2
