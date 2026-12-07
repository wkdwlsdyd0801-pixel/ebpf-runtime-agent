"""Detection matrix on recorded traces + the tooling that records them.

samples/manifest.json is the ground truth: every attack trace must raise
exactly its rule, every benign look-alike must raise nothing (or exactly its
documented known false positive). A rule change that adds noise or loses a
detection fails here, not in production.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from rtagent.cli import main as cli_main
from rtagent.events import load_file
from rtagent.rules import detect, is_external

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
MANIFEST = json.loads((SAMPLES / "manifest.json").read_text())
sys.path.insert(0, str(ROOT / "scripts"))

import scenarios  # noqa: E402
from strace2jsonl import convert, kernel_filter_open  # noqa: E402


def run_trace(name: str, lab_nets=()):
    with open(SAMPLES / name, encoding="utf-8") as fp:
        return detect(load_file(fp), lab_nets=tuple(lab_nets))


@pytest.mark.parametrize("name", sorted(MANIFEST))
def test_detection_matrix(name):
    spec = MANIFEST[name]
    alerts, _ = run_trace(name, spec["lab_nets"])
    assert sorted({a.rule_id for a in alerts}) == sorted(spec["expect"])
    assert len(alerts) == len(spec["expect"])        # one incident -> one alert


def test_manifest_covers_every_sample_and_every_rule():
    files = {p.name for p in SAMPLES.glob("*.jsonl")}
    assert files == set(MANIFEST)
    attacked = {r for s in MANIFEST.values() if s["label"] == "attack" for r in s["expect"]}
    assert attacked == {"RT001", "RT002", "RT003", "RT004", "RT005", "RT101", "RT102", "RT103"}
    # Known false positives must be explicitly marked, never silently expected.
    for s in MANIFEST.values():
        if s["label"] == "benign" and s["expect"]:
            assert s.get("known_fp") is True


def test_reverse_shell_needs_lab_net_opt_in():
    # The scenario only reaches our own 127.0.0.1 listener; by default loopback
    # is not "outbound", so it must stay quiet unless the lab net is opted in.
    assert run_trace("attack_revshell_bash.jsonl")[0] == []
    assert is_external("127.0.0.1") is False
    import ipaddress
    assert is_external("127.0.0.1", (ipaddress.ip_network("127.0.0.1/32"),)) is True


def test_cli_lab_net_flag(capsys):
    trace = str(SAMPLES / "attack_revshell_exec.jsonl")
    assert cli_main(["detect", "--fail-on-alert", trace]) == 0
    assert cli_main(["detect", "--fail-on-alert", "--lab-net", "127.0.0.1/32", trace]) == 1
    assert "RT102" in capsys.readouterr().out


# --- strace converter ------------------------------------------------------------

STRACE_LOG = """\
100 10.000000 execve("/usr/bin/python3", ["python3"], 0x0 /* 3 vars */) = 0
100 10.000100 openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
100 10.000200 openat(AT_FDCWD, "/etc/shadow", O_RDONLY|O_CLOEXEC) = -1 EACCES (Permission denied)
100 10.000300 clone3({flags=CLONE_VM|CLONE_THREAD, child_tid=0x1} => {parent_tid=[101]}, 88) = 101
101 10.000400 connect(5, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("8.8.8.8")}, 16) = 0
101 10.000450 +++ exited with 0 +++
100 10.000500 vfork( <unfinished ...>
102 10.000600 execve("/nope/sh", ["sh"], 0x0 /* 3 vars */) = -1 ENOENT (No such file or directory)
102 10.000700 execve("/bin/sh", ["sh"], 0x0 /* 3 vars */ <unfinished ...>
100 10.000800 <... vfork resumed>) = 102
102 10.000900 <... execve resumed>) = 0
102 10.001000 openat(AT_FDCWD, "/tmp/x", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3
102 10.001100 setuid(0) = -1 EPERM (Operation not permitted)
100 10.001200 ptrace(PTRACE_ATTACH, 102) = -1 EPERM (Operation not permitted)
102 10.001300 +++ exited with 0 +++
"""


def test_strace_converter_matches_bpf_semantics():
    evs = convert(STRACE_LOG.splitlines(), uid=1000)
    kinds = [(e["kind"], e["pid"]) for e in evs]
    assert kinds == [("exec", 100), ("open", 100), ("connect", 100),   # thread folded to tgid
                     ("exec", 102), ("open", 102), ("setuid", 102),
                     ("ptrace", 100), ("exit", 102)]                     # thread exit dropped
    assert evs[0]["ts_ns"] == 1_000_000_000                               # re-based
    sh = evs[3]
    assert sh["path"] == "/bin/sh" and sh["ppid"] == 100 and sh["comm"] == "sh"
    assert evs[4]["arg"] & 0o100 and evs[6]["target_pid"] == 102 and evs[6]["arg"] == 16
    assert evs[2]["daddr"] == "8.8.8.8" and evs[2]["dport"] == 4444


def test_kernel_filter_mirror():
    assert kernel_filter_open("/etc/shadow", 0)
    assert kernel_filter_open("/tmp/a", 0o101) and not kernel_filter_open("/tmp/a", 0)
    assert not kernel_filter_open("/usr/lib/libc.so.6", 0)


# --- scenario script safety ------------------------------------------------------

def test_scenarios_list_and_rule_coverage(capsys):
    assert scenarios.main(["--list"]) == 0
    assert {r for r, _ in scenarios.SCENARIOS.values()} == {
        "RT001", "RT002", "RT003", "RT004", "RT005", "RT101", "RT102", "RT103"}


def test_scenarios_refuse_root(monkeypatch, capsys):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert scenarios.main(["shadow"]) == 2
    assert "refusing to run as root" in capsys.readouterr().err


def test_scenarios_reject_unknown(monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert scenarios.main(["rm_rf"]) == 2


@pytest.mark.skipif(os.geteuid() == 0 or not shutil.which("strace"),
                    reason="live recording needs strace and a non-root user")
def test_live_record_shadow_scenario(tmp_path):
    out = tmp_path / "live.jsonl"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "strace2jsonl.py"), "record",
                    "-o", str(out), "--", "/usr/bin/python3",
                    str(ROOT / "scripts" / "scenarios.py"), "--gap", "0", "shadow"],
                   check=True, capture_output=True)
    with open(out, encoding="utf-8") as fp:
        alerts, _ = detect(load_file(fp))
    assert [a.rule_id for a in alerts] == ["RT001"]
