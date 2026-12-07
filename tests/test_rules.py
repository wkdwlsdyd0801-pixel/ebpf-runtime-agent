"""Rule-engine tests: each rule fires on its attack pattern (true positive)
and stays quiet on the closest benign look-alike (false-positive guard)."""

import json
from pathlib import Path

import pytest

from rtagent.cli import main
from rtagent.events import load_file, parse_event
from rtagent.rules import RULES, Engine, detect, is_external, rules_table_markdown

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "benign_session.jsonl"
MS = 1_000_000


def ev(ts_ms, kind, pid, ppid=1, uid=1000, comm="x", **kw):
    return parse_event({"ts_ns": ts_ms * MS, "kind": kind, "pid": pid, "ppid": ppid,
                        "uid": uid, "comm": comm, **kw})


def exec_(ts, pid, path, ppid=1, uid=1000):
    return ev(ts, "exec", pid, ppid, uid, comm=path.rsplit("/", 1)[-1][:15], path=path)


def ids(events, **kw):
    return [a.rule_id for a in detect(events, **kw)[0]]


# --- single-event rules ------------------------------------------------------

def test_rt001_shadow_read_by_unknown_tool():
    assert ids([exec_(1, 50, "/usr/bin/cat"),
                ev(2, "open", 50, path="/etc/shadow", arg=0)]) == ["RT001"]


def test_rt001_allowlist_uses_exe_not_comm():
    # Benign: the real unix_chkpwd reads shadow during login.
    assert ids([exec_(1, 50, "/usr/sbin/unix_chkpwd"),
                ev(2, "open", 50, comm="unix_chkpwd", path="/etc/shadow")]) == []
    # Evasion attempt: /tmp/x renames itself to "unix_chkpwd" via prctl.
    assert ids([exec_(1, 51, "/tmp/x"),
                ev(2, "open", 51, comm="unix_chkpwd", path="/etc/shadow")]) == ["RT001"]


def test_rt001_unknown_process_fails_closed():
    # Started before the agent: no exec record, so no allowlist match.
    alerts, _ = detect([ev(1, "open", 77, comm="sshd", path="/etc/shadow")])
    assert [a.rule_id for a in alerts] == ["RT001"] and "unknown exe" in alerts[0].detail


def test_rt002_sa_token_and_rt003_ssh_key():
    out = ids([ev(1, "open", 60, path="/var/run/secrets/kubernetes.io/serviceaccount/token"),
               ev(2, "open", 60, path="/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"),
               ev(3, "open", 61, path="/root/.ssh/id_ed25519"),
               ev(4, "open", 62, path="/root/.ssh/id_ed25519.pub")])
    assert out == ["RT002", "RT003"]  # ca.crt and .pub are public material


@pytest.mark.parametrize("req,fires", [(16, True), (0x4206, True), (4, True),
                                       (0, False),   # PTRACE_TRACEME: normal under gdb
                                       (12, False)]) # GETREGS: read-only
def test_rt004_ptrace_requests(req, fires):
    out = ids([ev(1, "ptrace", 70, comm="inj", arg=req, target_pid=1234)])
    assert out == (["RT004"] if fires else [])


def test_rt004_attach_plus_pokes_is_one_alert():
    trace = [ev(1, "ptrace", 70, arg=16, target_pid=9)] + \
            [ev(2 + i, "ptrace", 70, arg=4, target_pid=9) for i in range(50)]
    assert ids(trace) == ["RT004"]


def test_rt005_setuid_zero():
    assert ids([exec_(1, 80, "/tmp/exploit"), ev(2, "setuid", 80, arg=0)]) == ["RT005"]
    assert ids([exec_(1, 81, "/usr/bin/sudo"), ev(2, "setuid", 81, arg=0)]) == []
    assert ids([ev(1, "setuid", 82, uid=0, arg=0)]) == []          # already root
    assert ids([ev(1, "setuid", 83, uid=1000, arg=1001)]) == []    # not to root


# --- correlated rules ----------------------------------------------------------

def test_rt101_download_then_exec():
    alerts, _ = detect([
        exec_(1, 90, "/usr/bin/curl"),
        ev(2, "connect", 90, family="inet", daddr="93.184.215.14", dport=80),
        ev(3, "open", 90, path="/tmp/.x", arg=0o101),            # O_WRONLY|O_CREAT
        exec_(10, 91, "/tmp/.x", ppid=90),
    ])
    assert [a.rule_id for a in alerts] == ["RT101"]
    assert "external download" in alerts[0].detail
    assert alerts[0].evidence_ts == (3 * MS, 10 * MS)


def test_rt101_respects_window_and_read_only_opens():
    late = [ev(1, "open", 90, path="/tmp/a", arg=0o101), exec_(400_000, 91, "/tmp/a")]
    assert ids(late, window_s=300) == []                         # 400 s > window
    ro = [ev(1, "open", 90, path="/tmp/b", arg=0), exec_(2, 91, "/tmp/b")]
    assert ids(ro) == []                                         # read is not a drop


def test_rt102_shell_connects_out():
    assert ids([exec_(1, 100, "/usr/bin/bash"),
                ev(2, "connect", 100, family="inet", daddr="185.199.108.153", dport=4444)]) \
        == ["RT102"]


def test_rt102_connect_then_exec_shell_same_pid():
    # nc -e /bin/sh: nc connects, then execve()s sh in the same pid.
    assert ids([exec_(1, 101, "/usr/bin/nc"),
                ev(2, "connect", 101, family="inet6", daddr="2606:4700::1", dport=443),
                exec_(3, 101, "/bin/sh")]) == ["RT102"]


def test_rt102_private_destinations_ignored():
    for addr in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "::1", "::ffff:10.0.0.1"):
        assert ids([exec_(1, 102, "/usr/bin/bash"),
                    ev(2, "connect", 102, family="inet6" if ":" in addr else "inet",
                       daddr=addr, dport=22)]) == [], addr


def test_rt103_web_server_spawns_shell():
    assert ids([exec_(1, 200, "/usr/sbin/nginx"),
                exec_(2, 201, "/bin/sh", ppid=200)]) == ["RT103"]
    # Benign: an interactive terminal spawning a shell.
    assert ids([exec_(1, 210, "/usr/bin/gnome-terminal"),
                exec_(2, 211, "/bin/bash", ppid=210)]) == []


def test_exit_clears_state_against_pid_reuse():
    # pid 300 connects out and exits; a *new* process reuses pid 300 as bash.
    trace = [exec_(1, 300, "/usr/bin/curl"),
             ev(2, "connect", 300, family="inet", daddr="93.184.215.14", dport=443),
             ev(3, "exit", 300),
             exec_(4, 300, "/usr/bin/bash")]
    assert ids(trace) == []


def test_state_is_bounded_and_evictions_counted():
    eng = Engine(max_procs=100, max_files=10)
    for i in range(1, 1001):
        list(eng.process(exec_(i, i + 10, "/usr/bin/true")))
        list(eng.process(ev(i, "open", i + 10, path=f"/tmp/f{i}", arg=0o101)))
    s = eng.stats
    assert s["procs_tracked"] <= 100 and s["files_tracked"] == 10
    assert s["procs_evicted"] >= 900 and s["files_evicted"] == 990


# --- whole-trace / CLI -----------------------------------------------------------

def test_benign_sample_trace_is_quiet():
    with open(SAMPLE, encoding="utf-8") as fp:
        alerts, stats = detect(load_file(fp))
    assert alerts == [] and stats["events"] == 7


def test_is_external():
    assert is_external("8.8.8.8") and not is_external("172.16.0.1")
    assert not is_external("not-an-ip")
    assert not is_external("203.0.113.7")  # TEST-NET documentation range is not routable


def test_rules_table_lists_every_rule():
    table = rules_table_markdown()
    assert all(r.rule_id in table and r.technique in table for r in RULES.values())


def test_cli_detect_json_and_fail_flag(tmp_path, capsys):
    trace = tmp_path / "t.jsonl"
    trace.write_text("\n".join(e.to_json() for e in [
        exec_(1, 50, "/usr/bin/cat"), ev(2, "open", 50, path="/etc/shadow")]) + "\n")
    assert main(["detect", "--json", str(trace)]) == 0
    alert = json.loads(capsys.readouterr().out.splitlines()[0])
    assert alert["technique"] == "T1003.008" and alert["severity"] == "high"
    assert main(["detect", "--fail-on-alert", str(trace)]) == 1
    assert main(["detect", "--min-severity", "critical", "--fail-on-alert", str(trace)]) == 0
    assert main(["detect", "--fail-on-alert", str(SAMPLE)]) == 0
