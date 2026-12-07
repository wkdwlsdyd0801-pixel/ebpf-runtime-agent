#!/usr/bin/env python3
"""rtagent vs Falco on the same 9 attack scenarios: coverage and time-to-alert.

    python3 scripts/falco_compare.py predict          # -> results/falco_compare.csv
    sudo python3 scripts/falco_compare.py run --user runner   # CI/VM: live measurement
    python3 scripts/falco_compare.py score DIR        # re-score a saved live run

Two complementary halves, kept apart on purpose so the README never mixes a
prediction with a measurement:

predict (no root, runs anywhere)
    * rtagent column: MEASURED by replaying the recorded traces in samples/.
    * Falco columns: PREDICTED by evaluating a small model of each relevant
      upstream rule condition (falcosecurity/rules: falco_rules.yaml = stable,
      falco-incubating_rules.yaml = incubating) against the scenario's syscall
      footprint, in two environments (bare host / inside a container).  Every
      verdict carries the condition clause that decided it, so a reader can
      check it against the YAML instead of trusting a table.

run (root + falco + built loader; CI or a throwaway VM)
    Starts the libbpf loader piped into `rtagent detect` and Falco side by
    side, runs each scenario as an unprivileged user, and timestamps every
    alert line *when the harness receives it*.  Time-to-alert is measured from
    the scenario's own "start" line on the same CLOCK_REALTIME, so the two
    tools are compared on one clock without converting BPF ktime or trusting
    either tool's internal timestamps.  Raw logs are saved and `score`d.

Safety: `run` only executes scripts/scenarios.py (local-only simulations that
refuse root) and never touches a remote host.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import shutil
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from rtagent.events import load_file  # noqa: E402
from rtagent.rules import RULES, Engine  # noqa: E402

SAMPLES = ROOT / "samples"
RESULTS = ROOT / "results"

# --------------------------------------------------------------------------
# 1. Scenario footprints: what each simulation does at the syscall level.
#    Only facts that Falco's conditions test are recorded here; they come
#    from scripts/scenarios.py and are cross-checked against samples/ by tests.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Footprint:
    scenario: str
    rtagent_rule: str
    # open attempt: path and whether the kernel let it succeed (fd >= 0).
    open_path: str = ""
    open_ok: bool = False
    ptrace_request: str = ""
    setuid_to: int | None = None
    uid: int = 65534                  # scenarios run as an unprivileged user
    exec_path: str = ""               # binary exec'd as part of the attack
    exec_name: str = ""               # its proc.name (comm)
    ancestors: tuple[str, ...] = ()   # proc.aname[1..] of that exec
    exec_written_in_session: bool = False   # file created by the attack itself
    dup_newfd: int | None = None      # dup2(socket, newfd)
    connect_dst: str = ""


SCENARIO_FOOTPRINTS: tuple[Footprint, ...] = (
    # Credential reads run as non-root, so the kernel refuses them: the
    # *attempt* is the only evidence, which is the point of the comparison.
    Footprint("shadow", "RT001", open_path="/etc/shadow", open_ok=False),
    Footprint("sa_token", "RT002", open_ok=False,
              open_path="/var/run/secrets/kubernetes.io/serviceaccount/token"),
    Footprint("ssh_key", "RT003", open_path="/root/.ssh/id_rsa", open_ok=False),
    Footprint("ptrace", "RT004", ptrace_request="PTRACE_ATTACH"),
    Footprint("setuid", "RT005", setuid_to=0),
    Footprint("drop_exec", "RT101", exec_path="/tmp/rtagent-lab-x/stage2.sh",
              exec_name="stage2.sh", ancestors=("python3",),
              exec_written_in_session=True),
    # bash /dev/tcp: `exec 3<>` dup2()s the socket to fd 3, not to stdio.
    Footprint("revshell_bash", "RT102", exec_name="bash", ancestors=("python3",),
              dup_newfd=3, connect_dst="127.0.0.1"),
    # nc -e / python one-liner form: socket dup2()d onto stdout, then exec sh.
    Footprint("revshell_exec", "RT102", exec_path="/bin/sh", exec_name="sh",
              ancestors=("python3",), dup_newfd=1, connect_dst="127.0.0.1"),
    # Fake service: a script named `gunicorn` that spawns /bin/sh.
    Footprint("service_shell", "RT103", exec_path="/bin/sh", exec_name="sh",
              ancestors=("gunicorn", "python3")),
)

# Variants that are NOT run (scenarios refuse root / ship one service name)
# but isolate *which* condition clause decides a Falco miss above.
VARIANT_FOOTPRINTS: tuple[Footprint, ...] = (
    Footprint("v_shadow_read_succeeds", "RT001", open_path="/etc/shadow", open_ok=True,
              uid=0),
    Footprint("v_service_named_nginx", "RT103", exec_path="/bin/sh", exec_name="sh",
              ancestors=("nginx", "python3")),
    Footprint("v_revshell_dup_to_stdio", "RT102", exec_name="bash", ancestors=("python3",),
              dup_newfd=0, connect_dst="127.0.0.1"),
)

# --------------------------------------------------------------------------
# 2. Model of the upstream Falco rules relevant to these techniques.
#    Each function returns (fired, clause). Lists are copied from the YAML;
#    only the clauses these footprints can reach are modelled.
# --------------------------------------------------------------------------

SENSITIVE_FILE_NAMES = ("/etc/shadow", "/etc/sudoers", "/etc/pam.conf",
                        "/etc/security/pwquality.conf")
SHELL_BINARIES = ("ash", "bash", "csh", "ksh", "sh", "tcsh", "zsh", "dash")
HTTP_SERVER_BINARIES = ("nginx", "httpd", "httpd-foregroun", "lighttpd", "apache", "apache2")
# protected_shell_spawning_binaries = http/db/nosql/mail servers + these literals.
# DB/NoSQL/mail lists are abbreviated to the names that matter for the scenarios.
PROTECTED_SHELL_SPAWNERS = HTTP_SERVER_BINARIES + (
    "fluentd", "flanneld", "splunkd", "consul", "smbd", "runsv", "PM2",
    "mysqld", "postgres", "mongod", "redis-server")
PTRACE_ATTACH_OR_INJECTION = ("PTRACE_POKETEXT", "PTRACE_POKEDATA", "PTRACE_ATTACH",
                              "PTRACE_SEIZE", "PTRACE_SETREGS")


@dataclass(frozen=True)
class FalcoRule:
    name: str
    tier: str          # stable (loaded by default) / incubating (opt-in)
    priority: str
    mitre: str
    fn: object         # (Footprint, in_container: bool) -> (bool, str)


def _read_sensitive_untrusted(f: Footprint, container: bool):
    if f.open_path not in SENSITIVE_FILE_NAMES:
        return False, "path not in sensitive_file_names"
    # open_read requires fd.num>=0: Falco evaluates the *exit* of open, so a
    # refused attempt never matches. Ours hooks sys_enter and sees attempts.
    if not f.open_ok:
        return False, "open_read needs fd.num>=0; the attempt failed (EACCES)"
    return True, "open_read and sensitive_files"


def _read_ssh_information(f: Footprint, container: bool):
    if not (f.open_path.startswith("/root/.ssh") or
            ("/.ssh/" in f.open_path and f.open_path.startswith("/home/"))):
        return False, "path not under an .ssh directory"
    if not f.open_ok:
        return False, "open_read needs fd.num>=0; the attempt failed (EACCES)"
    return True, "open_read and fd.name startswith /root/.ssh"


def _ptrace_attached(f: Footprint, container: bool):
    if f.ptrace_request in PTRACE_ATTACH_OR_INJECTION:
        return True, f"ptrace_attach_or_injection ({f.ptrace_request})"
    return False, "no ptrace attach/injection request"


def _non_sudo_setuid(f: Footprint, container: bool):
    if f.setuid_to is None:
        return False, "no setuid call"
    if f.uid == 0 or f.setuid_to == f.uid:
        return False, "root or somebody_becoming_themselves"
    # In a container the rule also needs known_user_in_container (user name
    # resolvable); the lab's `nobody` user resolves in common base images.
    return True, "evt.type=setuid by non-root, proc.name not in known_setuid_binaries"


def _drop_and_execute(f: Footprint, container: bool):
    if not f.exec_written_in_session:
        return False, "exec of a pre-existing binary"
    if not container:
        return False, "requires container and proc.is_exe_upper_layer (host: no overlayfs)"
    return True, "container and proc.is_exe_upper_layer=true (/tmp on the overlay upper dir)"


def _exec_from_dev_shm(f: Footprint, container: bool):
    if f.exec_path.startswith("/dev/shm/"):
        return True, "proc.exe startswith /dev/shm/"
    return False, "binary is not under /dev/shm (scenario uses /tmp)"


def _redirect_stdio_to_network(f: Footprint, container: bool):
    if f.dup_newfd is None:
        return False, "no dup of a socket"
    if f.dup_newfd not in (0, 1, 2):
        return False, f"evt.rawres in (0,1,2) fails: socket dup'd to fd {f.dup_newfd}"
    if not container:
        return False, "requires container"
    return True, f"dup of ipv4 socket onto fd {f.dup_newfd} in a container"


def _run_shell_untrusted(f: Footprint, container: bool):
    if f.exec_name not in SHELL_BINARIES or not f.ancestors:
        return False, "no shell spawned under a parent"
    hit = [a for a in f.ancestors if a in PROTECTED_SHELL_SPAWNERS]
    if hit:
        return True, f"proc.aname={hit[0]} in protected_shell_spawning_binaries"
    return False, (f"ancestors {'/'.join(f.ancestors)} not in "
                   "protected_shell_spawning_binaries")


FALCO_RULES: tuple[FalcoRule, ...] = (
    FalcoRule("Read sensitive file untrusted", "stable", "WARNING", "T1555",
              _read_sensitive_untrusted),
    FalcoRule("PTRACE attached to process", "stable", "WARNING", "T1055.008",
              _ptrace_attached),
    FalcoRule("Drop and execute new binary in container", "stable", "CRITICAL", "TA0003",
              _drop_and_execute),
    FalcoRule("Execution from /dev/shm", "stable", "WARNING", "T1059.004",
              _exec_from_dev_shm),
    FalcoRule("Redirect STDOUT/STDIN to Network Connection in Container", "stable",
              "NOTICE", "T1059", _redirect_stdio_to_network),
    FalcoRule("Run shell untrusted", "stable", "NOTICE", "T1059.004", _run_shell_untrusted),
    FalcoRule("Read ssh information", "incubating", "ERROR", "T1005",
              _read_ssh_information),
    FalcoRule("Non sudo setuid", "incubating", "NOTICE", "T1548.001", _non_sudo_setuid),
)

# Which Falco rules are the natural counterpart of each rtagent rule. A
# technique with no counterpart in either ruleset is listed as "-".
COUNTERPART = {
    "RT001": ("Read sensitive file untrusted",),
    "RT002": (),     # no upstream rule reads /var/run/secrets (only API-server connects)
    "RT003": ("Read ssh information",),
    "RT004": ("PTRACE attached to process",),
    "RT005": ("Non sudo setuid",),
    "RT101": ("Drop and execute new binary in container", "Execution from /dev/shm"),
    "RT102": ("Redirect STDOUT/STDIN to Network Connection in Container",),
    "RT103": ("Run shell untrusted",),
}


def predict_falco(f: Footprint, container: bool, tiers=("stable",)):
    """Return (fired_rule_names, reasons) for every modelled rule in `tiers`."""
    fired, reasons = [], []
    for r in FALCO_RULES:
        if r.tier not in tiers:
            continue
        ok, why = r.fn(f, container)
        if ok:
            fired.append(r.name)
        if ok or r.name in COUNTERPART.get(f.rtagent_rule, ()):
            reasons.append(f"{r.name}: {why}")
    return fired, reasons


def rtagent_replay(scenario: str) -> list[str]:
    """MEASURED: rule IDs rtagent raises on the recorded trace of `scenario`."""
    manifest = json.loads((SAMPLES / "manifest.json").read_text())
    name = f"attack_{scenario}.jsonl"
    with open(SAMPLES / name, encoding="utf-8") as fp:
        events = load_file(fp)
    eng = Engine(lab_nets=tuple(manifest[name]["lab_nets"]))
    return sorted({a.rule_id for a in eng.run(events)})


def build_rows(footprints=SCENARIO_FOOTPRINTS, measure_rtagent=True) -> list[dict]:
    rows = []
    for f in footprints:
        env = {}
        for label, cont, tiers in (("host_stable", False, ("stable",)),
                                   ("host_all", False, ("stable", "incubating")),
                                   ("container_stable", True, ("stable",)),
                                   ("container_all", True, ("stable", "incubating"))):
            fired, reasons = predict_falco(f, cont, tiers)
            env[label] = fired
            env[label + "_why"] = reasons
        if measure_rtagent:
            got = rtagent_replay(f.scenario)
            rt = "yes" if f.rtagent_rule in got else "no"
        else:
            rt = "n/a (not run)"
        rows.append({
            "scenario": f.scenario,
            "rtagent_rule": f.rtagent_rule,
            "technique": RULES[f.rtagent_rule].technique,
            "rtagent_detected": rt,
            "falco_counterpart": "; ".join(COUNTERPART[f.rtagent_rule]) or "-",
            "falco_host_stable": "; ".join(env["host_stable"]) or "-",
            "falco_host_all": "; ".join(env["host_all"]) or "-",
            "falco_container_stable": "; ".join(env["container_stable"]) or "-",
            "falco_container_all": "; ".join(env["container_all"]) or "-",
            # The deciding clauses for the host+incubating case, then any
            # container-only difference, so each "-" is explained in the CSV.
            "why": " | ".join(dict.fromkeys(env["host_all_why"] + env["container_all_why"]))
                   or "no stable or incubating rule matches this file path",
        })
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fp:
        w = csv.DictWriter(fp, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def summary(rows: list[dict]) -> dict:
    n = len(rows)
    return {"scenarios": n,
            "rtagent": sum(r["rtagent_detected"] == "yes" for r in rows),
            **{k: sum(r[k] != "-" for r in rows) for k in
               ("falco_host_stable", "falco_host_all",
                "falco_container_stable", "falco_container_all")}}


# --------------------------------------------------------------------------
# 3. Live run (CI / VM, root): both tools at once, one clock.
# --------------------------------------------------------------------------


def parse_falco_time(s: str) -> int:
    """Falco's JSON `time` ("2026-12-06T01:02:03.123456789Z") -> epoch ns.

    datetime keeps only microseconds, so the fraction is parsed by hand.
    """
    base, _, frac = s.rstrip("Z").partition(".")
    sec = dt.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return int(sec.timestamp()) * 1_000_000_000 + int((frac + "000000000")[:9])


@dataclass
class Received:
    """One alert line plus the harness's CLOCK_REALTIME at receipt."""
    tool: str          # "rtagent" or "falco"
    recv_ns: int
    rule: str
    pid: int = 0
    raw: dict = field(default_factory=dict)


def parse_alert_line(tool: str, recv_ns: int, line: str) -> Received | None:
    """Normalize one JSON alert line from either tool; None for non-alerts."""
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None            # Falco prints a few plain-text start-up lines
    if not isinstance(obj, dict):
        return None
    if tool == "rtagent" and "rule_id" in obj:
        return Received(tool, recv_ns, obj["rule_id"], int(obj.get("pid", 0)), obj)
    if tool == "falco" and "rule" in obj:
        of = obj.get("output_fields") or {}
        return Received(tool, recv_ns, obj["rule"], int(of.get("proc.pid") or 0), obj)
    return None


def score(windows: list[dict], received: list[Received]) -> list[dict]:
    """Attribute alerts to scenario windows and compute time-to-alert.

    A window is [start_ns, end_ns) for one scenario. An rtagent alert counts
    only if it is the scenario's expected rule; a Falco alert counts if it is
    any of the modelled counterpart rules (other Falco rules in the window,
    e.g. background noise on the runner, are listed but not credited).
    """
    out = []
    for w in windows:
        expect = w["rtagent_rule"]
        in_win = [r for r in received if w["start_ns"] <= r.recv_ns < w["end_ns"]]
        for tool, ok_rules in (("rtagent", {expect}),
                               ("falco", {r.name for r in FALCO_RULES})):
            mine = sorted((r for r in in_win if r.tool == tool), key=lambda r: r.recv_ns)
            hits = [r for r in mine if r.rule in ok_rules]
            out.append({
                "scenario": w["scenario"], "tool": tool,
                "detected": "yes" if hits else "no",
                "rules": "; ".join(dict.fromkeys(r.rule for r in hits)) or "-",
                "other_alerts": "; ".join(dict.fromkeys(
                    r.rule for r in mine if r.rule not in ok_rules)) or "-",
                "time_to_alert_ms": (round((hits[0].recv_ns - w["start_ns"]) / 1e6, 2)
                                     if hits else ""),
            })
    return out


def latency_summary(scored: list[dict]) -> dict:
    res = {}
    for tool in ("rtagent", "falco"):
        v = [r["time_to_alert_ms"] for r in scored
             if r["tool"] == tool and r["time_to_alert_ms"] != ""]
        res[tool] = {"detected": len(v),
                     "median_ms": round(statistics.median(v), 2) if v else None,
                     "max_ms": max(v) if v else None}
    return res


def _pump(proc: subprocess.Popen, tool: str, sink: list, raw_fp) -> None:
    # Timestamp at receipt, before parsing, so parsing cost is not hidden.
    for line in proc.stdout:
        now = time.time_ns()
        raw_fp.write(json.dumps({"recv_ns": now, "tool": tool, "line": line.rstrip("\n")}) + "\n")
        r = parse_alert_line(tool, now, line)
        if r:
            sink.append(r)


def cmd_run(args) -> int:
    if os.geteuid() != 0:
        print("run needs root (loader + Falco); scenarios still run as --user", file=sys.stderr)
        return 2
    falco = shutil.which(args.falco)
    loader = ROOT / "build" / "rtagent_loader"
    if not falco or not loader.exists():
        print(f"need `{args.falco}` on PATH and {loader} (make -f build.mk)", file=sys.stderr)
        return 2
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    received: list[Received] = []
    raw = open(out / "raw_alerts.jsonl", "w", encoding="utf-8")

    # rtagent: loader -> detector, exactly the documented live pipeline.
    ld = subprocess.Popen([str(loader)], stdout=subprocess.PIPE)
    rt = subprocess.Popen([sys.executable, "-m", "rtagent", "detect", "--json", "--lenient",
                           "--lab-net", "127.0.0.1/32", "-"], cwd=ROOT, stdin=ld.stdout,
                          stdout=subprocess.PIPE, text=True)
    ld.stdout.close()
    # Falco: JSON to stdout, unbuffered so receipt time is emission time.
    fa = subprocess.Popen([falco, "-U", "-o", "json_output=true", *args.falco_arg],
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    threads = [threading.Thread(target=_pump, args=(p, t, received, raw), daemon=True)
               for p, t in ((rt, "rtagent"), (fa, "falco"))]
    for t in threads:
        t.start()
    time.sleep(args.warmup)            # both sensors attached before the first attack

    sys.path.insert(0, str(ROOT / "scripts"))
    from scenarios import SCENARIOS    # noqa: E402  same list the samples use
    windows = []
    try:
        for name, (rule, _fn) in SCENARIOS.items():
            # runuser drops to the unprivileged user; scenarios.py refuses root.
            p = subprocess.Popen(["runuser", "-u", args.user, "--", sys.executable,
                                  str(ROOT / "scripts" / "scenarios.py"), "--gap", "0", name],
                                 stdout=subprocess.PIPE, text=True)
            first = p.stdout.readline()   # "[name] start ..." : t0 on the shared clock
            start = time.time_ns()
            p.communicate(timeout=60)
            time.sleep(args.settle)       # let slow alert paths land in this window
            windows.append({"scenario": name, "rtagent_rule": rule, "start_ns": start,
                            "end_ns": time.time_ns(), "first_line": first.strip()})
    finally:
        for p in (fa, rt, ld):
            p.terminate()
        for t in threads:
            t.join(5)
        raw.close()
    (out / "windows.json").write_text(json.dumps(windows, indent=1))
    return _score_dir(out)


def _score_dir(d: Path) -> int:
    windows = json.loads((d / "windows.json").read_text())
    received = []
    with open(d / "raw_alerts.jsonl", encoding="utf-8") as fp:
        for line in fp:
            o = json.loads(line)
            r = parse_alert_line(o["tool"], o["recv_ns"], o["line"])
            if r:
                received.append(r)
    scored = score(windows, received)
    write_csv(scored, d / "falco_measured.csv")
    print(json.dumps(latency_summary(scored), indent=1))
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    pp = sub.add_parser("predict", help="rtagent replay + modelled Falco verdicts")
    pp.add_argument("--out", default=str(RESULTS / "falco_compare.csv"))
    pp.add_argument("--variants", action="store_true", help="also print the variant rows")
    rp = sub.add_parser("run", help="live: loader+rtagent and Falco side by side (root)")
    rp.add_argument("--user", default=os.environ.get("SUDO_USER") or "nobody",
                    help="unprivileged user that runs the scenarios")
    rp.add_argument("--falco", default="falco")
    rp.add_argument("--falco-arg", action="append", default=[],
                    help="extra falco args, e.g. -o engine.kind=modern_ebpf or "
                         "-r /etc/falco/falco-incubating_rules.yaml (repeatable)")
    rp.add_argument("--warmup", type=float, default=10.0)
    rp.add_argument("--settle", type=float, default=3.0)
    rp.add_argument("--out", default=str(ROOT / "build" / "falco_run"))
    sp = sub.add_parser("score", help="re-score a saved run directory")
    sp.add_argument("dir")
    args = p.parse_args(argv)

    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "score":
        return _score_dir(Path(args.dir))
    rows = build_rows()
    write_csv(rows, Path(args.out))
    print(json.dumps(summary(rows)))
    if args.variants:
        for r in build_rows(VARIANT_FOOTPRINTS, measure_rtagent=False):
            print(r["scenario"], "| host_all:", r["falco_host_all"],
                  "| container_all:", r["falco_container_all"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
