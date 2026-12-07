"""Detection engine: single-event rules plus process-tree / sequence correlation.

Every rule maps to a MITRE ATT&CK technique so an alert says *what* the
attacker is doing, not just *which syscall* fired.  The engine is a pure,
deterministic state machine over time-ordered Events (see events.load_file):
the same trace always yields the same alerts, which is what makes the
detection matrix in the README reproducible and unit-testable without root.

Design rules that matter for a security tool:
  * Allowlists use the *executable path* recorded at exec time, never `comm`.
    `comm` is set by prctl(PR_SET_NAME) and costs the attacker nothing to
    forge; placing a binary under /usr/bin requires root, which is out of
    scope in the threat model.
  * Every piece of per-process / per-file state is bounded (LRU) and expires,
    so an attacker who floods exec/open events cannot exhaust agent memory or
    push the evidence of a real attack out of a window silently: evictions are
    counted and reported in `Engine.stats`.
  * Processes that started before the agent are "unknown"; rules that need the
    parent's identity treat unknown as "not allowlisted" (fail closed).
"""

from __future__ import annotations

import ipaddress
import posixpath
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from .events import Event, EventKind

NS = 1_000_000_000

# --- vocabulary ------------------------------------------------------------

SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "busybox", "fish"})
# Network-facing daemons that should never need an interactive shell child.
SERVICES = frozenset({"nginx", "apache2", "httpd", "php-fpm", "php-fpm8.2",
                      "lighttpd", "caddy", "tomcat", "java", "node", "gunicorn",
                      "uwsgi", "postgres", "mysqld", "redis-server"})
# Programs that legitimately read shadow / change uid (absolute paths only).
CRED_READERS = frozenset({"/usr/sbin/unix_chkpwd", "/usr/bin/passwd", "/usr/sbin/chpasswd",
                          "/usr/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/sbin/sshd",
                          "/usr/bin/login", "/bin/login", "/usr/sbin/useradd",
                          "/usr/sbin/usermod", "/usr/bin/chage", "/usr/sbin/cron"})
SETUID_OK = frozenset({"/usr/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/bin/passwd",
                       "/usr/bin/newgrp", "/usr/bin/pkexec", "/usr/sbin/sshd",
                       "/usr/bin/login", "/bin/login", "/usr/sbin/cron"})

SHADOW_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers")
SA_TOKEN_PREFIXES = ("/var/run/secrets/kubernetes.io/", "/run/secrets/kubernetes.io/")
SSH_KEY_PREFIXES = ("/root/.ssh/id_",)
STAGING_DIRS = ("/tmp/", "/dev/shm/")

O_ACCMODE, O_WRONLY, O_RDWR, O_CREAT = 0o3, 0o1, 0o2, 0o100

PTRACE_POKETEXT, PTRACE_POKEDATA, PTRACE_POKEUSER = 4, 5, 6
PTRACE_SETREGS, PTRACE_ATTACH, PTRACE_SEIZE = 13, 16, 0x4206
PTRACE_INJECT = {PTRACE_POKETEXT, PTRACE_POKEDATA, PTRACE_POKEUSER, PTRACE_SETREGS}

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass(frozen=True)
class Rule:
    """Static rule metadata; the README's ATT&CK table is generated from this."""

    rule_id: str
    technique: str     # ATT&CK technique / sub-technique ID
    tactic: str
    severity: str
    title: str
    kind: str          # "single" (one event) or "correlated" (state across events)


RULES: dict[str, Rule] = {r.rule_id: r for r in (
    Rule("RT001", "T1003.008", "credential-access", "high",
         "Shadow/sudoers file read by a non-allowlisted program", "single"),
    Rule("RT002", "T1552.001", "credential-access", "high",
         "Kubernetes service-account token read", "single"),
    Rule("RT003", "T1552.004", "credential-access", "high",
         "Root SSH private key read", "single"),
    Rule("RT004", "T1055.008", "defense-evasion", "high",
         "ptrace attach / memory write into another process", "single"),
    Rule("RT005", "T1548.001", "privilege-escalation", "critical",
         "Non-root process requested uid 0 outside setuid allowlist", "single"),
    Rule("RT101", "T1105", "command-and-control", "high",
         "File dropped in /tmp or /dev/shm and then executed", "correlated"),
    Rule("RT102", "T1059.004", "execution", "critical",
         "Shell with outbound network connection (reverse shell)", "correlated"),
    Rule("RT103", "T1505.003", "persistence", "critical",
         "Network service spawned a shell (web shell / RCE)", "correlated"),
)}


@dataclass(frozen=True)
class Alert:
    rule_id: str
    ts_ns: int
    pid: int
    comm: str
    detail: str
    evidence_ts: tuple[int, ...] = ()   # timestamps of every event that contributed

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    def to_dict(self) -> dict:
        r = self.rule
        return {"rule_id": self.rule_id, "technique": r.technique, "tactic": r.tactic,
                "severity": r.severity, "title": r.title, "ts_ns": self.ts_ns,
                "pid": self.pid, "comm": self.comm, "detail": self.detail,
                "evidence_ts": list(self.evidence_ts)}


@dataclass
class Proc:
    """What we know about a live process (populated from EXEC events)."""

    pid: int
    ppid: int
    uid: int
    exe: str            # absolute path from exec; "" if started before the agent
    start_ns: int
    ext_connect_ns: int = 0   # last connect to a public address, 0 = none
    # Alert de-dup keys live on the process, so exit/eviction frees them in
    # O(1) and their number is capped per process (see Engine.max_alerts_per_proc).
    seen: set = field(default_factory=set)


class _LRU(OrderedDict):
    """Size-bounded dict; counts evictions so flooding is visible, not silent."""

    def __init__(self, cap: int):
        super().__init__()
        self.cap, self.evicted = cap, 0

    def put(self, key, value) -> None:
        self[key] = value
        self.move_to_end(key)
        while len(self) > self.cap:
            self.popitem(last=False)
            self.evicted += 1


def is_external(ip: str, lab_nets: tuple = ()) -> bool:
    """True for publicly routable addresses (loopback/RFC1918/link-local excluded).

    `lab_nets` are extra networks to treat as "outside": the attack scenarios
    only ever connect to the analyst's own 127.0.0.1 listener (never a real
    host), so tests and demos opt in to counting that as an outbound C2 link.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # IPv4-mapped IPv6 (::ffff:10.0.0.1) must be judged as the IPv4 it wraps.
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if any(addr.version == n.version and addr in n for n in lab_nets):
        return True
    return addr.is_global


def _basename(path: str) -> str:
    return posixpath.basename(path)


def _is_write(flags: int) -> bool:
    return bool(flags & (O_WRONLY | O_RDWR | O_CREAT))


@dataclass
class Engine:
    """Feed events in time order with `process`; it yields Alerts.

    window_s bounds every correlation (drop->exec, connect<->shell): a longer
    window catches slower attacks but holds more state and raises false
    positives; 300 s is a conservative default for interactive intrusions.
    """

    window_s: float = 300.0
    max_procs: int = 32768
    max_files: int = 4096
    max_alerts_per_proc: int = 64          # distinct alert keys per process, then suppress
    lab_nets: tuple = ()                    # CIDR strings treated as external (lab only)
    procs: _LRU = field(init=False)
    dropped: _LRU = field(init=False)      # path -> (ts_ns, writer pid, writer had ext connect)
    events: int = field(init=False, default=0)
    suppressed: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        self.procs = _LRU(self.max_procs)
        self.dropped = _LRU(self.max_files)
        self._win = int(self.window_s * NS)
        # Parse once; a typo in a CIDR should fail at start-up, not mid-stream.
        self._lab = tuple(ipaddress.ip_network(n, strict=False) for n in self.lab_nets)

    # -- public API ---------------------------------------------------------

    def process(self, ev: Event) -> Iterator[Alert]:
        self.events += 1
        handler = getattr(self, "_on_" + ev.kind.value)
        yield from handler(ev)

    def run(self, events: Iterable[Event]) -> list[Alert]:
        return [a for ev in events for a in self.process(ev)]

    @property
    def stats(self) -> dict:
        return {"events": self.events, "procs_tracked": len(self.procs),
                "files_tracked": len(self.dropped),
                "procs_evicted": self.procs.evicted, "files_evicted": self.dropped.evicted,
                "alerts_suppressed": self.suppressed}

    # -- helpers ------------------------------------------------------------

    def _proc(self, ev: Event) -> Proc:
        """Return state for ev.pid, creating an 'unknown exe' entry if needed."""
        p = self.procs.get(ev.pid)
        if p is None:
            p = Proc(ev.pid, ev.ppid, ev.uid, "", ev.ts_ns)
            self.procs.put(ev.pid, p)
        return p

    def _alert(self, rule_id: str, ev: Event, detail: str, key=None,
               evidence: tuple[int, ...] = ()) -> Iterator[Alert]:
        # Deduplicate per (rule, pid, key): a process reading /etc/shadow in a
        # loop is one incident, and alert floods are themselves an evasion tactic.
        # The key set is per process and capped: benchmarks showed a single
        # process reading N distinct /root/.ssh/id_* paths grew a global set
        # (and the alert stream) without bound. Past the cap the process has
        # already raised max_alerts_per_proc alerts, so further ones are counted
        # in stats["alerts_suppressed"] instead of flooding the analyst.
        p = self._proc(ev)
        k = (rule_id, key)
        if k in p.seen:
            return
        if len(p.seen) >= self.max_alerts_per_proc:
            self.suppressed += 1
            return
        p.seen.add(k)
        yield Alert(rule_id, ev.ts_ns, ev.pid, ev.comm, detail, evidence or (ev.ts_ns,))

    def _fresh(self, then_ns: int, now_ns: int) -> bool:
        return then_ns > 0 and 0 <= now_ns - then_ns <= self._win

    # -- per-kind handlers ----------------------------------------------------

    def _on_exec(self, ev: Event) -> Iterator[Alert]:
        old = self.procs.get(ev.pid)
        # execve keeps the pid, so a connect made *before* exec (nc -e /bin/sh,
        # or a Python one-liner that dup2()s a socket then execs sh) carries over.
        carried = old.ext_connect_ns if old else 0
        p = Proc(ev.pid, ev.ppid, ev.uid, ev.path, ev.ts_ns, carried)
        if old:
            p.seen = old.seen      # same process after execve: keep its de-dup history
        self.procs.put(ev.pid, p)
        name = _basename(ev.path)

        # RT101: drop -> exec. Exact path match; a rename between write and
        # exec evades this (documented limitation, rename is not hooked).
        drop = self.dropped.get(ev.path)
        if drop and self._fresh(drop[0], ev.ts_ns):
            via = " after an external download" if drop[2] else ""
            yield from self._alert("RT101", ev, f"exec {ev.path} written by pid {drop[1]}{via}",
                                   key=ev.path, evidence=(drop[0], ev.ts_ns))

        if name in SHELLS:
            # RT102 (connect-then-exec form): same pid connected out, then became a shell.
            if self._fresh(carried, ev.ts_ns):
                yield from self._alert("RT102", ev, f"{name} exec'd by a process with an "
                                       "outbound connection (socket inherited as stdio)",
                                       evidence=(carried, ev.ts_ns))
            # RT103: parent is a network service. Parent exe comes from *its* exec
            # record; an unknown parent (started before the agent) never matches,
            # which misses pre-existing daemons - see README limitations.
            parent = self.procs.get(ev.ppid)
            if parent and _basename(parent.exe) in SERVICES:
                yield from self._alert("RT103", ev,
                                       f"{_basename(parent.exe)} (pid {parent.pid}) spawned {name}",
                                       evidence=(parent.start_ns, ev.ts_ns))
        return

    def _on_exit(self, ev: Event) -> Iterator[Alert]:
        # Free state immediately: pids are reused, and stale state for a reused
        # pid would attribute a dead process's history to an innocent one.
        # De-dup keys go with the Proc: O(1), where the old global set was
        # rebuilt on every exit (O(alerts)).
        self.procs.pop(ev.pid, None)
        return iter(())

    def _on_connect(self, ev: Event) -> Iterator[Alert]:
        if ev.family not in ("inet", "inet6") or not is_external(ev.daddr, self._lab):
            return
        p = self._proc(ev)
        p.ext_connect_ns = ev.ts_ns
        # RT102 (shell-connects form): bash -i >& /dev/tcp/host/port, where the
        # shell itself opens the socket.
        if _basename(p.exe) in SHELLS:
            yield from self._alert("RT102", ev, f"{_basename(p.exe)} connected to "
                                   f"{ev.daddr}:{ev.dport}", key=ev.daddr)

    def _on_open(self, ev: Event) -> Iterator[Alert]:
        p = self._proc(ev)
        path, flags = ev.path, ev.arg
        if _is_write(flags) and path.startswith(STAGING_DIRS):
            # Remember the write for RT101; whether the writer downloaded
            # something first raises confidence in the alert text.
            self.dropped.put(path, (ev.ts_ns, ev.pid, self._fresh(p.ext_connect_ns, ev.ts_ns)))
            return
        if path in SHADOW_FILES and p.exe not in CRED_READERS:
            who = p.exe or f"unknown exe (comm={ev.comm!r})"
            yield from self._alert("RT001", ev, f"{who} opened {path}", key=path)
        elif path.startswith(SA_TOKEN_PREFIXES) and path.endswith("/token"):
            yield from self._alert("RT002", ev, f"{p.exe or ev.comm} read {path}", key=path)
        elif path.startswith(SSH_KEY_PREFIXES) and not path.endswith(".pub"):
            yield from self._alert("RT003", ev, f"{p.exe or ev.comm} read {path}", key=path)

    def _on_ptrace(self, ev: Event) -> Iterator[Alert]:
        req = ev.arg
        target = ev.extra.get("target_pid", 0)
        if req in (PTRACE_ATTACH, PTRACE_SEIZE) or req in PTRACE_INJECT:
            # One alert per (tracer, target): attach + N pokes is one injection.
            verb = "wrote into" if req in PTRACE_INJECT else "attached to"
            yield from self._alert("RT004", ev, f"{ev.comm} {verb} pid {target} (request {req})",
                                   key=target)

    def _on_setuid(self, ev: Event) -> Iterator[Alert]:
        p = self._proc(ev)
        # ev.uid is the real uid *before* the call; arg is the requested uid.
        if ev.arg == 0 and ev.uid != 0 and p.exe not in SETUID_OK:
            yield from self._alert("RT005", ev,
                                   f"uid {ev.uid} -> 0 requested by {p.exe or ev.comm}")


def detect(events: Iterable[Event], **kw) -> tuple[list[Alert], dict]:
    """Convenience wrapper: run a fresh engine over a trace."""
    eng = Engine(**kw)
    alerts = eng.run(events)
    return alerts, eng.stats


def rules_table_markdown() -> str:
    """Markdown table of all rules (pasted into the README)."""
    rows = ["| Rule | ATT&CK | Tactic | Severity | Type | Detects |",
            "| --- | --- | --- | --- | --- | --- |"]
    for r in RULES.values():
        rows.append(f"| {r.rule_id} | {r.technique} | {r.tactic} | {r.severity} | "
                    f"{r.kind} | {r.title} |")
    return "\n".join(rows)
