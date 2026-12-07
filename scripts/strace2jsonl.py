#!/usr/bin/env python3
"""Record a workload with strace and convert it to the agent's JSONL schema.

Why a second sensor: loading BPF needs root and a BTF kernel, which most CI
sandboxes and laptops-in-a-container lack. strace sees the *same syscalls* the
BPF hooks see (execve success = sched_process_exec, sys_enter of openat /
connect / ptrace / set*uid), so its output, filtered exactly like the
in-kernel filter in bpf/rtagent.bpf.c, yields traces the detector cannot tell
apart from live captures. That makes samples/ reproducible anywhere; the CI
job re-records them with the real libbpf loader as a cross-check.

    python3 scripts/strace2jsonl.py record -o samples/attack_shadow.jsonl -- \
        python3 scripts/scenarios.py shadow
    python3 scripts/strace2jsonl.py convert raw.strace > trace.jsonl

Known differences vs. the BPF loader (documented, not hidden):
  * timestamps are wall-clock and inflated by ptrace stops (strace is ~10-100x
    slower), so they are re-based to 1 s and only their *order* is meaningful;
  * ptrace() by a traced process always fails (EPERM) - the BPF hook records
    the attempt at sys_enter either way, so the event is the same.
"""

from __future__ import annotations

import argparse
import json
import os
import posixpath
import re
import subprocess
import sys
import tempfile

# Same syscall set the BPF programs hook ("process" adds fork/clone/exit so
# parent/child links and pid lifetimes can be rebuilt).
STRACE_EXPR = "trace=process,openat,connect,ptrace,setuid,setreuid,setresuid"

O_FLAGS = {"O_RDONLY": 0o0, "O_WRONLY": 0o1, "O_RDWR": 0o2, "O_CREAT": 0o100,
           "O_EXCL": 0o200, "O_NOCTTY": 0o400, "O_TRUNC": 0o1000, "O_APPEND": 0o2000,
           "O_NONBLOCK": 0o4000, "O_DIRECTORY": 0o200000, "O_CLOEXEC": 0o2000000}
PTRACE_REQ = {"PTRACE_TRACEME": 0, "PTRACE_PEEKTEXT": 1, "PTRACE_PEEKDATA": 2,
              "PTRACE_POKETEXT": 4, "PTRACE_POKEDATA": 5, "PTRACE_POKEUSER": 6,
              "PTRACE_CONT": 7, "PTRACE_KILL": 8, "PTRACE_GETREGS": 12,
              "PTRACE_SETREGS": 13, "PTRACE_ATTACH": 16, "PTRACE_DETACH": 17,
              "PTRACE_SEIZE": 0x4206}

LINE = re.compile(r"^(\d+)\s+(\d+\.\d+)\s+(.*)$")
CALL = re.compile(r"^(\w+)\((.*)$")
RESULT = re.compile(r"\)\s+=\s+(-?\d+|\?)")


def kernel_filter_open(path: str, flags: int) -> bool:
    """Mirror of the in-kernel openat filter in bpf/rtagent.bpf.c."""
    writes = bool(flags & (0o1 | 0o2 | 0o100))
    return (path.startswith(("/etc/", "/root/", "/var/run/secrets/", "/run/secrets/"))
            or (writes and path.startswith(("/tmp/", "/dev/shm/"))))


def _flags(text: str) -> int:
    return sum(O_FLAGS.get(f.strip(), 0) for f in text.split("|"))


class Converter:
    """Stateful line-by-line converter (strace -f -ttt output -> Events)."""

    def __init__(self, uid: int):
        self.uid = uid
        self.tgid: dict[int, int] = {}     # thread id -> process id
        self.ppid: dict[int, int] = {}
        self.comm: dict[int, str] = {}
        self.exe: dict[int, str] = {}
        self.pending: dict[int, str] = {}  # tid -> "unfinished" call text
        self.t0: float | None = None
        self.out: list[dict] = []

    def _base(self, tid: int, ts: float, kind: str) -> dict:
        pid = self.tgid.get(tid, tid)
        if self.t0 is None:
            self.t0 = ts
        # Re-base to 1 s so samples carry no wall-clock date and stay diffable.
        return {"ts_ns": 1_000_000_000 + round((ts - self.t0) * 1e9), "kind": kind,
                "pid": pid, "ppid": self.ppid.get(pid, 0), "uid": self.uid,
                "comm": self.comm.get(pid, "")}

    def _child(self, parent: int, child: int, thread: bool) -> None:
        ptgid = self.tgid.get(parent, parent)
        if thread:
            self.tgid[child] = ptgid          # BPF reports tgid, so threads fold in
            return
        self.ppid[child] = ptgid
        self.comm[child] = self.comm.get(ptgid, "")   # fork inherits comm/exe
        self.exe[child] = self.exe.get(ptgid, "")

    def feed(self, line: str) -> None:
        m = LINE.match(line.rstrip("\n"))
        if not m:
            return
        tid, ts, rest = int(m.group(1)), float(m.group(2)), m.group(3)
        if rest.startswith("+++ exited") or rest.startswith("+++ killed"):
            if tid not in self.tgid:          # thread exits are not process exits
                ev = self._base(tid, ts, "exit")
                self.out.append(ev)
            return
        if rest.startswith("<..."):           # "<... execve resumed>) = 0"
            call = self.pending.pop(tid, None)
            if call is None:
                return
            rest = call + rest.split("resumed>", 1)[1]
        elif rest.endswith("<unfinished ...>"):
            self.pending[tid] = rest[: -len("<unfinished ...>")].rstrip()
            return
        cm, rm = CALL.match(rest), RESULT.search(rest)
        if not cm or not rm:
            return
        name, args, res = cm.group(1), cm.group(2), rm.group(1)
        handler = getattr(self, "_c_" + name, None)
        if handler:
            handler(tid, ts, args, res)

    # -- per-syscall ------------------------------------------------------------

    def _c_clone(self, tid, ts, args, res):
        if res not in ("?",) and int(res) > 0:
            self._child(tid, int(res), "CLONE_THREAD" in args)

    _c_clone3 = _c_clone

    def _c_fork(self, tid, ts, args, res):
        if res != "?" and int(res) > 0:
            self._child(tid, int(res), False)

    _c_vfork = _c_fork

    def _c_execve(self, tid, ts, args, res):
        if res != "0":                        # sched_process_exec only on success
            return
        path = re.match(r'"([^"]*)"', args).group(1)
        pid = self.tgid.get(tid, tid)
        self.comm[pid] = posixpath.basename(path)[:15]   # kernel comm = TASK_COMM_LEN-1
        self.exe[pid] = path
        ev = self._base(tid, ts, "exec")
        ev["path"] = path
        self.out.append(ev)

    def _c_openat(self, tid, ts, args, res):
        m = re.match(r'[^,]+,\s*"([^"]*)",\s*([A-Z_|]+)', args)
        if not m:
            return
        path, flags = m.group(1), _flags(m.group(2))
        if kernel_filter_open(path, flags):
            ev = self._base(tid, ts, "open")
            ev.update(path=path, arg=flags)
            self.out.append(ev)

    def _c_connect(self, tid, ts, args, res):
        m = re.search(r'sa_family=AF_INET6?.*?htons\((\d+)\).*?inet_?(?:addr|pton)\((?:AF_INET6,\s*)?"([^"]+)"', args)
        if not m:
            return
        ev = self._base(tid, ts, "connect")
        fam = "inet6" if "AF_INET6" in args else "inet"
        ev.update(family=fam, daddr=m.group(2), dport=int(m.group(1)))
        self.out.append(ev)

    def _c_ptrace(self, tid, ts, args, res):
        req, _, rest = args.partition(",")
        ev = self._base(tid, ts, "ptrace")
        ev["arg"] = PTRACE_REQ.get(req.strip(), -1)
        target = re.match(r"\s*(\d+)", rest)
        ev["target_pid"] = int(target.group(1)) if target else 0
        self.out.append(ev)

    def _setuid(self, tid, ts, new_uid: int):
        if new_uid == self.uid:               # BPF skips no-op changes too
            return
        ev = self._base(tid, ts, "setuid")
        ev["arg"] = new_uid
        self.out.append(ev)

    def _c_setuid(self, tid, ts, args, res):
        self._setuid(tid, ts, int(args.split(")")[0]))

    def _c_setreuid(self, tid, ts, args, res):
        ruid, euid = (int(x) for x in args.split(")")[0].split(",")[:2])
        self._setuid(tid, ts, euid if euid != -1 else ruid)

    def _c_setresuid(self, tid, ts, args, res):
        r, e, _s = (int(x) for x in args.split(")")[0].split(",")[:3])
        self._setuid(tid, ts, e if e != -1 else r)


def convert(lines, uid: int) -> list[dict]:
    conv = Converter(uid)
    for line in lines:
        conv.feed(line)
    return conv.out


def record(cmd: list[str], header: str = "") -> str:
    """Run cmd under strace with a minimal environment; return JSONL text."""
    with tempfile.TemporaryDirectory() as d:
        raw = os.path.join(d, "raw.strace")
        # Clean env: keeps the recording free of the host's PATH/HOME/secrets
        # and makes execve paths identical across machines.
        env = {"PATH": "/usr/bin:/bin", "HOME": d, "LANG": "C.UTF-8"}
        subprocess.run(["strace", "-f", "-ttt", "-q", "-s", "256", "-e", STRACE_EXPR,
                        "-o", raw, *cmd], env=env, check=True)
        with open(raw, encoding="utf-8", errors="replace") as fp:
            events = convert(fp, os.getuid())
    head = f"# {header}\n" if header else ""
    return head + "".join(json.dumps(e, sort_keys=True) + "\n" for e in events)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record", help="run a command under strace, write JSONL")
    r.add_argument("-o", "--output", required=True)
    r.add_argument("command", nargs=argparse.REMAINDER)
    c = sub.add_parser("convert", help="convert an existing strace -f -ttt log")
    c.add_argument("log")
    c.add_argument("--uid", type=int, default=os.getuid())
    a = p.parse_args(argv)
    if a.cmd == "record":
        cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
        text = record(cmd, header="recorded with scripts/strace2jsonl.py: " + " ".join(
            posixpath.basename(x) if x.startswith("/") else x for x in cmd))
        with open(a.output, "w", encoding="utf-8") as fp:
            fp.write(text)
    else:
        with open(a.log, encoding="utf-8", errors="replace") as fp:
            for ev in convert(fp, a.uid):
                print(json.dumps(ev, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
