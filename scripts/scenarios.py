#!/usr/bin/env python3
"""Harmless, local-only attack *simulations* that exercise each detection rule.

Run this inside a throwaway VM while the loader is capturing:

    sudo ./build/rtagent_loader -o events.jsonl &        # as root
    python3 scripts/scenarios.py all                     # as a NORMAL user
    python -m rtagent detect --lab-net 127.0.0.1/32 events.jsonl

Every scenario reproduces only the *syscall footprint* an attack leaves (the
thing an eBPF sensor sees), never its effect:
  * credential reads are attempted as an unprivileged user, so the kernel
    refuses them (EACCES/ENOENT) - sys_enter_openat still fires, which is the
    point: detection must not depend on the attacker succeeding;
  * the "reverse shell" connects only to a listener this script opens on
    127.0.0.1, and the shell runs one fixed `echo` - nothing is read from the
    socket and no remote party exists;
  * ptrace targets this script's own sleeping child; setuid(0) fails with EPERM;
  * dropped files live in a private temp dir and are deleted afterwards.
The script refuses to run as root: as root the "attacks" would succeed.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PTRACE_ATTACH, PTRACE_DETACH = 16, 17
# Where the fake "service" binary lives. Deliberately NOT /tmp: a file written
# to /tmp then executed would also (correctly) trigger RT101 and muddy RT103.
SERVICE_DIR = Path(__file__).resolve().parent.parent / "build" / "scenario-bin"


def _log(name: str, msg: str) -> None:
    print(f"[{name}] {msg}", flush=True)


def _try_open(name: str, path: str) -> None:
    # A read-only open attempt is all RT001-RT003 need to see.
    try:
        with open(path, "rb"):
            _log(name, f"opened {path} (unexpected for a non-root user)")
    except OSError as exc:
        _log(name, f"open {path} -> {exc.strerror} (expected; the attempt is what is detected)")


def s_shadow(name):      # RT001 T1003.008
    _try_open(name, "/etc/shadow")


def s_sa_token(name):    # RT002 T1552.001 - path usually absent outside k8s: ENOENT
    _try_open(name, "/var/run/secrets/kubernetes.io/serviceaccount/token")


def s_ssh_key(name):     # RT003 T1552.004 - /root is 0700, so EACCES
    _try_open(name, "/root/.ssh/id_rsa")


def s_ptrace(name):      # RT004 T1055.008
    # Attach to our *own* child only (allowed even with Yama ptrace_scope=1),
    # then detach immediately: no memory is read or written.
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    child = subprocess.Popen(["sleep", "5"])
    try:
        rc = libc.ptrace(PTRACE_ATTACH, child.pid, None, None)
        err = ctypes.get_errno()
        _log(name, f"PTRACE_ATTACH own child {child.pid} -> {rc} {os.strerror(err) if rc else ''}")
        if rc == 0:
            os.waitpid(child.pid, 0)                     # wait for the attach stop
            libc.ptrace(PTRACE_DETACH, child.pid, None, None)
    finally:
        child.kill()
        child.wait()


def s_setuid(name):      # RT005 T1548.001
    try:
        os.setuid(0)
        _log(name, "setuid(0) succeeded?! (running as root?)")
    except PermissionError:
        _log(name, "setuid(0) -> EPERM (expected)")


def s_drop_exec(name):   # RT101 T1105
    # Write a tiny script into a staging dir and execute it - the dropper
    # pattern - but the payload only prints a line.
    d = tempfile.mkdtemp(prefix="rtagent-lab-", dir="/tmp")
    payload = Path(d) / "stage2.sh"
    try:
        payload.write_text("#!/bin/sh\necho '[drop_exec] harmless stage2 ran'\n")
        payload.chmod(stat.S_IRWXU)
        subprocess.run([str(payload)], check=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def _listener():
    # Our own C2 stand-in: accept one connection, read and discard, close.
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5)

    def serve():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(2)
                conn.recv(4096)
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv.getsockname()[1], t


def s_revshell_bash(name):   # RT102 shell-connects form (bash /dev/tcp)
    if not shutil.which("bash"):
        _log(name, "bash not found, skipped")
        return
    port, t = _listener()
    # bash opens the socket itself; it only *writes* a fixed line to it and
    # never reads commands from it, so nothing remote can be executed.
    subprocess.run(["bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port}; "
                    "echo simulated-beacon >&3; exec 3>&-"], check=False)
    t.join(5)
    _log(name, f"bash beaconed to our own 127.0.0.1:{port} listener")


def s_revshell_exec(name):   # RT102 connect-then-exec form (nc -e / dup2)
    port, t = _listener()
    pid = os.fork()
    if pid == 0:                     # child: connect, dup2 socket to stdout, exec sh
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            os.dup2(s.fileno(), 1)
            # Fixed command; stdin is NOT the socket, so input is never executed.
            os.execv("/bin/sh", ["sh", "-c", "echo simulated-shell-banner"])
        finally:
            os._exit(127)
    os.waitpid(pid, 0)
    t.join(5)
    _log(name, f"child connected to 127.0.0.1:{port} then exec'd /bin/sh")


def s_service_shell(name):   # RT103 T1505.003
    # A stand-in "web server" (a script whose file name is `gunicorn`) spawns
    # a shell, as a web shell / RCE would. The exec path's basename is what
    # RT103 matches, so no real web server is needed.
    SERVICE_DIR.mkdir(parents=True, exist_ok=True)
    svc = SERVICE_DIR / "gunicorn"
    svc.write_text("#!/bin/sh\n# fake service for the RT103 scenario\n"
                   "/bin/sh -c 'echo [service_shell] web shell simulation'\n"
                   "echo '[service_shell] done'\n")   # 2nd command: forces a fork, not exec
    svc.chmod(stat.S_IRWXU)
    try:
        subprocess.run([str(svc)], check=True)
    finally:
        svc.unlink(missing_ok=True)


SCENARIOS = {
    "shadow": ("RT001", s_shadow),
    "sa_token": ("RT002", s_sa_token),
    "ssh_key": ("RT003", s_ssh_key),
    "ptrace": ("RT004", s_ptrace),
    "setuid": ("RT005", s_setuid),
    "drop_exec": ("RT101", s_drop_exec),
    "revshell_bash": ("RT102", s_revshell_bash),
    "revshell_exec": ("RT102", s_revshell_exec),
    "service_shell": ("RT103", s_service_shell),
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("names", nargs="*", help=f"'all' or any of: {', '.join(SCENARIOS)}")
    p.add_argument("--list", action="store_true", help="list scenarios and expected rules")
    p.add_argument("--gap", type=float, default=0.5,
                   help="seconds between scenarios so alerts are easy to attribute")
    args = p.parse_args(argv)

    if args.list or not args.names:
        for n, (rule, fn) in SCENARIOS.items():
            print(f"{n:14s} -> {rule}  {fn.__doc__ or ''}".rstrip())
        return 0
    if not sys.platform.startswith("linux"):
        print("scenarios are Linux-only", file=sys.stderr)
        return 2
    # Safety interlock: as root the simulated reads/setuid would actually succeed.
    if os.geteuid() == 0:
        print("refusing to run as root: scenarios must run as an unprivileged user",
              file=sys.stderr)
        return 2
    names = list(SCENARIOS) if args.names == ["all"] else args.names
    unknown = [n for n in names if n not in SCENARIOS]
    if unknown:
        print(f"unknown scenario(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    for n in names:
        rule, fn = SCENARIOS[n]
        _log(n, f"start (expect {rule})")
        fn(n)
        time.sleep(args.gap)
    return 0


if __name__ == "__main__":
    sys.exit(main())
