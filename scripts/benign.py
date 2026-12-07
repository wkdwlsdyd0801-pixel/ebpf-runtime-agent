#!/usr/bin/env python3
"""Benign *look-alike* workloads: the closest normal activity to each attack.

A detector is only useful if it stays quiet on everyday admin/dev work that
touches the same syscalls. Each workload here mirrors one rule's attack
pattern without being malicious; recorded traces of them (samples/benign_*)
are the false-positive half of the detection matrix.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

PTRACE_TRACEME = 0


def b_config_reads():
    # Look-alike of RT001: plenty of programs read /etc files, just not shadow.
    for path in ("/etc/passwd", "/etc/group", "/etc/hosts", "/etc/os-release"):
        try:
            Path(path).read_bytes()
        except OSError:
            pass
    subprocess.run(["ls", "-l", "/etc/ssl"], stdout=subprocess.DEVNULL, check=False)


def b_tmp_scratch():
    # Look-alike of RT101: writing temp files is normal; *executing* them is not.
    with tempfile.NamedTemporaryFile("w", dir="/tmp", suffix=".json") as f:
        f.write('{"cache": true}')
        f.flush()
        Path(f.name).read_text()
    subprocess.run(["sort", "/etc/passwd"], stdout=subprocess.DEVNULL, check=False)


def b_build_in_tmp():
    # KNOWN false positive for RT101: compiling a program in /tmp and running
    # it is byte-for-byte the dropper pattern. Kept in the suite on purpose so
    # the measured precision reflects it instead of hiding it.
    if not shutil.which("cc"):
        return
    d = tempfile.mkdtemp(prefix="build-", dir="/tmp")
    try:
        src, out = Path(d) / "hello.c", Path(d) / "hello"
        src.write_text("int main(void){return 0;}\n")
        subprocess.run(["cc", "-o", str(out), str(src)], check=True)
        subprocess.run([str(out)], check=True)
    finally:
        shutil.rmtree(d, ignore_errors=True)


def b_local_socket_shell():
    # Look-alike of RT102: a shell script talking to a *local* service (health
    # check against 127.0.0.1). Without --lab-net, loopback is not "outbound".
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(5)
    port = srv.getsockname()[1]

    def serve():
        try:
            c, _ = srv.accept()
            c.close()
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    subprocess.run(["bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{port} && echo ok"],
                   stdout=subprocess.DEVNULL, check=False)
    t.join(5)


def b_shell_pipeline():
    # Look-alike of RT103: shells spawning shells is normal when the parent is
    # a terminal/script, not a network service.
    subprocess.run(["bash", "-c", "sh -c 'echo nested' | wc -c"],
                   stdout=subprocess.DEVNULL, check=False)


def b_debug_traceme():
    # Look-alike of RT004: a debugger-launched child calls PTRACE_TRACEME on
    # itself (how gdb/strace start a program); that is not injection.
    libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
    pid = os.fork()
    if pid == 0:
        libc.ptrace(PTRACE_TRACEME, 0, None, None)
        os._exit(0)
    os.waitpid(pid, 0)


def b_setuid_self():
    # Look-alike of RT005: dropping to one's own uid (common in daemons) is a
    # no-op the BPF hook already filters; changing to a non-root uid is also fine.
    os.setuid(os.getuid())


WORKLOADS = {
    "config_reads": b_config_reads,
    "tmp_scratch": b_tmp_scratch,
    "build_in_tmp": b_build_in_tmp,
    "local_socket_shell": b_local_socket_shell,
    "shell_pipeline": b_shell_pipeline,
    "debug_traceme": b_debug_traceme,
    "setuid_self": b_setuid_self,
}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("names", nargs="*", help=f"'all' or any of: {', '.join(WORKLOADS)}")
    args = p.parse_args(argv)
    if not args.names:
        print("\n".join(WORKLOADS))
        return 0
    names = list(WORKLOADS) if args.names == ["all"] else args.names
    for n in names:
        if n not in WORKLOADS:
            print(f"unknown workload {n}", file=sys.stderr)
            return 2
        WORKLOADS[n]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
