"""Tests for the C side: header/schema sync, JSON encoder, BPF object.

The C parts are compiled on the fly when a compiler is present and skipped
otherwise, so `pytest` still runs on a laptop without clang or libbpf.
"""

import io
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from rtagent.events import COMM_LEN, KIND_CODES, PATH_LEN, EventKind, read_jsonl

ROOT = Path(__file__).resolve().parent.parent
HEADER = (ROOT / "bpf" / "events.h").read_text()


def test_kind_codes_match_header():
    # Schema drift between C and Python would silently mislabel events.
    pairs = re.findall(r"RT_(\w+)\s*=\s*(\d+)", HEADER)
    assert {int(v): EventKind(k.lower()) for k, v in pairs} == KIND_CODES


def test_string_lengths_match_header():
    assert f"RT_COMM_LEN {COMM_LEN}" in HEADER
    assert f"RT_PATH_LEN {PATH_LEN}" in HEADER


@pytest.fixture(scope="module")
def selftest_output(tmp_path_factory):
    cc = shutil.which(os.environ.get("CC", "cc")) or shutil.which("gcc")
    if not cc:
        pytest.skip("no C compiler")
    exe = tmp_path_factory.mktemp("bin") / "jsonl_selftest"
    subprocess.run([cc, "-O2", "-Wall", "-Werror", "-DJSONL_MAIN",
                    str(ROOT / "loader" / "jsonl.c"), "-o", str(exe)], check=True)
    return subprocess.run([str(exe)], check=True, capture_output=True).stdout.decode("utf-8")


def test_encoder_output_passes_strict_schema(selftest_output):
    events = list(read_jsonl(io.StringIO(selftest_output), strict=True))
    assert len(events) == 6
    assert len(selftest_output.splitlines()) == 6  # embedded \n did not split a line


def test_forged_comm_cannot_inject_fields(selftest_output):
    ev = list(read_jsonl(io.StringIO(selftest_output)))[1]
    assert ev.kind is EventKind.EXEC          # not "exit" from the forged comm
    assert ev.comm == 'x","kind":"exit'[:COMM_LEN - 1]
    assert ev.path.startswith("/tmp/a\nb\\c")
    assert ev.path.endswith("??-한")            # invalid bytes -> '?', valid UTF-8 kept
    assert ev.extra == {"lossy": 1}


def test_connect_and_ptrace_fields(selftest_output):
    evs = list(read_jsonl(io.StringIO(selftest_output)))
    assert (evs[2].family, evs[2].daddr, evs[2].dport) == ("inet", "93.184.216.34", 443)
    assert (evs[3].family, evs[3].daddr, evs[3].dport) == ("inet6", "2001:db8::1", 22)
    assert evs[4].arg == 16 and evs[4].extra["target_pid"] == 11


def test_unterminated_comm_is_capped(selftest_output):
    # A 16-byte comm with no NUL must be cut to 15 like the kernel does.
    assert list(read_jsonl(io.StringIO(selftest_output)))[5].comm == "A" * (COMM_LEN - 1)


def test_bpf_object_compiles():
    """Compile the BPF program when clang and libbpf headers are available.

    Set LIBBPF_INC to a directory containing bpf/bpf_helpers.h if the headers
    are not installed system-wide (CI installs libbpf-dev).
    """
    clang = shutil.which("clang")
    inc = os.environ.get("LIBBPF_INC", "/usr/include")
    if not clang or not Path(inc, "bpf", "bpf_helpers.h").exists():
        pytest.skip("clang or libbpf headers not available")
    arch = os.uname().machine
    out = Path(os.environ.get("TMPDIR", "/tmp")) / "rtagent_test.bpf.o"
    subprocess.run([clang, "-g", "-O2", "-target", "bpf",
                    f"-D__TARGET_ARCH_{'x86' if arch == 'x86_64' else 'arm64'}",
                    "-Wall", "-Werror", f"-I{inc}", f"-I{ROOT / 'bpf'}",
                    f"-I/usr/include/{arch}-linux-gnu",
                    "-c", str(ROOT / "bpf" / "rtagent.bpf.c"), "-o", str(out)], check=True)
    data = out.read_bytes()
    # Every hook must be present as its own ELF section, plus BTF for CO-RE.
    for sec in (b"tracepoint/sched/sched_process_exec", b"tracepoint/sched/sched_process_exit",
                b"tracepoint/syscalls/sys_enter_connect", b"tracepoint/syscalls/sys_enter_openat",
                b"tracepoint/syscalls/sys_enter_ptrace", b"tracepoint/syscalls/sys_enter_setuid",
                b".BTF.ext"):
        assert sec in data
