"""Event schema: the contract between the libbpf loader and the detector.

The loader prints one JSON object per line (JSONL).  This module parses and
*validates* those lines into immutable Event objects.  Validation matters for
a security tool: fields such as `comm` and `path` are chosen by the monitored
(possibly malicious) process, so a malformed or oversized line must be
rejected loudly instead of crashing the detector or silently skewing results.
"""

from __future__ import annotations

import enum
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import Iterable, Iterator, TextIO

# Mirrors RT_COMM_LEN / RT_PATH_LEN in bpf/events.h (bytes, incl. NUL).
COMM_LEN = 16
PATH_LEN = 256


class EventKind(str, enum.Enum):
    """Kinds of kernel events. Values match enum rt_kind in bpf/events.h."""

    EXEC = "exec"
    EXIT = "exit"
    CONNECT = "connect"
    OPEN = "open"
    PTRACE = "ptrace"
    SETUID = "setuid"


# Numeric codes used by the C side; lets the loader emit either form.
KIND_CODES = {1: EventKind.EXEC, 2: EventKind.EXIT, 3: EventKind.CONNECT,
              4: EventKind.OPEN, 5: EventKind.PTRACE, 6: EventKind.SETUID}


class SchemaError(ValueError):
    """A JSONL line does not match the event schema."""


@dataclass(frozen=True)
class Event:
    """One kernel event. Frozen so rules cannot mutate shared state by accident."""

    ts_ns: int
    kind: EventKind
    pid: int
    ppid: int
    uid: int
    comm: str
    path: str = ""
    arg: int = 0
    family: str = ""      # "inet", "inet6", "unix" for CONNECT
    daddr: str = ""       # textual IP for CONNECT
    dport: int = 0
    extra: dict = field(default_factory=dict, compare=False)

    def to_json(self) -> str:
        d = asdict(self)
        d["kind"] = self.kind.value
        if not d["extra"]:
            del d["extra"]
        return json.dumps(d, sort_keys=True)


def _int(obj: dict, key: str, lo: int = 0, hi: int = 2**64 - 1, default=None) -> int:
    # bool is a subclass of int in Python; reject it so `"pid": true` is not pid 1.
    v = obj.get(key, default)
    if v is None or isinstance(v, bool) or not isinstance(v, int):
        raise SchemaError(f"{key!r} must be an integer, got {v!r}")
    if not lo <= v <= hi:
        raise SchemaError(f"{key!r}={v} out of range [{lo}, {hi}]")
    return v


def _str(obj: dict, key: str, max_len: int, default: str = "") -> str:
    v = obj.get(key, default)
    if not isinstance(v, str):
        raise SchemaError(f"{key!r} must be a string")
    # The kernel truncates to max_len-1 chars + NUL; anything longer did not
    # come from our loader and is treated as forged/corrupt input.
    if len(v.encode("utf-8", "surrogateescape")) > max_len - 1:
        raise SchemaError(f"{key!r} longer than {max_len - 1} bytes")
    if "\x00" in v:
        raise SchemaError(f"{key!r} contains NUL")  # would hide a suffix from rules
    return v


def parse_event(obj: dict) -> Event:
    """Validate a decoded JSON object and build an Event."""
    if not isinstance(obj, dict):
        raise SchemaError("event must be a JSON object")
    raw_kind = obj.get("kind")
    try:
        kind = KIND_CODES[raw_kind] if isinstance(raw_kind, int) else EventKind(raw_kind)
    except (KeyError, ValueError):
        raise SchemaError(f"unknown kind {raw_kind!r}") from None

    family = _str(obj, "family", 16)
    daddr = _str(obj, "daddr", 64)
    if kind is EventKind.CONNECT and family in ("inet", "inet6"):
        try:
            ipaddress.ip_address(daddr)  # reject garbage before rules compare it
        except ValueError:
            raise SchemaError(f"bad daddr {daddr!r}") from None

    known = {"ts_ns", "kind", "pid", "ppid", "uid", "comm", "path", "arg",
             "family", "daddr", "dport"}
    return Event(
        ts_ns=_int(obj, "ts_ns"),
        kind=kind,
        pid=_int(obj, "pid", 1, 2**22),       # PID_MAX_LIMIT on 64-bit
        ppid=_int(obj, "ppid", 0, 2**22),     # 0 = parent unknown/kernel
        uid=_int(obj, "uid", 0, 2**32 - 1),
        comm=_str(obj, "comm", COMM_LEN),
        path=_str(obj, "path", PATH_LEN),
        arg=_int(obj, "arg", -(2**31), 2**32 - 1, default=0),
        family=family,
        daddr=daddr,
        dport=_int(obj, "dport", 0, 65535, default=0),
        # Unknown keys are kept (not trusted) so newer loaders stay compatible.
        extra={k: v for k, v in obj.items() if k not in known},
    )


def read_jsonl(lines: Iterable[str], strict: bool = True) -> Iterator[Event]:
    """Yield Events from JSONL text.

    strict=False skips bad lines instead of raising, which is what a live
    agent wants (one corrupt record must not blind the whole detector);
    tests and replays use strict=True so schema drift is caught immediately.
    """
    for lineno, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            yield parse_event(json.loads(line))
        except (json.JSONDecodeError, SchemaError) as exc:
            if strict:
                raise SchemaError(f"line {lineno}: {exc}") from None


def load_file(fp: TextIO, strict: bool = True) -> list[Event]:
    """Read a whole trace and return events sorted by kernel timestamp.

    Per-CPU delivery can reorder records slightly, and sequence rules
    (e.g. "download then exec") depend on order, so sort once up front.
    """
    return sorted(read_jsonl(fp, strict=strict), key=lambda e: e.ts_ns)
