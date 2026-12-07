"""rtagent: user-space half of an eBPF runtime-security agent.

The kernel side (bpf/*.bpf.c, loaded by a small libbpf program) only
*collects* process, network and file events into a ring buffer and prints
them as JSON lines.  Everything that decides "is this an attack?" lives here
in plain Python, so detection rules can be unit-tested and replayed from
recorded traces without root, a BPF-capable kernel or CI privileges.
"""

__version__ = "1.0.0"
