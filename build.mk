# build.mk - build the BPF object and the libbpf loader.
#   make -f build.mk            # build/rtagent.bpf.o + build/rtagent_loader
#   make -f build.mk selftest   # JSON encoder only: needs just a C compiler
#   make -f build.mk repro      # no root: tests + every non-root result in results/
#   sudo ./build/rtagent_loader -d 10 -o events.jsonl
#
# Dependencies (Ubuntu/Debian): clang llvm libbpf-dev libelf-dev zlib1g-dev
# No bpftool/vmlinux.h needed: bpf/rtagent.bpf.c declares its own CO-RE stubs.
# LIBBPF_INC can point at a libbpf checkout's headers instead of the system ones.

CLANG   ?= clang
CC      ?= cc
OUT     := build
ARCH    := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
# Debian keeps asm/types.h under a multiarch dir that clang -target bpf does not search.
MULTIARCH := /usr/include/$(shell uname -m)-linux-gnu
LIBBPF_INC  ?=
LIBBPF_LIBS ?= $(shell pkg-config --libs libbpf 2>/dev/null || echo -lbpf -lelf -lz)
INC := $(if $(LIBBPF_INC),-I$(LIBBPF_INC)) -Ibpf

# -g is mandatory: it emits the BTF/.BTF.ext that CO-RE relocations need.
BPF_CFLAGS := -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -Wall $(INC) -I$(MULTIARCH)
CFLAGS     ?= -O2 -g -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong

.PHONY: all bpf loader selftest test repro clean

all: bpf loader

bpf: $(OUT)/rtagent.bpf.o
loader: $(OUT)/rtagent_loader
selftest: $(OUT)/jsonl_selftest

$(OUT):
	mkdir -p $@

$(OUT)/rtagent.bpf.o: bpf/rtagent.bpf.c bpf/events.h | $(OUT)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

$(OUT)/rtagent_loader: loader/rtagent_loader.c loader/jsonl.c loader/jsonl.h bpf/events.h | $(OUT)
	$(CC) $(CFLAGS) $(INC) loader/rtagent_loader.c loader/jsonl.c -o $@ $(LIBBPF_LIBS)

$(OUT)/jsonl_selftest: loader/jsonl.c loader/jsonl.h bpf/events.h | $(OUT)
	$(CC) $(CFLAGS) -DJSONL_MAIN loader/jsonl.c -o $@

PYTHON ?= python3

# Unprivileged test suite (loader/BPF tests skip themselves without clang+libbpf).
test:
	$(PYTHON) -m pytest -q

# One-command reproduction of every README number that needs no root.
# Seeds are fixed inside the scripts, so reruns change only timing columns.
repro: test
	$(PYTHON) scripts/bench_accuracy.py --rounds 50
	$(PYTHON) scripts/bench_throughput.py
	$(PYTHON) scripts/falco_compare.py predict --variants
	$(PYTHON) scripts/bench_overhead.py --sensors none$(if $(shell command -v strace),$(comma)strace)

comma := ,

clean:
	rm -rf $(OUT)
