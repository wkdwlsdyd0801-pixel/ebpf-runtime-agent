# Reproducible, unprivileged run of every README number that needs no root:
#   docker build -t ebpf-runtime-agent .
#   docker run --rm ebpf-runtime-agent
# WHY no BPF here: loading BPF needs CAP_BPF/CAP_PERFMON on the host kernel,
# which a reproducibility container should not ask for. The live sensor is
# exercised in CI (ci/ci.yml, job `live`) on a throwaway VM instead.
FROM ubuntu:24.04

# gcc + make: JSON encoder self-test and the syscall microbenchmark.
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc make libc6-dev python3 python3-pip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /lab
COPY requirements-dev.txt .
# Pinned test dependency; Ubuntu 24.04's system Python needs the PEP 668 override.
RUN python3 -m pip install --no-cache-dir --break-system-packages -r requirements-dev.txt

COPY . .

# Unprivileged user: the attack scenarios refuse root, and nothing here needs it.
RUN useradd --create-home lab && chown -R lab /lab
USER lab

# Tests + accuracy/throughput/Falco-coverage/overhead -> /lab/results/*.csv
CMD ["make", "-f", "build.mk", "repro"]
