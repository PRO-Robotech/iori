# Exec tracing object

The embedded Linux amd64 object was qualified on Alpine kernel 6.12.115.
It requires kernel BTF, typed `sched_process_exec`, the task and task-file
iterators, and the `STATX_MNT_ID_UNIQUE` and pidfd interfaces.

Build from the `internal/workloadexec` directory with Ubuntu Clang
21.1.8 (6ubuntu1). Use a fixed debug directory to reproduce the embedded
object without relying on the repository checkout path.

```sh
clang-21 -target bpfel -mcpu=v3 -O2 -g -Wall -Wextra -Werror \
  -fdebug-compilation-dir=/tmp/iori-exec-witness-dev \
  -c bpf/exec_witness.bpf.c -o bpf/exec-witness.bpf.o
sha256sum bpf/exec-witness.bpf.o
```

The qualified object's SHA-256 is
`ee5ddd9590b0f65af402e880899a330552e2055f669324701d224a09c392d629`.
