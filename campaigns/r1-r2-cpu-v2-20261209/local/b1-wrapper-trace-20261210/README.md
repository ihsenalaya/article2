# Local validation of the B1 wrapper trace

The historical B1 records show 26 more file observation events than the generator's own count at each tested rate. The archived wrapper introduced a startup gate and a linger period. The source of the historical offset remains unresolved. [Historical account](../../../../artifacts/experiments/observation-completeness/summary.md).

This software validation compiled the unchanged historical `rate-gen`, ran it on an ordinary temporary fixture, and independently traced open and exec system calls for the launcher and its children. The tracer counted all 100 fixture opens reported by the generator. It also captured four off-target open attempts during generator startup, three of which succeeded. These calls were outside the fixture denominator. The temporary path below replaces the original local scratch path in the archived trace. [Trace](local-wrapper-trace.log), [generator output](local-wrapper-workload.log), [counts and versions](trace-validation.json).

The local environment uses BusyBox 1.30.1 on WSL with a shortened linger. The archived Dockerfile uses BusyBox 1.36. The local diagnostic recorded system calls and supplied zero measurements of Azure eBPF events, ring-buffer loss or the original 26-event offset.

The first command mistakenly invoked the temporary release file as a program and did not launch the generator. The corrected command shifts the gate argument before starting the generator explicitly. [Original validation error](tool-validation-first.log).

```sh
archive=artifacts/experiments/observation-completeness/scripts
work=$(mktemp -d)
CGO_ENABLED=0 go build -trimpath -o "$work/rate-gen" "$archive/rate-gen/main.go"
printf '%s\n' 'RuntimeGuard benign file-rate fixture' > "$work/fixture.txt"
strace -f -qq -ttt -e trace=execve,open,openat,openat2 -s 256 -o "$work/local-wrapper-trace.log" \
  /usr/bin/busybox sh -c 'gate=$1; shift; while [ ! -f "$gate" ]; do /usr/bin/busybox sleep 0.2; done; "$0" "$@"; /usr/bin/busybox sleep 0.2' \
  "$work/rate-gen" "$work/local-gate" "$work/fixture.txt" 100 1 > "$work/local-wrapper-workload.log" 2>&1 &
wrapper=$!
sleep 1
touch "$work/local-gate"
wait "$wrapper"
rg -F "\"$work/fixture.txt\"" "$work/local-wrapper-trace.log" | rg -c ' open(at|at2)?\('
cat "$work/local-wrapper-workload.log"
```
