# Independent first-execution observation

Build from ebpf-agent with Linux amd64, Go 1.25, cgroup v2 and the
repository-pinned cilium/ebpf module. Let obs denote this directory.

    export CGO_ENABLED=0
    go test -count=1 -trimpath "$obs"/*.go
    go build -trimpath -buildvcs=false -o "$out/rg-observer" "$obs"/{main,kernel,simulate}.go
    "$out/rg-observer" -simulate allow -out "$out/positive"
    "$out/rg-observer" -simulate deny  -out "$out/negative"

Both simulations trace a dedicated child of the observer. The positive
executes a benign utility. The negative exits after the initial stop.
Both require an observed leader exit. They do not exercise vLLM or prove
that a GPU assignment is genuine.

An optional isolated calibration on a Linux host with existing BPF
permissions exercises both kernel tracepoints against a private child.
It installs a PID filter in the current PID namespace before the usual
leaf check, including on WSL with nested PID namespaces. No event outside
that child is logged. The links are closed before the child is reaped.

    go test -c -trimpath -buildvcs=false -o "$out/observer-child.test" "$obs"/*.go
    RG_OBSERVER_OWN_CHILD=yes "$out/observer-child.test" -test.run '^TestPrivateKernelChild$' -test.v -test.timeout=15s

## Held container

Run in the host PID and cgroup namespaces. If the deployment restricts
later BPF loads, attach before activating those protections. An observer
running in a foreign PID namespace cannot substantiate the host PID.
Use a new private directory per attempt and a deadline within the lease.
The process stays in the foreground.

    rg-observer -out "$private" -seconds 900

Wait for attached.json. The event selector initially matches no cgroup.
After the OCI process reaches its verified pre-start barrier, atomically
publish target.json in this directory with the observed integer fields
PID, LeafID and StartTicks. The absolute cgroup v2 Path is optional. For
direct invocation with a known held process, supply -pid PID -id LeafID
-ticks StartTicks instead. Never arm on a Pod parent. The observer checks
the executable, process start time, cgroup inode and exclusive pending
PID before and immediately after arming.

Verify ready.json against the held runtime identity, including boot,
PID, start ticks, executable and leaf. Require the container to remain
in its technical created state before submitting a permit. The original
NVIDIA hooks have already completed. Preserve the controller record
establishing ordering. The observer does not itself control the barrier.

The kernel tracepoints record successful exec events and exits for this
leaf. Time is worker CLOCK_MONOTONIC. File names come from linux_binprm
using the running kernel's BTF. The collector does not capture arguments,
keys, payloads or user input. A bounded non-evicting hash holds up to
32,768 records. Collisions, truncation, read failures and insertion
failures contribute to the drop count. Raw files remain private.

Keep the observer alive through retirement. Require a zero exit and
complete=true, simulated=false in result.json. The leaf must have
disappeared, the leader must have exited exactly once, generated and
recorded counts must equal the events.jsonl row count, and dropped
must equal zero. Recheck every event against the boot, leaf and interval.
A missing result or observer timeout is inconclusive.

A complete trace can still describe an unexpected application start.
Evaluate that outcome separately. For this frozen image the first
workload exec is /usr/bin/python3.12 with the independently verified
/opt/rg-dispatch.py command. A kernel exec by itself does not identify a
Python import, prove GPU computation or imply a KBS release. Positive
observations require the actual signed launch path and attributed batch
outputs. A negative observation requires the explicit signed denial,
verified withdrawal, no successful exec, no key and no inference.
