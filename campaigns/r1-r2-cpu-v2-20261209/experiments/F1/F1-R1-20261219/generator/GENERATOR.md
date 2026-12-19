# F1 sequential execution generator

This Linux/amd64 command implements the two generator conditions in R2.13, the F1 reprise in block B6. It uses the sequential execution path from `operator/cmd/perf-workload/main.go` as its reference. One process performs one batch. The caller selects the observation configuration C0 through C3 outside this process and keeps the executable, host, kernel, cgroup constraints, environment and parent descriptors comparable within each block.

## Local checks and build

Run these commands from this directory on Linux with Go 1.27.5. The module uses only the standard library. The local controls run 100 children per variant. They contribute no formal observations.

```sh
export CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
go version
go test -count=1 ./...
go vet ./...
go build -trimpath -buildvcs=false -o /tmp/f1-generator .
sha256sum /tmp/f1-generator
/tmp/f1-generator --variant=original --n=100
/tmp/f1-generator --variant=inherited --n=100
```

Both options are mandatory. The only other accepted count is `--n=2000`, used for each timed configuration in the paired design. The caller must put the process in its dedicated cgroup before execution. Use the same binary for both variants. Retain the host's default Go scheduler and garbage collector settings throughout. The generator does not change affinity, process priority, garbage collection, environment, filesystem mounts or cgroup membership.

## Execution and measurement

Each iteration constructs `exec.Command("/bin/true")` without arguments and waits for `Run` to return before the next iteration. In `original`, all three stream fields retain their nil values. In `inherited`, the generator assigns its open standard input, output and error descriptors to the corresponding fields. This is the only variant-dependent operation. File opens induced by the standard library are part of the treatment. Their count requires separate profiling.

The generator allocates the child PID array before the first CPU sample. Each attempt copies the PID already available from the completed command into its array position, with zero reserved for an absent process. Both variants perform the same bookkeeping. The loop performs no per-child clock reads, resource accounting probes or log writes.

The first pair of `getrusage` calls samples the process and its waited children, in that order. Two Linux `clock_gettime(CLOCK_MONOTONIC)` calls delimit the loop. A second pair of `getrusage` calls follows in the original order. Thus CPU samples include the boundary clock reads, while elapsed time excludes the CPU probes. Only after these samples does the generator read `/proc/self/cgroup`, obtain the inode of the corresponding directory under `/sys/fs/cgroup`, and encode the result. Go or operating system startup activity can precede the loop. Associate external observations with the worker clock window and the cgroup, using PIDs as additional evidence.

## Raw record and replay

The program writes one JSON object followed by a newline for a valid invocation. A successful batch exits with status 0. Status 1 indicates an execution, accounting, identity or output failure. Preserve the record and exit status for diagnosis. If the record is available, `failure` identifies the stage that failed. Invalid arguments produce usage on standard error and exit status 2 before measurement.

| Fields | Interpretation |
|---|---|
| `variant`, `n`, `target`, `concurrency` | Input condition, requested count, fixed executable and sequential worker count of one |
| `go_version`, `gomaxprocs`, `pid` | Runtime version, effective scheduler limit and generator PID |
| `cgroup_path`, `cgroup_id` | Post-batch unified path and inode as seen from the host cgroup namespace. The orchestrator independently checks placement. |
| `clock`, `start_ns`, `end_ns`, `wall_ns` | Worker-local monotonic timestamps and their difference in nanoseconds. Compare timestamps only within the same host boot. |
| `before`, `after` | Four raw cumulative CPU readings in integer microseconds for each boundary |
| `self_user_us`, `self_sys_us`, `children_user_us`, `children_sys_us` | At the root, each value equals the corresponding `after` reading minus `before`. Children include waited processes. |
| `attempted`, `completed`, `errors`, `child_pids` | Attempts, successful exits, errors and child identifiers in attempt order. Failed attempts remain in the batch. |

For a complete formal record require success, 2,000 attempts, 2,000 completions, no errors, a positive elapsed interval and four nonnegative CPU deltas. Verify the raw differences and the child array against the batch count before analysis. The CPU cost in microseconds per operation is the sum of the four deltas divided by `attempted`. Elapsed microseconds per operation equal `wall_ns / (1000 × attempted)`. These process-scoped counters exclude independent agent processes. External profiling, F5 and local controls are separate from the eight timed measurements in each block.
