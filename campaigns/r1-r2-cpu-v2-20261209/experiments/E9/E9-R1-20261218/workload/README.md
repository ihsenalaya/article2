# E9 workload and node observations

The workload reuses the B1 target and event-counter layout. Each application container runs the same static Linux program. The program opens `/etc/hostname` read-only and closes each successful descriptor. It never writes to the target. Its own output directory is writable, unique to one physical Pod and mounted at `/data`. The control files are outside the target directory. The explicit test argument changes only the output directory.

## Local build and verification

Run in this directory on Linux amd64 with GCC, static libc and Python 3.10 or later. Set `BUILD` to an existing private build directory. The version 2 build used GCC 12.2.0 in the local `golang:1.25-bookworm` image with networking disabled. Its SHA-256 is `c503a16bc7a04a9fbd8741d2ba8cfa06427c19587a5f10b08c3ab47d02dafa54`. Local tests capture real generator stdout and wrap it with synthetic CRI headers. They create no Pods. The counter parser and agent identity checks use synthetic inputs. Live counter availability must be checked separately on each active worker.

```sh
gcc -std=c11 -O2 -Wall -Wextra -Werror -static -Wl,--build-id=none -o "$BUILD/generator-v2" generator.c
sha256sum "$BUILD/generator-v2"
E9_GENERATOR="$BUILD/generator-v2" E9_TEST_PROCS=150 python3 -B test_workload.py -v
```

## Load schedule

Supply one JSON document on stdin to each `worker_load.py` command, containing an array `pods` of objects with `name` and zero-based global `index`. The worker must have one fresh directory `/var/tmp/rg-e9/run/<name>` per Pod before the generator starts. The full roster at the coordinator must cover exactly the indices 0 through N−1 across participating workers. An optional `boot_id` rejects a stale request.

1. `ready` returns the boot ID, observations of the worker clock and each generator's receipt. Check `ok` and all indices. While idle each generator polls file existence once per second.
2. `prepare` also requires the integer fields `population`, `rate`, `start_ns`, `warmup_s`, `duration_s` and `tail_s`. Population and rate are aggregate values, including in the two-worker condition. Each worker receives the planned start of the measurement in its own CLOCK_MONOTONIC domain. Submit well before warmup, allowing time to verify `armed` for every generator using `ready`. A conflicting plan cannot replace the original.
3. After the tail, `collect` requires the top-level `namespace` and the Kubernetes `uid` in each Pod entry. It reads `/var/log/pods/<namespace>_<name>_<uid>/probe/0.log` on this node. Validate `ok` and retain error records. Repeating this read leaves the files intact. A structurally complete record can include failed opens and scheduled slots missed under pressure.
4. `stop` signals only the supplied directories. Use it after exporting and checking the raw records. The generator stays alive after the tail to allow verification.

Version 2 retains the `ready.json`, `plan.json`, `armed.json` and `stop` controls. During policy updates, the first build could terminate when writing its measurements to regular files. This build sends each second to container stdout with prefix `E9SECOND` and one final `E9DONE` record. The target path, open flags, timing and accounting of refusals are unchanged. Keep both versions' attempts separate. The collector accepts complete CRI stdout records in order, preserving the original per-second objects and final counters under `seconds` and `done`. It also records the log path, SHA-256 and ordered CRI timestamps for provenance. CRI timestamps never determine window membership. Missing, partial, duplicated, rotated or malformed telemetry fails validation. Anomalous log text is retained in `cri.raw` when available.

Let R be the integer number of offered opens per second and N the requested population. Number nominal operation slots k from zero at the start of warmup. Slot k belongs to Pod index k mod N and has absolute deadline origin + floor((k + 0.5) × 10⁹ / R) ns. This rule spreads the remainder across different Pods in successive seconds, including for N = 150. It preserves the aggregate offer even if an index is missing. In that case the coordinator must account for the unserved share. The generator sleeps until its next deadline and catches up only within the same nominal second. A slot still pending at the next second is missed. A late wakeup never shifts later deadlines.

Each row describes one half-open local interval [start_ns, end_ns). Second zero begins the measurement. Negative indices refer to warmup. Tail indices start at duration_s. The first and last timestamp describe call starts. The final return timestamp follows the last close or failed open. These three fields are zero when no call started. A call crossing a boundary belongs to its start second. `max_lag_ns` measures the largest lateness of an attempted call. The generator keeps its output stream open throughout the workload and flushes once per second. Its own opens at setup and shutdown can appear in the wider node counter interval.

For each second, offered equals attempted plus missed. Successful opens equal attempted minus failed. The errno histogram counts failed opens. Close errors are separate. A missing row remains missing. Summing successes over a common interval establishes per-Pod activity independently of agent reports. The analysis must additionally check the Pod UID, placement, uninterrupted execution, readiness, active policy, cgroup and signed evidence.

## Worker resource and event counters

Run `python3 worker_stats.py --probe` with the worker's administrative observation privileges. The probe checks the counter map and identifies the process retaining its file descriptor. It reads the v2 Pod cgroup where available, including both the agent and Pod overhead as in B1. The optional `--agent-pid` and `--map-id` restrict discovery. Normal collection takes `--start-ns`, `--warmup-s`, `--duration-s`, `--tail-s` and an unused `--output` filename. Start before warmup. Save both stdout and the JSONL file.

The JSONL series contains one reading per boundary, including the final one. Compute measurement deltas between indices zero and duration_s, using the observed elapsed worker time. The stdout summary contains separate readings before warmup and two seconds after the tail. Each observation includes the worker boot, process start ticks, Pod cgroup path, read timestamps and any errors. Linux node CPU jiffies follow the order in /proc/stat. The total is the sum of the first eight fields, excluding duplicated guest time. For a busy fraction subtract idle and I/O wait from that total before division. Node memory fields use KiB. Agent memory uses bytes. Agent CPU usage is cumulative in microseconds.

The B1 per-CPU array contains generated, emitted, dropped and LSM hook entry counts. Explicit zeros are retained. Failed reads carry errors. Key reads are separate, so check generated = emitted + dropped on differences between the quiescent outer readings and preserve any discrepancy. The node-wide totals can contain operations outside the application target. Never label their difference from attempted target opens as loss. Measure losses directly from the dropped counter and record the time span of its read.
