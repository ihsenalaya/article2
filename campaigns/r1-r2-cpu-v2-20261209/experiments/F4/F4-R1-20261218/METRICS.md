# F4 · Offline CPU and throughput checks

## Measurement scope

R2.7 §3 calls for three repeats at each combination of two CPU profiles, two observation conditions and four concurrency levels. The [draft roster](roster.csv) fixes 1,500 execution attempts per worker. The planned 48 trials contain 270,000 attempts in total. The repetition unit is a trial. Neither a goroutine nor an individual launch is a separate replicate.

The [corrected generator](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/operator/cmd/perf-workload/main.go) has Git blob ID `3817042b242c03d7c86ff71f1cbadf6b50ba5236`. The [single worker](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/operator/cmd/perf-workload/main.go#L155-L222) and [concurrent aggregate](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/operator/cmd/perf-workload/main.go#L291-L343) use different JSON schemas. Preserve the exact stdout bytes of each invocation. The historical shell summaries discard the fields needed for this audit.

The fixed-count operation starts the external executable `/bin/true` via Go's `exec.Command(...).Run()`, inheriting the standard streams. A successful return counts as a completion. A failed launch or nonzero exit counts as an error. The Go result provides counts without individual error causes. Keep the executable, image and build digests, exact command, stdout, stderr, exit status, duration, attempt ID, Pod UID, node identity and profile evidence together. Do not pass `--run-id`, `--role`, pacing or effect-observation options to this fixed-count path. Those options select a different output mode.

The driver takes two sets of cumulative CPU readings around **one process-wide interval**. Each set combines user times from `RUSAGE_SELF` and `RUSAGE_CHILDREN`, and likewise combines system times. The children included are those already waited for. At concurrency above one, the initial reading precedes goroutine creation and the final reading follows the wait for every worker. Local worker CPU fields are explicitly null. Wall time is the generator's own elapsed time with Go's monotonic clock. CPU and elapsed-time reads are sequential, with small differences in interval endpoints. The separate RuntimeGuard agent's user-space CPU is outside this measurement.

## Replay contract

Call `from f4_metrics import validate` and then `validate(raw, concurrency, n_per_worker=1500)`. Supply the planned integer concurrency and count from the independent roster. The input is one stdout JSON object as bytes, text or a decoded Python dictionary. Prefer the original bytes so duplicate keys and concatenated outputs can be detected. Store harness metadata separately. The optional count override is for a separately identified pilot. The command-line interface accepts a local stdout file.

```sh
python -B -m unittest -v test_f4_metrics
python -B f4_metrics.py "$STDOUT_FILE" --concurrency "$CONCURRENCY"
```

[The validator](f4_metrics.py) returns one normalized dictionary with the following fields.

| Output | Definition and source |
| --- | --- |
| `op`, `concurrency`, `n_per_worker` | Fixed `exec`, planned worker count c ∈ {1, 2, 4, 8}, planned per-worker attempts n. |
| `attempts` | A = c × n. Require `total_attempts` = A on the aggregate. Check every worker's `n` and `class_counts.exec.attempted`. |
| `completed` | C = sum of `n_completed`. Match `class_counts.exec.succeeded` per worker and `total_ops` on the aggregate. |
| `errors` | E = sum of `n_errors`. Match each class error count and the aggregate `total_errors`. Require C + E = A. |
| `wall_seconds` | W > 0 from the top-level result. Each worker's duration must fit within W. |
| `cpu_user_seconds`, `cpu_sys_seconds` | U and S, the top-level CPU deltas across the common interval. |
| `cpu_total_seconds` | T = U + S. CPU seconds may exceed wall seconds when workers execute concurrently. |
| `cpu_us_per_attempt` | 1,000,000 × T / A. Compare with `usec_per_op_cpu_total` at c = 1 or `usec_per_attempt_cpu_total` at c > 1. Errors stay in the denominator. |
| `attempts_per_second` | A / W. The field `ops_per_second` on a worker also uses attempts. |
| `completed_per_second` | C / W, the throughput endpoint for R2.7. The field `agg_ops_per_second` uses completions. |

The checker requires the exact CPU-denominator labels of the corrected generator, unambiguous worker indices, matching worker and aggregate counts, finite nonnegative CPU times and agreement of all derived rates and costs. Counts are exact integers. The relative floating-point tolerance is 10⁻¹² with zero absolute tolerance. The RSS fields describe high-water marks and can carry a failed-read sentinel of −1. Their arithmetic is checked separately. No memory measure contributes to CPU cost.

A consistent record with operation errors remains evaluable, including zero completions. Missing CPU readings, non-null per-goroutine CPU, malformed JSON, absent workers, mismatched totals and changed schemas raise `ValueError` or produce CLI exit code 2. Preserve each attempt and investigate the cause before any technical repeat. Keep original stdout and any independently usable observations even if one metric fails validation. The checker validates internal consistency. Independent provenance must establish the actual binary, arguments, executable, user-space CPU confinement, observation state and successful completion of the driver. The JSON reports combined CPU deltas only. Recovery of individual cumulative readings or independent confirmation of interval placement requires additional evidence.

## Interpretation

Compare CPU profiles within the same concurrency, observation state and block. Compare ON and OFF at the same profile and concurrency. Keep CPU cost and achieved completions per second separate. In the [historical harness](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/performance/scripts/lib.sh) OFF denotes an untracked cgroup with the agent still present. Verify both the loaded audit programs and the presence or absence of the target cgroup binding. The two-thread profile uses the existing eight-vCPU worker. Retain the actual SMT topology, effective affinities and service exceptions.

The [historical provenance table](https://github.com/ihsenalaya/article2/blob/1da5ef67c206fa003764fdded601aa2b0839d746/campaigns/r1-r2-cpu-v2-20261209/historical/f4-cpu-provenance.csv) flags 18 of 24 historical CPU estimates affected by overlapping process-wide intervals. Preserve the observed throughput series. Withdraw affected CPU values, including 4.35 ms per operation, and dependent comparisons. Dividing by concurrency cannot reconstruct the common interval. Keep the six historical single-worker observations within their historical scope.

All fixtures in [test_f4_metrics.py](test_f4_metrics.py) are synthetic and exist only in the tests. This preparation reports no new benchmark results.
