# Azure Tetragon projected-fixture retry

The [first Tetragon pass](../protected-load-20261209T2108Z/) sustained the offered workload and exported no file-open record for the projected file. This retry retained the same worker, image, target paths, TCP port, workload rate and windows. In the pilot comparator, the file observation used a suffix match for the fixture's file name on the selected workload Pods. The restricted file rule kept its original equality selector and action. The export retained up to 30 backups of 10 MB each. [Original policy](../protected-load-20261209T2108Z/qualification/tetragon/comparison-tetragon-policy.json), [retry policy](qualification/tetragon/comparison-tetragon-policy.json), [rendered chart](tetragon-rendered.yaml.gz).

The pre-window positive control resolved the mounted file to `/validation/..2026_12_09_21_31_47.4152959574/expected.txt`. The trace used this mounted Kubernetes ConfigMap on the same image. [Resolved path](qualification/tetragon/comparison-file-resolved.json), [positive read](qualification/tetragon/comparison-file-positive.json).

The ten Pods completed 16,200 of 16,200 scheduled operations in 180 s at 90.00 operations/s. The independent TCP listener reported 7,201 accepts across both phases and the positive check. [Replay](tetragon-replay.json), [binned throughput](tetragon-throughput.csv), [figure](tetragon-throughput.pdf).

The retained export records matched 10 workload Pods. There were 73,554 file-open, 7,943 exec and 7,812 connect LSM posts bound to the measured Pod and container identities. These counts cover the export, including retained pre-window and post-window records. [Export inventory](qualification/tetragon/comparison-tetragon-export-files.json), [compressed journal](qualification/tetragon/comparison-tetragon-events.jsonl.gz), [identity replay](protection-observations.json).

The operational result and retained event coverage concern the configured synthetic workload. The complete functional matrix and the formal paired cost comparison remain pending. The retry contributes zero formal repetitions.

The VM teardown is recorded in the deallocation journal and the independent final Azure power states. [Session](session.json), [deallocation](deallocation.jsonl), [Azure power states](final-power-state.json).

Reproduce the command in the [preceding pilot](../protected-load-20261209T2108Z/README.md) with `--tetragon-workload-bundle`, this run's rendered manifest, and the original workload bundle. Use a new private session directory and omit the replacement-agent bundle and the separate clock auxiliary. Replay with `azure/replay_reference_load.py --condition tetragon` and `azure/replay_protection_observations.py`.

The combined descriptive table and cumulative distribution use the reference and RuntimeGuard windows from the preceding records and the Tetragon window from this retry. Each batch executes one program, reads the fixture and connects to the private TCP listener. The right panel shows the slowest tenth of completed batches. [Combined table](candidate-load-with-retry.csv), [batch-duration figure](mixed-batch-times.pdf).

## File observation and export multiplicity

The pre-window `cat` command returned the expected fixture bytes from a single Pod. Its one recorded process identity appears in 1,145 file-open export lines, of which 367 are byte-distinct. The ten workload Pods completed 7,200 fixture reads across the stabilization and measurement phases. Their file-open export holds 73,554 lines on the projected paths, with 43,393 byte-distinct lines. The raw export was retained in full after namespace selection. A distinct line can still describe the same workload operation. These records establish projected-file observation and leave per-operation attribution unresolved. [Positive read](qualification/tetragon/comparison-file-positive.json), [multiplicity replay](export-multiplicity.json), [journal](qualification/tetragon/comparison-tetragon-events.jsonl.gz).

Replay the multiplicity counts without rewriting the event journal.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
q="$camp/azure/qualification-20261209"
record="$q/tetragon-load-retry-20261209T2127Z"
prior="$q/protected-load-20261209T2108Z"
replay=$(mktemp -d)
python3 "$camp/azure/replay_protection_observations.py" --record "$record" \
  --export-multiplicity --out "$replay/export-multiplicity.json"
cmp "$record/export-multiplicity.json" "$replay/export-multiplicity.json"
python3 "$camp/azure/summarize_candidate_load.py" --reference "$q/reference-load-20261209T1945Z" \
  --protected "$prior" --tetragon "$record" --out "$replay/candidate-load-with-retry.csv"
cmp "$record/candidate-load-with-retry.csv" "$replay/candidate-load-with-retry.csv"
python3 "$camp/azure/plot_candidate_batches.py" --reference "$q/reference-load-20261209T1945Z" \
  --protected "$prior" --tetragon "$record" --out "$replay/mixed-batch-times.pdf"
```

The outer command session ended after the workload and scoped deallocation had completed. The driver retained the workload verdict and Azure teardown journal. A separate Azure CLI query recovered the independent final power state. [Completed session](session.json), [outer exit](driver-exit.txt), [recovery record](driver-error.txt).

## Temporal attribution of the file records

The archived workload logged the start and end of all 7,200 fixture reads. The replay uses the median of 40 UTC and monotonic clock pairs from worker A to express the exported Tetragon timestamps on the worker's monotonic clock. The offset pairs span 5.960 µs. It matches records by Kubernetes UID, container ID, process, fixture path, and the unique non-overlapping read window with the specified margin. The margin is a sensitivity parameter. It does not establish a bound on the observer's timestamp error or on its export delay.

| Margin per side | Read windows with records | Read windows with multiple records | Assigned records | Unassigned records |
|---|---:|---:|---:|---:|
| 0 µs | 7,196 | 1,461 | 73,531 | 23 |
| 100 µs | 7,199 | 1,461 | 73,548 | 6 |
| 1 ms | 7,200 | 1,461 | 73,554 | 0 |
| 5 ms | 7,200 | 1,461 | 73,554 | 0 |

At 1 ms the largest read window contained 2,251 lines. The single pre-window `cat` process had 1,145 lines carrying 366 timestamps within 6.851 µs. Repeated emission is consistent with the residual LSM output described upstream. The archived export has no ring-buffer delivery timestamps or internal sensor counters to identify the stage responsible for the additional lines. The proposed upstream fix remained open when checked on 10 December 2026. A reconstructed read count cannot recover the CPU incurred by the observer or the exporter. [Replay summary](fixture-attribution.json), [per-attempt CSV](fixture-attribution-attempts.csv), [Tetragon issue](https://github.com/cilium/tetragon/issues/5237), [proposed upstream fix](https://github.com/cilium/tetragon/pull/5460).

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
record="$camp/azure/qualification-20261209/tetragon-load-retry-20261209T2127Z"
replay=$(mktemp -d)
python3 "$camp/azure/replay_tetragon_fixture_attribution.py" --record "$record" \
  --out "$replay/fixture-attribution.json" --attempts-csv "$replay/fixture-attribution-attempts.csv"
cmp "$record/fixture-attribution.json" "$replay/fixture-attribution.json"
cmp "$record/fixture-attribution-attempts.csv" "$replay/fixture-attribution-attempts.csv"
```
