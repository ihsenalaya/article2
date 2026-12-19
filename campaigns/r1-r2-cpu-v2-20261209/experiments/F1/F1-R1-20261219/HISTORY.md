# Historical exec costs and event counts for R2.13

The historical F1 experiment measured **75.6935 µs of additional CPU time per launch** of `/bin/true` when the agent tracked its Pod. This contrast covers the launch and the associated system calls. F5 measured **11.3117 µs per launch** for a separate intervention on the execution hook. The two experiments have different baselines. Subtracting their estimates cannot identify a component of F1.

All figures below derive from four archived JSONL files at [v1.0.0](https://github.com/ihsenalaya/article2/tree/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4). The [source inventory](history/replay/sources.csv) records the commit, repository path, Git blob ID, SHA-256 digest and selected line range. Each input retains the file and network observations as published. Only the `exec` rows enter this analysis. The observations are separate from the new eight-condition blocks.

## F1 · Marginal cost of tracking in audit mode

The [30 paired records](history/raw/f1-paired-blocks.jsonl#L1-L30) contain 2,000 launches per condition and zero recorded operation errors over 120,000 attempts. Within each block the [historical driver](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/run-f1.sh#L28-L79) used a fresh Pod for each condition. The agent and tracepoints remained loaded. OFF used an untracked cgroup. ON used a policy bound to the workload cgroup, enabling the [tracepoint handlers](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/ebpf-agent/bpf/agent.bpf.c#L291-L368) to inspect operations and submit events. The recorded order places ON first in 17 blocks and OFF first in 13. The log preserves the realized order. The shell randomization seed is unavailable.

| Mean per launch | OFF | ON | Paired ON − OFF |
| --- | ---: | ---: | ---: |
| CPU time (µs) | 397.1686 | 472.8621 | 75.6935 |
| Elapsed time (µs) | 390.1176 | 465.2048 | 75.0872 |

The [paired CPU difference](history/replay/f1-summary.csv) has a 95% bootstrap interval of **73.9471 to 77.3088 µs**. [Block-level calculations](history/replay/f1-blocks.csv) divide each total in seconds by 2,000 and multiply by one million. The replay verifies both CPU values and their difference against the archived fields. The [generator's accounting](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/operator/cmd/perf-workload/main.go#L113-L148) adds user and system CPU time for the parent and its reaped children. The user-space agent runs separately. The saved totals cannot recover individual CPU components or separate path inspection, activity on associated calls and event submission.

The [environment record](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/environment.json) reports Kubernetes v1.30.14, Linux 6.8.0-1064-azure, a two-vCPU Azure worker and audit operation. All 30 pairs record Git revision `63f7cadf07afce38e34a8b2446627026234590c7`. The generator was an uncommitted addition at acquisition. The environment identifies the task09-v1 image, while the [later library](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/lib.sh#L18-L24) selects task13-mem. The [historical notes](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/exclusions.md#L54-L85) describe the original generator with unspecified standard streams. The [tagged source](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/operator/cmd/perf-workload/main.go#L41-L58) already contains the change to inherited streams. A recorded Git revision alone cannot prove binary equivalence. The [documented interruption](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/exclusions.md#L7-L26) occurred after completion of the 30 exec pairs.

## F3 · Two separate checks of incorporated events

Each tracked run completed 5,000 launches. The [first collection](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/run-f1-resume.sh#L69-L105) and the [later run](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/rerun-f3-fixed.sh#L15-L49) each allowed 35 seconds for evidence publication. Both records report `violation` in the conformance field.

| Recorded variant | Declared revision | Incorporated events | Events per attempt |
| --- | --- | ---: | ---: |
| [Original](history/raw/f3-event-drop-check.jsonl#L1) | `63f7cadf` | 95,008 | 19.0016 |
| [Inherited streams](history/raw/f3-event-drop-check-task12-fixed.jsonl#L1) | `badb7297` | 55,011 | 11.0022 |

The later run recorded 39,997 fewer events, a difference of 42.10% relative to the original. The [two aggregates](history/replay/f3-counts.csv) each sum multiple event classes. Their counts can include startup activity. Opening `/dev/null` for unspecified streams is one possible contributor. The runs used different builds and the [later campaign](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/summary.md#L81-L101) followed reprovisioning. With one run per variant, no paired inference or conversion of the count difference to CPU time is justified. The [historical extractor](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/lib.sh#L146-L173) supplied zeros for missing loss fields. The archived zeros alone cannot establish that the node lost no events.

## F5 · Separate BPF-LSM comparison

The [120 exec measurements](history/raw/raw_results.jsonl#L1-L120) comprise 30 blocks of four conditions with 2,000 launches each. All 240,000 attempts completed with zero recorded errors and no exclusions. The records share one Pod UID, cgroup 28899 and policy generation 1. The [environment](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/bpf_lsm_enforcement_overhead/environment.txt#L1-L33) describes a Standard_D2s_v7 worker, Linux 6.8.0-1064-azure and an active BPF-LSM. It records local additions to revision `330134e3`. The [setup](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/bpf_lsm_enforcement_overhead/scripts/setup.sh#L19-L48) selects task13-mem.

For this historical series alone, [C0](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/bpf_lsm_enforcement_overhead/README.md#L38-L65) detached the execution link. C1 included hook entry and the cgroup lookup. C2 added path and rule handling. C3 used the full authorization path after policy activation. The [order generator](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/bpf_lsm_enforcement_overhead/scripts/run_benchmark.py#L272-L284) shuffled C1–C3 and placed C0 first or last. Replaying the default acquisition seed 20260817 reproduces all 30 orders, including 16 blocks starting with C0. The timestamps in the [raw records](history/raw/raw_results.jsonl) mark individual observations and establish sequence. They do not measure launch durations.

| Historical F5 contrast | Mean paired CPU difference (µs) | 95% bootstrap interval (µs) |
| --- | ---: | ---: |
| C1 − C0 | 8.5133 | 5.0084 to 11.8465 |
| C2 − C1 | 0.4981 | −3.7110 to 4.4070 |
| **C3 − C0** | **11.3117** | **6.8715 to 15.9238** |
| C3 − C2 | 2.3004 | −2.7739 to 7.8875 |

The [F5 means](history/replay/f5-summary.csv) are 560.5808 µs for C0 and 571.8925 µs for C3. The [paired reconstruction](history/replay/f5-blocks.csv) uses the per-operation CPU values saved by the driver. This archive lacks the underlying cumulative CPU and elapsed-time readings. The benchmark mode is a cgroup setting consulted by both [execution](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/ebpf-agent/bpf/agent.bpf.c#L386-L423) and [file-open](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/ebpf-agent/bpf/agent.bpf.c#L458-L488) hooks. The intermediate contrasts therefore describe observed configuration changes. They cannot isolate the cost of a single instruction or determine the components of the new F1 audit experiment.

## Reproducing the historical estimates

Run from this directory with Python 3.12 and no additional packages. Preserve original file bytes on checkout. No network, Git client, VM or live benchmark is required for analysis.

```sh
python -B history.py
python -B -m unittest -q test_history
```

[history.py](history.py) verifies both digests per input, reconstructs all six CSV files and checks them byte for byte. To export another copy, run `python -B history.py --write ../f1-history-replay` with a fresh destination. The [tests](test_history.py) cover pairing, arithmetic, input integrity, run identities, ordering, exclusions and independent output reproduction.

For each historical contrast the bootstrap draws 30 paired block indices with replacement, computes the mean difference and repeats 10,000 times. It reports sorted means at one-based ranks 251 and 9,750. The [F1 analysis](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/experiments/performance/scripts/analyze.py#L36-L118) starts with exec and seed 20260814. The [F5 analysis](https://github.com/ihsenalaya/article2/blob/bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4/artifacts/bpf_lsm_enforcement_overhead/analyze.py#L132-L160) starts a separate stream with seed 20260817 and processes hook, map, enforcement and full-versus-map in sequence. Replaying the two earlier F5 contrasts before C3 − C0 is necessary to recover its published interval. The paired effect size divides the mean difference by its sample standard deviation and multiplies by `1 − 3 / (4 × (30 − 1) − 1)`. The repetition unit is a block within its own experiment. These historical intervals do not describe variation across worker machines.
