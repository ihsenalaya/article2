# A3 · Reading and reproducing the release margins

The [acquisition plan](README.md) defines five series at each concurrency level on worker A. The [roster](roster.csv) covers 305 primary starts. [Analysis](a3_analysis.py) and [rendering](figure.py) use those starts only. Historical A3, pilots, collection retries and superseded attempts remain separate. The revised cooperative count adds the 110 retained A1 and A2 observations to the number of measurable A3 margins.

## Analysis input

Call `a3_analysis.analyze(rows, dest)` with a list of 305 dictionaries and a destination directory. The command `python -B a3_analysis.py rows.json output` accepts the same list as a UTF-8 JSON array. Use a fresh directory to protect earlier results. The function rewrites its seven named outputs and leaves unrelated files intact.

| Fields | Meaning |
| --- | --- |
| `concurrency`, `repetition` | Integers in {1, 10, 50} and {1, 2, 3, 4, 5} |
| `attempt`, `uid`, `generation`, `boot_id` | Selected series identifier, unique Pod UID, expected integer policy generation and worker boot identifier |
| `tp_ns`, `ts_ns`, `tr_ns` | Readiness, first check immediately after client setup, and release decision |
| `created_ns`, `started_ns` | Launcher container creation and start, each a time or a closed interval `[low, high]` |
| `main_ns` | Optional measured time of entry into launcher `main` |
| `name`, `reason` | Optional Pod name and collection note |

All times are nonnegative integer nanoseconds in the same worker `CLOCK_MONOTONIC_RAW` domain. A missing event is `null`. Do not mix in civil time, timestamps from another machine or probe offsets. Before reduction, the acquisition replay establishes the selected attempt, the timestamp bounds, and the correspondence of Pod, container, readiness record, launch log and expected generation. Multiple reads of one log represent one start. A row is still required for a Pod with missing events. The analysis rejects duplicate UIDs, inconsistent series size or identity, reversed intervals and impossible event order. Such conflicts require review of the source records.

## Estimands and denominators

For each Pod let `p` denote readiness, `s` the first check and `r` the release decision. The total margin is `T = r − p`. The pre-check delay is `W = max(0, s − p)`. The residual is `R = r − max(p, s)`. Every complete record must satisfy `W + R = T` in integer nanoseconds. Readiness may precede creation or follow the first check. In the latter case the entire margin is residual.

- `n_requested` counts Pod rows. `n_available` counts measured totals. A missing readiness or release excludes that total. The selector for a long margin is strictly `T > 1,000,000,000 ns`. `n_long` always uses `n_available` as denominator.
- `n_total` counts measured totals within the selected population. `n_decomposed` counts paired records with all three timestamps. Missing `s` alone leaves the total usable. Residual statistics and counts of residuals over one second use paired records.
- `n_pre_positive` counts pairs with `W > 0`. The pre-check median uses these positive values only. `n_pre_gt_residual` counts pairs with `W > R`.
- `residual_share_pct` is `100 × ΣR / ΣT` over the same paired records. This is a fraction of summed time. Each Pod's contribution depends on the duration of its margin. A zero denominator gives no estimate.
- `n_stages` counts pairs with both container events. `n_main` counts this subset with a measured entry into `main`. Stage statistics retain zero contributions.
- Among these pairs, `n_ready_before_cgroup` counts strictly positive lower bounds on the time before execution cgroup creation. The bounds on `before_creation_share` divide the respective sums by the sum of total margins for these same pairs. These additional descriptive columns were added during collection, after position 12. They do not affect enrollment.

Each level pools individual Pods across the five series. The median and p95 use linear interpolation at zero-based ranks `0.50 × (n − 1)` and `0.95 × (n − 1)`, following the original [percentile convention](https://github.com/ihsenalaya/article2/blob/v1.0.0/artifacts/experiments/closure/scripts/analyze.py). Reported quantiles are descriptive. Pods in one series share load and can be dependent. No latency threshold removes observations. Empty estimates appear as blank CSV cells or dashes.

## Localizing the pre-check delay

Use the physical order creation ≤ start ≤ main entry ≤ first check ≤ release where available. First intersect the event bounds with this order. The original container bounds remain in the per-Pod file. Define `f(t) = min(W, max(0, t − p))`. This operation counts only the part of a stage that falls between readiness and the first check. Let `[a, b]` and `[c, d]` be the projected creation and start intervals after applying `f` to their endpoints.

| Stage | Lower end | Upper end |
| --- | ---: | ---: |
| Before container creation | `a` | `b` |
| Creation to start | `max(0, c − b)` | `d − a` |
| Start to first check | `W − d` | `W − c` |

When the intervals overlap, creation and start can coincide. A recorded main entry `m` further splits the final stage. Its portion from entry to the first check is `max(0, s − max(p, m))`. Subtract this exact quantity from each bound of the final stage to obtain the portion from start to entry. The entry-to-check interval includes client setup and any other launcher work or scheduling delay during that period. These observations locate elapsed time without isolating a single cause.

The median lower and upper endpoints bound each stage median. The intervals reflect timestamp uncertainty. They provide no sampling confidence level. The three stage durations sum to `W` for any fixed feasible event pair. Different stages can attain their bounds for different event pairs. Bounds and medians cannot in general be added.

## Files and figure caption

| Output | Content |
| --- | --- |
| `a3_pods.csv` | One row per UID with identity, original timestamps and bounds, missing fields, reason, total, components and stage intervals in ns |
| `a3_levels.csv` | Pooled summaries for 1, 10 and 50 concurrent Pods |
| `a3_series.csv` | One summary per series, indexed by concurrency, repetition and attempt |
| `a3_long.csv` | Three pooled and 15 series summaries for margins strictly over one second |
| `tables.md` | Per-level and per-series results, including the main-entry split for long margins |
| `summary.svg`, `summary.pdf` | One vector figure in two formats |

**Policy readiness to release under concurrent starts.** Panel A reports measured totals, positive pre-check delays and residuals. The residual count also gives the number of decomposable margins. Panel B shows the frequency of margins over one second and partitions the summed time for paired observations in this subset. Panel C gives the corresponding median time spent in each pre-check stage after readiness. Both container events are required for panel C. Dark bars extend to the lower bound and pale extensions reach the upper bound. Bracketed labels round outwards. When no margin exceeds one second, panels B and C explicitly show the full population and the long-margin counts remain visible.

## Reproduction checks

Run `python -B -m unittest -v test_analysis` here. Tests generate inputs in memory and render only under temporary directories. The interval test compares analytical limits to exhaustive feasible event pairs on a small integer grid. Other tests cover the strict one-second boundary, missing events, temporal order, optional entry times, denominator changes and byte equality after reversing the input.

The tested environment uses Python 3.12.14 and ReportLab 4.4.9. The 180 mm PDF embeds the bundled Bitstream Vera regular and bold fonts. It uses deterministic metadata and records the source SVG SHA-256 in the PDF subject. The SVG uses text and vector primitives. No raster files or network requests enter the export.

To reproduce the seven files from the per-Pod timestamps, point `source` to their directory and run the code below from the analysis directory. This check starts at the selected observations. Independent replay of the archived acquisition records is needed to verify their provenance.

```python
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import a3_analysis as a3

source = Path("results")
with (source / "a3_pods.csv").open(encoding="utf-8", newline="") as stream:
    rows = list(csv.DictReader(stream))
for row in rows:
    for key in ("concurrency", "repetition", "generation", "tp_ns", "ts_ns", "tr_ns", "main_ns"):
        row[key] = int(row[key]) if row[key] else None
    for event in ("created", "started"):
        a, b = (row[f"{event}_{side}_ns"] for side in ("lo", "hi"))
        row[event+"_ns"] = [int(a), int(b)] if a else None
with TemporaryDirectory() as work:
    output = Path(work)
    a3.analyze(rows, output)
    for result in output.iterdir():
        if result.read_bytes() != (source / result.name).read_bytes():
            raise ValueError(result.name)
```
