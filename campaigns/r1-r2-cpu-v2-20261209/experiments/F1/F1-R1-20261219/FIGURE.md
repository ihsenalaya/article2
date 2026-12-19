# F1 · Reproducing the paired analysis and print figure

The [analysis](f1_analysis.py) accepts the 240 primary measurements after acquisition review. The [drawing code](figure.py) uses the same nine CPU estimates as the tables. The [registered order](roster.csv) and [acquisition protocol](README.md) define the population. Pilots, technical exclusions, separate profiling measurements and the historical F1 and F5 series do not enter these estimates.

## Input and accounting

Call `f1_analysis.analyze(rows, dest)` with one dictionary per measurement and a destination directory. The directory can contain unrelated files. The function refuses to replace an output file. Inputs are integer block number and position, generator variant, mode, unique measurement ID, integer outcome counts, elapsed nanoseconds and four integer CPU deltas in microseconds. The required field names are in `f1_analysis.FIELDS`.

The function validates the complete design, unique identifiers and positions, nonnegative counters, positive elapsed time and the equality of completions plus errors to 2,000 attempts. Checking correspondence with the randomized order, identity of the deployed code and provenance of each counter belongs to the acquisition replay. Every accepted block contributes its eight rows. Large values, negative paired differences and measured errors are retained.

The generator's user and system CPU time comes from `RUSAGE_SELF`. Reaped children contribute user and system CPU time through `RUSAGE_CHILDREN`. Divide the sum of the four deltas by 2,000. Divide the elapsed monotonic nanoseconds by 2,000,000 to obtain microseconds per attempt. These denominators include unsuccessful attempts. The observation agent's user-space CPU is outside the measurement.

## Reading the files

| Output | Observational unit | Content |
| --- | --- | --- |
| `trials.csv` | 240 measurements | Recorded order, source ID, counts, CPU deltas, elapsed time and normalized values |
| `cells.csv` | Eight conditions | Outcome totals and distributions of trial-level CPU and elapsed time per attempt |
| `blocks.csv` | Nine paired contrasts in each of 30 blocks | Positive and negative source ID lists, signed integer deltas and normalized differences |
| `estimates.csv` | Nine contrasts | Means, 95% intervals, sample standard deviations, medians and extrema for CPU and elapsed time |
| `bootstrap.json` | One common resampling scheme | Seed, draw count, index checksum and interval definition |
| `tables.md` | Complete study | Tables, interpretation of the generator effect, caption and figure links |
| `summary.svg`, `summary.pdf` | One vector figure in two formats | Original and inherited increments, totals and paired generator effect |

For each point in the figure, match its `variant` and `contrast` to `estimates.csv`, then use the same fields in `blocks.csv` to recover 30 differences. The positive and negative ID lists are JSON arrays. Join these IDs to `attempt` in `trials.csv`. The eight condition means are descriptive. Each contrast estimate and its interval come from within-block differences. In particular, the stream effect uses the original total minus the inherited total within each block.

Each component depends on the specified order of the C0 to C3 configurations. The sum of C1 − C0, C2 − C1 and C3 − C2 must equal C3 − C0. This equality is checked on the integer CPU and elapsed deltas for both generators in each block. It is also checked separately for each of the four CPU sources. The stream effect is cross-checked against the four signed endpoint terms. Variability in the three increments can be correlated. The interval for their total uses the direct total in each block.

## Bootstrap

The statistical unit is a complete block. A local Python `random.Random(20261219)` instance supplies 10,000 rows of 30 indices using `randrange(30)` with replacement. Index 0 denotes block 1. The same row applies to all eight conditions, both time measures and all nine contrasts, preserving the pairing. Randomization of acquisition order uses a different seed in [plan.py](plan.py).

Concatenating the indices as 300,000 unsigned bytes gives SHA-256 `6c2d489d3c3b53802f60069f65df5c77a8086cb83e3cb39d1ec9249194e7b7b2`. Each replicate averages over 30 sampled blocks. The point estimate is the mean of the 30 original values. Pointwise percentile limits use 2.5% and 97.5% with linear interpolation at zero-based ranks 249.975 and 9749.025. The calculation sorts integer sums and interpolates before converting units. Reported digits in the figure and Markdown are rounded for display. A confidence interval containing zero does not establish equivalence.

## Offline replay

The tested environment uses Python 3.12.14 and ReportLab 4.4.9. The exporter embeds ReportLab's own Bitstream Vera regular and bold fonts. It uses deterministic PDF metadata and records the source SVG SHA-256 in the PDF subject. The 180 mm wide PDF has selectable text of at least 7.28 points. Circles, diamonds and a square distinguish the two variants and the effect in monochrome. The vertical zero line marks the null difference.

| Bundled font | SHA-256 |
| --- | --- |
| `Vera.ttf` | `c4c45690b345435b2cba52ecabe275f05e49b389b39fe68ad03afbb551288d3d` |
| `VeraBd.ttf` | `cc037385e4d55bfde89b13e03091ee93bf40c0c52ddd391ff031ab276f13b8e9` |

Run `python -B -m unittest -q test_analysis` from the directory containing the analysis module. Tests use synthetic inputs in temporary folders. For a numerical replay from published counter deltas, set `source` to the directory containing `trials.csv` and run the following Python code from the module directory. This second check starts with accepted deltas. The acquisition replay must independently establish those inputs from the archived records.

```python
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import f1_analysis as f

source = Path("results")
with (source / "trials.csv").open(encoding="utf-8", newline="") as stream:
    rows = list(csv.DictReader(stream))
for row in rows:
    for key in ("block", "position", *f.COUNTS, *f.CPU, "wall_ns"):
        row[key] = int(row[key])
with TemporaryDirectory() as work:
    output = Path(work)
    f.analyze(rows, output)
    for name in f.OUTPUTS:
        if (source / name).read_bytes() != (output / name).read_bytes():
            raise ValueError(name)
```
