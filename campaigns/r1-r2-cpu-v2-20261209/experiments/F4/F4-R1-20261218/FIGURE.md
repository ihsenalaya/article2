# Reading the F4 summary

[figure_f4.py](figure_f4.py) renders the 48 qualified trials from the two CSV files written by [f4_compare.py](f4_compare.py). From this directory, the following commands test the figure using temporary synthetic fixtures and render the assembled study. Replace the two paths with the actual metrics and destination directories. The SVG is self-contained and requires no plotting library.

```sh
python -B -m unittest -q test_figure_f4
python -B figure_f4.py PATH_TO_METRICS PATH_TO_DESTINATION
```

Calling `write_figure(metrics_dir, output_dir)` from Python writes and returns the path to `summary.svg`. The output directory may already exist. The function refuses to replace an existing figure.

## Reading the upper panels

Each worker count refers to concurrency inside the generator. The CPU setting is the number of logical CPUs available to user space on the same eight-vCPU VM. CPUs 0 and 1 are two hardware threads of one core. Kubernetes still sees eight CPUs. No comparison between native VM sizes follows from the figure.

Each row contains one trial per block, ordered vertically. Hollow points designate untracked Pods and filled points designate tracked Pods. The agent runs in audit mode in both conditions. The short vertical mark shows the arithmetic mean across blocks. The horizontal scales are linear, with ticks set separately for each endpoint.

- **A** gives CPU microseconds per attempted execution. It includes the workload generator and its reaped children. Failed attempts stay in the denominator.
- **B** gives completed operations per elapsed second. Each trial contributes one rate with equal weight in the mean.

Values printed next to the plots are rounded. The SVG titles retain each point's slot and full numerical value. Consult `trials.csv` for the attempt IDs and counts. The renderer checks the full roster, distinct attempts, UIDs and output hashes, outcome totals and both numerators and denominators. Raw acquisition and identity checks belong to the separate qualification step.

## Reading the lower panels

Panels **C** and **D** retain the units of A and B. The first two rows subtract the two-CPU value from the eight-CPU value at fixed tracking status. The next two rows subtract OFF from ON at fixed affinity. Each difference uses two trials in the same block and at the same concurrency.

The renderer recomputes all 80 rows in `paired.csv`, including the counts, and displays the 32 CPU and throughput contrasts. Each cell gives the mean of three within-block differences. The interval adds and subtracts 4.30265273 times their sample standard deviation divided by the square root of three. Identical differences yield coincident endpoints under this formula. They do not establish an absence of population variability. With only three blocks on one host, intervals are descriptive. No adjustment for multiple comparisons is applied.
