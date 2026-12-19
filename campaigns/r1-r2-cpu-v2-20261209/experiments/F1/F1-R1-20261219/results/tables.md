# R2.13 · F1 audit-mode CPU decomposition

Across 30 complete blocks, 240 measurements recorded **480,000 attempts**, 480,000 completions and 0 errors. Each trial attempted 2,000 launches of `/bin/true`. Each block supplies all eight generator and configuration combinations.

Each estimate is a mean in microseconds per attempt followed by a pointwise 95% bootstrap interval. The CPU measure sums user and system time for the generator and its reaped children. It excludes the agent's own user-space CPU. Elapsed time is reported separately. All attempts contribute to the denominator, including failed launches.

## Trial conditions

Original leaves child streams unspecified. Inherited passes all three standard streams from the parent. In C0 the agent and tracepoints remain active and the tested cgroup lacks a configuration. C1 adds path reading and rule evaluation for `execve`. C2 adds associated calls, including `open` and `openat`. C3 adds event construction, reservation and submission to the ring buffer.

| Generator | Mode | Attempts | Completed | Errors | CPU (µs) | Elapsed (µs) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Original | C0 | 60,000 | 60,000 | 0 | 318.219 [316.330, 320.207] | 316.187 [314.314, 318.180] |
| Original | C1 | 60,000 | 60,000 | 0 | 318.668 [316.080, 321.611] | 316.972 [314.161, 320.125] |
| Original | C2 | 60,000 | 60,000 | 0 | 319.116 [317.287, 321.173] | 316.984 [315.129, 319.055] |
| Original | C3 | 60,000 | 60,000 | 0 | 355.084 [353.103, 357.207] | 350.837 [348.291, 353.672] |
| Inherited | C0 | 60,000 | 60,000 | 0 | 306.149 [303.378, 309.325] | 305.492 [302.783, 308.533] |
| Inherited | C1 | 60,000 | 60,000 | 0 | 305.795 [303.876, 307.880] | 305.150 [303.267, 307.183] |
| Inherited | C2 | 60,000 | 60,000 | 0 | 306.838 [304.511, 309.481] | 306.187 [303.732, 308.862] |
| Inherited | C3 | 60,000 | 60,000 | 0 | 330.878 [328.438, 333.641] | 327.084 [324.537, 329.943] |

## Within-block differences

| Generator | Quantity | Difference | CPU (µs) | Elapsed (µs) |
| --- | --- | --- | ---: | ---: |
| Original | execve | C1 - C0 | 0.448 [-2.501, 3.351] | 0.785 [-2.344, 3.890] |
| Original | Associated calls | C2 - C1 | 0.448 [-3.389, 4.172] | 0.012 [-3.912, 3.842] |
| Original | Event emission | C3 - C2 | 35.968 [33.164, 38.765] | 33.853 [30.662, 37.198] |
| Original | Total | C3 - C0 | 36.865 [34.120, 39.715] | 34.650 [31.568, 37.876] |
| Inherited | execve | C1 - C0 | -0.353 [-3.950, 2.911] | -0.342 [-3.925, 2.986] |
| Inherited | Associated calls | C2 - C1 | 1.043 [-1.762, 3.864] | 1.037 [-1.755, 3.854] |
| Inherited | Event emission | C3 - C2 | 24.040 [20.697, 27.207] | 20.896 [17.485, 24.155] |
| Inherited | Total | C3 - C0 | 24.729 [20.678, 28.541] | 21.591 [17.583, 25.465] |
| Both | Stream effect | original total - inherited total | 12.135 [7.480, 16.485] | 13.059 [8.196, 17.740] |

Within all 60 block and generator combinations the three CPU increments sum exactly to C3 − C0 before rounding. The same identity holds for elapsed time. The allocation of cost depends on the order in which features enter C1, C2 and C3. Confidence limits for the total come from the total in each sampled block. Summing separate confidence limits would ignore covariance.

The stream effect subtracts the inherited C3 − C0 overhead from the original C3 − C0 overhead. The interval lies above zero, supporting lower CPU overhead with inherited streams in these blocks.

The historical F1 estimate of 75.69 µs per launch provides context. The new decomposition uses the measured totals in these blocks. F5 uses a distinct BPF-LSM reference and contributes no term. Separate profiling counts alone cannot allocate CPU time to individual system calls.

## Reproduction and figure caption

The [bootstrap specification](bootstrap.json) records the seed 20261219. Each of 10,000 replicates samples 30 whole blocks with replacement. All contrasts and conditions share each draw. Intervals use the 2.5th and 97.5th percentiles with linear interpolation. The 30 blocks are the statistical units. No multiplicity adjustment was applied.

The [trial order](trials.csv) maps block and position to measurement ID and raw counter deltas. The [paired records](blocks.csv) list positive and negative source IDs for every difference. The [condition summaries](cells.csv) and [contrast summaries](estimates.csv) also report sample standard deviations, medians and ranges.

**Figure F1.** Mean CPU increments per attempted execution in audit mode. Markers give means across 30 blocks and horizontal lines give pointwise 95% whole-block bootstrap intervals. The final row shows the difference between the two total overheads. Positive values on that row favor inheritance. All plotted values are available in [estimates.csv](estimates.csv).

![F1 CPU increments and stream effect](summary.svg)

[Print figure](summary.pdf)
