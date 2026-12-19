# A3 · Policy readiness to release

The 15 series cover 305 Pod starts. 305 have measurable margins. Together with the 110 A1–A2 measurements, the cooperative sample contains 415 margins. All distributions below use A3 alone.

All durations are in milliseconds. Each pooled row uses individual Pods from five series. A dash indicates an undefined statistic. See a3_pods.csv for missing fields and reasons. No valid duration is excluded on magnitude.

## All starts

The total runs from readiness to release. Pre-check delay counts only time after readiness. Its median uses strictly positive delays. The residual starts once both readiness and checking have occurred. Its denominator includes zero pre-check delays.

| Pods | Rep. | Total n / starts | Total median | Total p95 | Paired n | Pre > 0 n | Positive median | Residual median | Residual p95 | Total > 1 s n |
|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | All | 5 / 5 | 62.098 | 95.914 | 5 | 0 | — | 62.098 | 95.914 | 0 |
| 10 | All | 50 / 50 | 61.033 | 3670.922 | 50 | 15 | 2771.990 | 45.605 | 96.385 | 13 |
| 50 | All | 250 / 250 | 8702.413 | 19742.417 | 250 | 199 | 10585.511 | 26.595 | 115.548 | 195 |
| 1 | 1 | 1 / 1 | 64.539 | 64.539 | 1 | 0 | — | 64.539 | 64.539 | 0 |
| 1 | 2 | 1 / 1 | 13.874 | 13.874 | 1 | 0 | — | 13.874 | 13.874 | 0 |
| 1 | 3 | 1 / 1 | 103.757 | 103.757 | 1 | 0 | — | 103.757 | 103.757 | 0 |
| 1 | 4 | 1 / 1 | 47.793 | 47.793 | 1 | 0 | — | 47.793 | 47.793 | 0 |
| 1 | 5 | 1 / 1 | 62.098 | 62.098 | 1 | 0 | — | 62.098 | 62.098 | 0 |
| 10 | 1 | 10 / 10 | 64.118 | 2967.407 | 10 | 3 | 2536.358 | 53.480 | 69.014 | 2 |
| 10 | 2 | 10 / 10 | 3118.673 | 4050.878 | 10 | 8 | 3187.807 | 29.831 | 196.395 | 8 |
| 10 | 3 | 10 / 10 | 49.888 | 89.616 | 10 | 0 | — | 49.888 | 89.616 | 0 |
| 10 | 4 | 10 / 10 | 36.731 | 96.385 | 10 | 0 | — | 36.731 | 96.385 | 0 |
| 10 | 5 | 10 / 10 | 90.477 | 2769.167 | 10 | 4 | 2498.514 | 46.852 | 90.889 | 3 |
| 50 | 1 | 50 / 50 | 9879.242 | 19100.288 | 50 | 45 | 10425.953 | 19.410 | 163.884 | 44 |
| 50 | 2 | 50 / 50 | 10468.175 | 20881.101 | 50 | 42 | 11066.951 | 21.686 | 70.948 | 42 |
| 50 | 3 | 50 / 50 | 9922.479 | 20757.176 | 50 | 43 | 12309.424 | 25.071 | 99.469 | 41 |
| 50 | 4 | 50 / 50 | 4975.777 | 16047.612 | 50 | 36 | 7850.439 | 38.388 | 235.025 | 35 |
| 50 | 5 | 50 / 50 | 7710.779 | 18367.261 | 50 | 33 | 12013.033 | 40.311 | 106.519 | 33 |

## Margins strictly over one second

The count over one second uses all measurable margins. Other columns use paired Pods in this subset. The residual share divides summed residual time by summed total time for these same Pods. A longer pre-check delay means that it exceeded the residual.

| Pods | Rep. | Over 1 s / valid | Paired n | Pre > 0 n | Longer pre n | Residual median | Residual p95 | Residual max | Residual > 1 s n | Residual share % |
|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | All | 0 / 5 | 0 | 0 | 0 | — | — | — | 0 | — |
| 10 | All | 13 / 50 | 13 | 13 | 13 | 21.256 | 166.633 | 285.681 | 0 | 1.846 |
| 50 | All | 195 / 250 | 195 | 195 | 195 | 22.218 | 125.957 | 416.478 | 0 | 0.369 |
| 1 | 1 | 0 / 1 | 0 | 0 | 0 | — | — | — | 0 | — |
| 1 | 2 | 0 / 1 | 0 | 0 | 0 | — | — | — | 0 | — |
| 1 | 3 | 0 / 1 | 0 | 0 | 0 | — | — | — | 0 | — |
| 1 | 4 | 0 / 1 | 0 | 0 | 0 | — | — | — | 0 | — |
| 1 | 5 | 0 / 1 | 0 | 0 | 0 | — | — | — | 0 | — |
| 10 | 1 | 2 / 10 | 2 | 2 | 2 | 17.886 | 19.131 | 19.269 | 0 | 0.610 |
| 10 | 2 | 8 / 10 | 8 | 8 | 8 | 52.006 | 216.236 | 285.681 | 0 | 2.322 |
| 10 | 3 | 0 / 10 | 0 | 0 | 0 | — | — | — | 0 | — |
| 10 | 4 | 0 / 10 | 0 | 0 | 0 | — | — | — | 0 | — |
| 10 | 5 | 3 / 10 | 3 | 3 | 3 | 33.267 | 42.100 | 43.081 | 0 | 1.190 |
| 50 | 1 | 44 / 50 | 44 | 44 | 44 | 18.656 | 192.793 | 416.478 | 0 | 0.407 |
| 50 | 2 | 42 / 50 | 42 | 42 | 42 | 20.832 | 39.242 | 47.275 | 0 | 0.187 |
| 50 | 3 | 41 / 50 | 41 | 41 | 41 | 21.866 | 61.564 | 106.108 | 0 | 0.236 |
| 50 | 4 | 35 / 50 | 35 | 35 | 35 | 37.533 | 233.948 | 297.146 | 0 | 0.833 |
| 50 | 5 | 33 / 50 | 33 | 33 | 33 | 29.440 | 106.808 | 111.867 | 0 | 0.387 |

## Where the pre-check delay falls for margins over one second

Each interval bounds a stage median among paired Pods with both lifecycle events. Only the portion after readiness and before checking enters each stage. The stage medians need not sum to the median pre-check delay. Bounds describe timestamp uncertainty. They do not measure sampling uncertainty.

| Pods | Rep. | Staged n / paired | Before creation | Creation to start | Start to first check |
|---:|:---:|---:|---:|---:|---:|
| 1 | All | 0 / 0 | — | — | — |
| 10 | All | 13 / 13 | [2956.938674, 2956.940674] | [45.079, 45.083] | [15.141315, 15.143315] |
| 50 | All | 195 / 195 | [10582.895999, 10582.897999] | [57.908, 57.912] | [15.288505, 15.290505] |
| 1 | 1 | 0 / 0 | — | — | — |
| 1 | 2 | 0 / 0 | — | — | — |
| 1 | 3 | 0 / 0 | — | — | — |
| 1 | 4 | 0 / 0 | — | — | — |
| 1 | 5 | 0 / 0 | — | — | — |
| 10 | 1 | 2 / 2 | [2858.717255, 2858.719255] | [35.175, 35.179] | [17.9389165, 17.9409165] |
| 10 | 2 | 8 / 8 | [3118.529958, 3118.531958] | [48.585, 48.589] | [11.23282, 11.23482] |
| 10 | 3 | 0 / 0 | — | — | — |
| 10 | 4 | 0 / 0 | — | — | — |
| 10 | 5 | 3 / 3 | [2621.468172, 2621.470172] | [39.208, 39.212] | [21.295765, 21.297765] |
| 50 | 1 | 44 / 44 | [10825.846156, 10825.848156] | [43.918, 43.922] | [13.1898395, 13.1918395] |
| 50 | 2 | 42 / 42 | [11010.715271, 11010.717271] | [51.8005, 51.8045] | [12.5508965, 12.5528965] |
| 50 | 3 | 41 / 41 | [12597.725954, 12597.727954] | [57.908, 57.912] | [14.356173, 14.358173] |
| 50 | 4 | 35 / 35 | [7960.3288, 7960.3308] | [57.174, 57.178] | [18.129934, 18.131934] |
| 50 | 5 | 33 / 33 | [11909.196583, 11909.198583] | [98.929, 98.933] | [22.919464, 22.921464] |

## Startup within the launcher for margins over one second

Where the entry to main was recorded, split the post-readiness portion of the last stage again. The first interval ends at main entry. The second runs up to the first check and includes client initialization. Both columns report medians.

| Pods | Rep. | With entry / staged | Start to main | Main to first check |
|---:|:---:|---:|---:|---:|
| 1 | All | 0 / 0 | — | — |
| 10 | All | 13 / 13 | [14.449448, 14.451448] | 0.270 |
| 50 | All | 195 / 195 | [14.625693, 14.627693] | 0.329 |
| 1 | 1 | 0 / 0 | — | — |
| 1 | 2 | 0 / 0 | — | — |
| 1 | 3 | 0 / 0 | — | — |
| 1 | 4 | 0 / 0 | — | — |
| 1 | 5 | 0 / 0 | — | — |
| 10 | 1 | 2 / 2 | [16.45655, 16.45855] | 1.482 |
| 10 | 2 | 8 / 8 | [11.025615, 11.027615] | 0.263 |
| 10 | 3 | 0 / 0 | — | — |
| 10 | 4 | 0 / 0 | — | — |
| 10 | 5 | 3 / 3 | [18.486305, 18.488305] | 0.318 |
| 50 | 1 | 44 / 44 | [12.650564, 12.652564] | 0.329 |
| 50 | 2 | 42 / 42 | [11.947333, 11.949333] | 0.313 |
| 50 | 3 | 41 / 41 | [13.697598, 13.699598] | 0.333 |
| 50 | 4 | 35 / 35 | [17.845529, 17.847529] | 0.294 |
| 50 | 5 | 33 / 33 | [22.596618, 22.598618] | 0.404 |
