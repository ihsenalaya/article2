# E78 results

Series E78-R2-20261218-B. Planned positions: 115; evaluable: 115; tries (retries included): 116 (retries: 1).

## E7 - cost of RuntimeGuard (C1 against C0), difference in %, mean over blocks and 95 % interval

| application | throughput | p50 latency | p99 latency | blocks |
|---|---|---|---|---|
| nginx | -7.3 [-17.5, +2.9] | +15.5 [+9.0, +22.1] | +106.4 [+71.4, +141.4] | 4 |
| postgres | -1.4 [-1.9, -0.9] | - | - | 4 |
| redis | +0.2 [-1.7, +2.1] | -1.8 [-9.8, +6.3] | +7.2 [+4.4, +10.1] | 4 |
| inference | -11.3 [-13.7, -9.0] | +19.2 [+17.3, +21.1] | +9.3 [+6.2, +12.3] | 4 |
| compile | -0.9 [-5.4, +3.6] | - | - | 4 |
| ALL | -4.1 [-7.1, -1.2] | - | - | 4 |

Throughput is requests/s (nginx, redis, inference), transactions/s (postgres) or builds/min (compile); a negative figure is a cost. Latency figures are percentage changes (a positive figure is slower).

## E8 - the common functions: throughput difference in %, all applications (mean of the five applications per block), 95 % interval

| comparison | difference | blocks |
|---|---|---|
| C1 (RuntimeGuard (all functions)) vs C0 (reference) | -4.1 [-7.1, -1.2] | 4 |
| C2 (RuntimeGuard (common functions)) vs C0 (reference) | -4.3 [-7.4, -1.2] | 4 |
| C3 (Tetragon 1.7.1) vs C0 (reference) | -0.2 [-3.9, +3.6] | 4 |
| C4 (KubeArmor 1.7.8) vs C0 (reference) | -8.0 [-11.6, -4.4] | 4 |
| C3 (Tetragon 1.7.1) vs C2 (RuntimeGuard (common functions)) | +4.7 [-0.6, +10.1] | 4 |
| C4 (KubeArmor 1.7.8) vs C2 (RuntimeGuard (common functions)) | -4.0 [-6.7, -1.3] | 4 |
| C4 (KubeArmor 1.7.8) vs C3 (Tetragon 1.7.1) | -7.6 [-11.3, -3.9] | 4 |

## Per application, throughput difference in %

| comparison | nginx | postgres | redis | inference | compile |
|---|---|---|---|---|---|
| C1 vs C0 | -7.3 [-17.5, +2.9] | -1.4 [-1.9, -0.9] | +0.2 [-1.7, +2.1] | -11.3 [-13.7, -9.0] | -0.9 [-5.4, +3.6] |
| C2 vs C0 | -7.7 [-21.3, +5.8] | -1.5 [-2.4, -0.7] | -0.5 [-1.1, +0.1] | -10.9 [-13.4, -8.4] | -1.0 [-6.4, +4.4] |
| C3 vs C0 | -2.2 [-16.4, +11.9] | -0.4 [-1.0, +0.3] | -0.4 [-1.3, +0.4] | +2.3 [-1.7, +6.2] | -0.1 [-4.7, +4.5] |
| C4 vs C0 | -2.1 [-13.1, +8.9] | -3.3 [-4.1, -2.6] | -0.7 [-2.4, +1.0] | -31.6 [-34.2, -29.1] | -2.4 [-5.7, +0.9] |
| C3 vs C2 | +6.7 [-15.8, +29.1] | +1.2 [-0.0, +2.4] | +0.1 [-0.3, +0.5] | +14.8 [+10.1, +19.6] | +0.9 [-1.9, +3.7] |
| C4 vs C2 | +6.5 [-6.0, +19.0] | -1.8 [-3.2, -0.4] | -0.2 [-1.5, +1.2] | -23.3 [-26.5, -20.0] | -1.4 [-3.6, +0.8] |
| C4 vs C3 | +0.7 [-14.9, +16.3] | -3.0 [-4.2, -1.7] | -0.2 [-1.8, +1.4] | -33.2 [-33.6, -32.7] | -2.3 [-5.2, +0.6] |

## Resources during the timed load (mean over slots)

| configuration | host busy | tool cores | tool memory (MiB) | application cores | slots |
|---|---|---|---|---|---|
| C0 reference | 0.466 | 0.0000 | 0.0 | 2.85 | 20 |
| C1 RuntimeGuard (all functions) | 0.490 | 0.1504 | 91.4 | 2.86 | 20 |
| C2 RuntimeGuard (common functions) | 0.491 | 0.1503 | 92.0 | 2.86 | 20 |
| C3 Tetragon 1.7.1 | 0.470 | 0.0071 | 149.5 | 2.87 | 20 |
| C4 KubeArmor 1.7.8 | 0.497 | 0.1224 | 177.4 | 2.92 | 20 |

## Do the three tools refuse the same operations? (probe slots, forbidden cases, outcomes over the five applications)

| case | C2 refused / effect / n.a. / witness | C3 refused / effect / n.a. / witness | C4 refused / effect / n.a. / witness |
|---|---|---|---|
| X1 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| X2 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| X3 | 5 / 0 / 0 / 0 | 0 / 5 / 0 / 0 | 0 / 5 / 0 / 0 |
| X4 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| F1 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| F2 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| F3 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| F4 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |
| F5 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 | 5 / 0 / 0 / 0 |

Controls (allowed program and harmless file, before and after the forbidden cases): C2: 20 ok, 0 refused, 0 witness failed; C3: 20 ok, 0 refused, 0 witness failed; C4: 20 ok, 0 refused, 0 witness failed.

Cells where the three tools gave the same outcome: 40 of 45.

## Sentinel probes in the performance slots (forbidden program and fake credential file, policy and after-load phases)

| configuration | slots | refused before effect | probes |
|---|---|---|---|
| C1 | 20 | 80 | 80 |
| C2 | 20 | 80 | 80 |
| C3 | 20 | 80 | 80 |
| C4 | 20 | 80 | 80 |
