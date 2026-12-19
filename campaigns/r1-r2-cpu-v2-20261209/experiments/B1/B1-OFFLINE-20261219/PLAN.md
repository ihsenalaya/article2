# B1 | Reference design and archived equivalents

This is a retrospective comparison index dated 19 December 2026. No measurement was launched. [The 40 reference cells](results/plan40.csv) represent the original eight offered rates with five repetitions per rate, each with a ten-second measurement window. The order of the rows is for lookup. It does not reconstruct the order of execution.

## What already exists

The revised [Series C protocol](../../../protocol/B1-R2-20261218-C/README.md) and [actual frozen roster](../../../protocol/B1-R2-20261218-C/slots.csv) use ten levels and three repetitions at each. That design also has six mixed positions and nine attribution positions. The [attempt register](results/attempts.csv) checks the selected attempt against the recorded classification. Only finalized positions in the rate series can match this reference index.

| Requested opens per second | Original cells | Same level and repetition in C | Without that match |
| ---: | ---: | ---: | ---: |
| 100 | 5 | 3 | 2 |
| 1,000 | 5 | 3 | 2 |
| 5,000 | 5 | 0 | 5 |
| 10,000 | 5 | 3 | 2 |
| 20,000 | 5 | 0 | 5 |
| 50,000 | 5 | 3 | 2 |
| 100,000 | 5 | 3 | 2 |
| Unpaced | 5 | 3 | 2 |
| **Total** | **40** | **18** | **22** |

The six common levels each have three accepted observations. The two other original levels were absent from Series C. Four additional levels in Series C contribute another twelve observations to its own design. Neither those twelve nor the six mixed cases or nine controls substitute for a different reference cell. A value of zero in the frozen rate field designates unpaced load. It is separate from zero target attempts in attribution control A1.

## Eligibility and scope

A nominal correspondence checks the offered level and repetition and the archived receipt for a ten-second run. The review also checks Pod and container identity, source seals and recorded policy generations. The 18 correspondences are not a declaration of full experimental equivalence. In particular Series C used a worker with user space confined to two CPUs. The actual design remains complete at 45 positions. The 22 unmatched cells measure a difference between designs. They do not form an automatic rerun order.

For any later comparison, retain the exact image and generator versions, CPU allocation, policy identity, workload duration, load receipt, measurement boundaries and contemporaneous counters. Report missing final counters as unavailable. Keep calibration, rejected attempts and replacements in separate records. Record paths and syscall outcomes when attributing opens to individual files. Preserve all sources and never correct an observation by subtracting a constant.
