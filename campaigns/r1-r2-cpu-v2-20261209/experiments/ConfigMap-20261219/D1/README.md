# D1 functional repeat on 19 December 2026

All 20 planned RuntimeGuard pairs were observed. One admission pilot and a separate [interrupted calibration](interrupted/README.md) are excluded. Both Pods in each pair used the same Pod name and distinct identities, each with its own placement.

| Observation | A to A | A to B |
| --- | ---: | ---: |
| Identity changed | 10/10 | 10/10 |
| Both allowed reads returned the expected 34 bytes | 10/10 | 10/10 |
| Active, verified policies in both states | 10/10 | 10/10 |
| Signed linkage to both policies | 10/10 | 10/10 |
| Both reports name the measured container cgroup | 3/10 | 5/10 |
| Report names the measured container cgroup, individual states | 9/20 | 14/20 |
| Applied list includes the measured container cgroup | 20/20 | 20/20 |

No state displayed the ConfigMap size error or the associated rejection label. All 40 worker report signatures verified. The report was sampled before the allowed read. It does not attest that read. These observations concern authorized operations after settling. The original Tetragon arm and the question of startup protection are outside this repeat.

[Protocol](../PLAN.md) · [Per-pair results](results/pairs.csv) · [Per-state results](results/states.csv) · [Report details](results/runtimeguard.csv) · [Clock samples](results/clocks.csv) · [Reservation](results/reservations.csv) · [Closure](results/closure.json) · [Vector PDF](results/summary.pdf)

![D1 functional outcomes by repetition](results/summary.svg)
