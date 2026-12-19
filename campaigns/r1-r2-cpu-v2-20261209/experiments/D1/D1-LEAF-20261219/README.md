# D1-LEAF • Workload-level evidence after Pod replacement

**20/20 study pairs complete. The signed identifier matched the independently measured workload cgroup in all 40 states.** The workload was first in the applied list 18 times and second 22 times. All 22 second-position observations matched. The test therefore exercised both orders. One calibration pair is kept separately.

| Endpoint | Recreate on A | Replace on B | Total |
| --- | ---: | ---: | ---: |
| Changed Pod, container and cgroup identities | 10/10 | 10/10 | 20/20 |
| Both policies active and verified | 10/10 | 10/10 | 20/20 |
| Both signed reports linked to their policies | 10/10 | 10/10 | 20/20 |
| Both reports name the measured workload cgroup | 10/10 | 10/10 | 20/20 |
| Direct matches by state | 20/20 | 20/20 | 40/40 |
| Direct matches when the workload appears second | 14/14 | 8/8 | 22/22 |
| Measured workload in the applied list | 20/20 | 20/20 | 40/40 |
| Valid worker signatures | 20/20 | 20/20 | 40/40 |
| Authorized reads returning the expected 34 bytes | 20/20 | 20/20 | 40/40 |
| ConfigMap size errors | 0 | 0 | 0 |

## Interpretation for the paper

> We evaluated workload-scoped signed evidence in 20 Pod replacement pairs, equally split between same-worker and cross-worker replacement. In all 40 states, the signed cgroup identifier agreed with an independent node-local observation of the running workload. This included all 22 states where the workload was second in the policy's applied list. All 40 reports verified and linked to active policies. All authorized marker reads returned the expected content.

The [original aggregate series](../../../review/D1/D1-ATTRIBUTION-20261219/README.md) recorded 23/40 direct matches. It remains a distinct implementation and cohort. The [correction](agent/workload-evidence.patch) adds an opt-in reporting scope for one running regular container. It resolves the workload by Pod UID and full container ID before selecting both its counters and the signed identifier. It preserves the tracked policy set. The test is a functional attribution check for this configuration. Reports precede the marker reads. No startup or denial comparison is inferred.

## Records and verification

[Registered conditions](PLAN.md) · [Study pairs](results/pairs.csv) · [All study states](results/states.csv) · [Signed report details](results/runtimeguard.csv) · [Observed order by repetition](attribution/order.csv) · [Attribution crosswalk](attribution/states.csv) · [Clock intervals](results/clocks.csv) · [Closure](results/closure.json) · [PDF](results/summary.pdf)

The source and roster used on the VMs were fixed at [f1a940562](https://github.com/ihsenalaya/article2/tree/f1a940562f43b8c70c7385fc3a69529ef22e5779/campaigns/r1-r2-cpu-v2-20261209/experiments/D1/D1-LEAF-20261219). All 528 requested clock exchanges were recorded and usable. The widest selected monotonic offset interval was 361,789 ns. The offline clock checker was corrected after collection because it interpreted the initial deployment receipt as a second admission. The power and progress records show one admission and no resume. The checker requires admission, before, during and after each batch, and closure. No observation or timestamp changed.

The [reservation](results/reservations.csv) contains one collection, one restoration and four confirmed deallocations. The [restoration receipt](sessions/20261219T122223Z-split/restored.json) checks the original three template hashes, the restored agent images and the controller. The workload option was enabled only for this run. The two workers may retain an inactive cached image. The private placement archive was separately checked for all 40 study decisions and two calibration decisions.

Use the [D1 replay environment](../../ConfigMap-20261219/REPRODUCE.md) and run these commands from this directory. They verify the public evidence without Azure access. The first regenerates the outputs in a temporary directory, checks the manifest and compares the attribution results. The second recounts the states and compares CSV denominators. The [agent recipe](agent/build.sh) documents the separate Linux rebuild from the original QCPU source.

```sh
python -B attribution.py
python -B independent.py --study D1
```

![D1-LEAF outcomes for each of the 20 pairs](results/summary.svg)
