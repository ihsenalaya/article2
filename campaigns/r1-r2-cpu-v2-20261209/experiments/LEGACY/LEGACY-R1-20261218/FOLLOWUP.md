# E1 follow-up at 50 Pods

The primary [25 deployments](https://github.com/ihsenalaya/article2/tree/952ea3e88e7d4b9c028e413b5df1eeed7880dc42/campaigns/r1-r2-cpu-v2-20261209/experiments/LEGACY/LEGACY-R1-20261218) are frozen. The first 50-Pod deployment reached 49 active policies. The rejection for Pod 042 remains a censored failure. Once the namespace has been deleted there is no way to observe a later activation for that same UID.

## Plan fixed before a new allocation

At the author's request, perform one additional independent deployment of 50 Pods, `LEGACY-E1-N050-06`. Use a new namespace, UIDs and decisions. [The plan](plan.py) copies the first 50-Pod configuration and changes only the slot and repetition number. The same worker, images, CPU restriction, admission rules, calibration, clock sampling, 180 s timeout and strict activation endpoint apply. Use the existing pilot, control plane and worker A. Keep worker B deallocated. A separate public directory named `followup` isolates the acquisition, receipts and estimates. The original archive remains the source of closed, expired ledger records for admission.

Retain the complete outcome even if a policy does not activate. Only a documented acquisition failure justifies another attempt. The original five-deployment estimate stays primary. Report all six deployments separately at this population and give a pooled descriptive sensitivity analysis, with the selection of this extra deployment explicitly acknowledged. Do not select only the successful deployments. Include a separate row for the new Pod with ordinal 042 and distinguish its UID from the original one. This control cannot identify the cause of the earlier rejection.

## Observed outcome

The [plan was published](https://github.com/ihsenalaya/article2/blob/46212164aa474ece34e47597e5c1651263d9d055/campaigns/r1-r2-cpu-v2-20261209/experiments/LEGACY/LEGACY-R1-20261218/FOLLOWUP.md) before the supplemental reservation. The [four-Pod calibration](followup/sessions/20261218T233402Z-solo/pilot-LEGACY-E4-N100-01-f5286882e298) met the activation, execution and report checks. It is excluded from all E1 counts. The [new deployment](followup/sessions/20261218T233402Z-solo/slot-LEGACY-E1-N050-06-ed4e7f34ee69) produced **50 observed policy activations out of 50** with no timeout. The pilot recorded a mean activation delay of 10.917 s and a median of 12.024 s. All 50 delays are available in [uids.csv](results/followup/uids.csv).

| Deployment | Active | Pod 042 activation delay | Pod 042 Ready via API watch |
| --- | ---: | ---: | ---: |
| LEGACY-E1-N050-01 | 49/50 | Unobserved by the 180 s deadline | 12.503 s |
| LEGACY-E1-N050-06 | 50/50 | 9.490 s | 20.043 s |

The [two records](results/followup/ordinal042.csv) share only the ordinal within their respective deployments. The original UID ends in 1093 and the new one ends in b92f. Both watch delays start at the corresponding pilot creation request. The [initial diagnosis](ACTIVATION.md) still applies to the original UID.

**Readiness is a distinct endpoint.** At the activation freeze, the periodic Pod lists had shown 28 running and Ready. The independent API watch had shown 34 by that time and 39 by the end of observation. The watch observed Pod 042 before the freeze, after its last poll. Readiness remains unobserved for 11 UIDs at watch closure. The worker directly recorded processes for all 50 UIDs. It cannot supply a missing Kubernetes readiness time. Blanks in the [timestamps](results/followup/timestamps.csv) retain these distinctions. No signed report appeared before the end of this short E1 run. E1 tests policy activation, while the separate E4 experiment includes a 40 s hold for report coverage.

**Sensitivity to the additional deployment.** The five primary deployments reached 249 activations in 250 requests. With the new deployment, [all six](results/followup/all_at_50.csv) reached 299 in 300. Five of the six attained 50/50. The equal-weight mean of the six deployment means was 10.745 s. The descriptive 95% Student interval spans 10.402 to 11.088 s using five degrees of freedom. This calculation uses the observed activation delays and keeps the original timeout in the count denominator. The added trial was requested after observing the failure. It is a supplementary check and cannot be treated as part of the prespecified five-run estimate.

All 96 [clock exchanges](results/followup/clocks.csv) were usable. The widest selected offset bracket was 0.359185 ms. The full observation interval recorded 41 events generated and 41 emitted, with zero measured drops. The [profile](results/followup/profiles/20261218T233402Z-solo.json) and [release](followup/sessions/20261218T233402Z-solo/power.jsonl) cover the calibration and deployment. The original agent template and CPU lists were restored. All three allocated VMs were deallocated and worker B stayed deallocated. The estimated additional compute cost was USD 0.124, bringing the LEGACY total to USD 1.16.

See the [supplemental summary](results/followup/closure.json) and [reproduction procedure](REPRODUCE.md).
