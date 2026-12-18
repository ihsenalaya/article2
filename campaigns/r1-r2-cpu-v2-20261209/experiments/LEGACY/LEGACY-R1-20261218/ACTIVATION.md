# E1 · Policy activation for the R2.12 rerun

On the existing eight-vCPU worker with user space limited to CPUs 0 and 1, all **805 requested Pods** were created, assigned, observed running and Ready. All 805 decision requests were accepted. The strict policy activation endpoint was observed for **804**. The first 50-Pod deployment retained one failed activation through its 180 s limit. Every 100-Pod deployment reached 100 active policies. There were three system Pods and 107 available slots at admission. No submission timed out waiting for assignment.

| Concurrent requests | Deployments | Activated / requested | Mean detection time (s) | 95% Student interval (s) |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 5 | 5 / 5 | 3.46 | 1.38–5.54 |
| 10 | 5 | 50 / 50 | 3.78 | 2.63–4.93 |
| 50 | 5 | 249 / 250 | 10.71 | 10.27–11.15 |
| 100 | 5 | 500 / 500 | 22.23 | 21.55–22.91 |

The unit is the deployment. Within each deployment the mean includes the creation-to-detection interval only for Pods with an observed active policy. Each deployment carries the same weight. The interval uses the sample standard deviation of five deployment means and four degrees of freedom. This describes repeat variability on this worker. It excludes the unresolved activation from the latency denominator. In deployment LEGACY-E1-N050-01 the recorded endpoint for 49 active policies averaged 10.56 s, and one of the 50 never met the endpoint within the deadline. Assigning the timeout value as a delay would understate censoring.

## What happened to Pod 042

In attempt `slot-LEGACY-E1-N050-01-100551aa5c10` the controller recorded `Verified=False` with reason `ReplayDetected` in policy revision 696971. The condition message records a concurrent modification of the decision ledger ConfigMap during its update. The label alone cannot establish that the submitted decision was replayed. The marker `EnforcementReady` appeared while the policy remained rejected, and the binding was empty. Counting that marker alone would change the result. All six observed report revisions for this UID had authentic signatures. Each failed the decision identifier, decision hash and policy hash checks. All six were excluded from verified coverage. The other four deployments at 50 each reached 50 active policies.

## Interpretation

The [submission](BASELINE.md) recorded 85, 100 and 100 active policies at 100 requests. The new deployments demonstrate repeatable activation of that population in this audit configuration with cleanup and occupancy checks. The new evidence cannot identify the cause of the historical 15 pre-decision failures. This series differs in CPU availability, instrumentation, issuer and API driver, and the sampling endpoint uses receipt time. The two sets of timings do not estimate a causal speedup.

Only E4 tests the common execution interval and signed-report coverage. Early E1 report counts depend on the phase of a 30 s reporting cycle relative to convergence. They are unsuitable as estimates of steady-state coverage.
