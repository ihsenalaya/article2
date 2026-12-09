# Historical evidence for manuscript revision

The current manuscript and the exact reviewer wording were unavailable. These notes provide historical clarifications for integration. The formal campaign remains open and no new finding is claimed here.

**Section 7, authorization continuity.** In the archived D1 audit configuration, the prior authorization did not bind to a recreated Pod in ten independent lifecycles. This observation establishes the identity check for the tested condition. The audit configuration cannot establish whether a syscall from the recreated Pod was denied. The C2 timing comparison measures from the orchestration deletion timestamp to an agent log. It does not measure the first denied operation, the first signed revocation evidence or external verification.

**Sections 8 and 9, readiness and scaling.** At nominal concurrency 50, launcher timing data were usable for 238 of 250 lifecycles. All twelve remaining trials lacked the expected launcher record. For one of those, the archived follow-up shows the init container exited successfully. E4 recorded 100 converged decisions and 100 matching evidence objects per repetition, with activity counters nonzero in 1, 3 and 1 objects respectively. These inputs establish evidence coverage under that procedure. The sustained throughput experiment remains outstanding.

**Section 11, scope.** The archived audit observations and BPF-LSM microbenchmarks represent different configurations. Their cost estimates cannot be composed into a complete-system overhead estimate. This revision protocol is CPU-only. No platform-bound assertion about the agent signing key follows from this work, and no new H100 measurements were made.

**Reply preparation.** R2.9 can cite the audited historical A3 counts, the exact list of missing records, and the absence of per-trial causal timing traces. R2.12 can cite the E4 activity reanalysis as a clarification while leaving the active workload load curve open. For R1.4 and the other experimental items, use the reviewer matrix and explicitly retain pending status. Local and historical observations cannot substitute for the prescribed Azure comparisons.
