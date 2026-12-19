# A3 · When does the cooperative launcher release the application?

**R2.9 · RQ1 · A3-R1-20261219 · 19 December 2026 · 305 of 305 measured**

At 50 concurrent submissions the median release margin was **8.702 s**. For the 195 margins over one second, 98.61% of summed waiting time preceded creation of the launcher's execution cgroup. The [report](REPORT.md) details the two binding discrepancies observed outside the retained waves and the sensitivity of the result to their inclusion.

[Tables](results/tables.md) · [Figure](results/summary.pdf) · [305 Pod records](results/a3_pods.csv) · [415 cooperative margins](results/cooperative.csv) · [Superseded waves](results/superseded.csv) · [Historical comparison](HISTORY.md)

[Acquisition record](ACQUISITION.md) · [Raw archives](results/archives.csv) · [Clock diagnostics](TIMING.md) · [Reproduction instructions](REPRODUCE.md) · [Closure](results/closure.json)

## Acquisition plan

The question is where the delay arises when many Pods start together. Keep the 30 historical A1 and 80 historical A2 observations. Archive the original A3 separately and repeat its [15 series](roster.csv), five at each concurrency of 1, 10 and 50. This retains the original number of independent waves per level, enables a same-size comparison and tests log completeness at 50. Each series submits its entire wave from the private Azure pilot. The order follows the original study. There are 305 primary starts. Pilot checks have separate identifiers and do not enter the main tables.

Use only the existing pilot, control plane and worker A. Worker B stays deallocated. The worker is now a Standard_D8s_v7. With the author's approval, temporarily take six logical CPUs offline, restart kubelet and verify the kernel and Kubernetes see two CPUs. Retain the original memory and topology information. Verify restoration to eight CPUs, prior agent configuration and cleared laboratory before deallocation. Exclude concurrent work on the cluster. Run the node agent in audit mode. The [launcher](launcher/main.go) polls every 100 ms. Measure in the node's CLOCK_MONOTONIC_RAW domain. Record the container lifecycle, entry into main, policy ready time, first check immediately after client setup and release decision. A separate set of private clock probes before, during and after each wave provides diagnostics only.

For each Pod check worker identity, container identity, Pod UID, policy UID, expected generation, observed and applied generations, and the launcher JSON before deleting the workload. Re-read the same Pod on collection errors. Keep every failure and high value. Require one fully documented wave per position. For a technical failure, retain the attempt and reacquire a complete wave with a fresh ID. Never replace a wave because it is slow. An application failure is a finding, recorded separately from an unreadable observation. Do not silently drop it.

The total is release minus readiness. The pre-check delay is the positive part of first check minus readiness. The residual is release minus the later of readiness and first check. Require the exact sum for each complete Pod. If either endpoint is absent, its total is unavailable. A missing first check alone leaves the total usable. Report the valid count with each metric and retain partial observations separately. Give medians and 95th percentiles for the total and residual, counts and medians of strictly positive pre-check delays and a separate analysis of margins above one second. There is no acceptance threshold for the measured latency. Compute the revised cooperative count from the retained A1 and A2 plus the new A3 series only. No manuscript edit or other experiment is included.
