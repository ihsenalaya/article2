# A3 · Clock domains and observation windows

## Worker measurements

The [launcher](launcher/main.go) runs as the Pod's init container. The agent's policy-ready field and the launcher's decision share the same worker's `CLOCK_MONOTONIC_RAW` clock. The [agent code](https://github.com/ihsenalaya/article2/blob/faf5886d3e02e253323d99ceb4e2c3cd056faa4c/ebpf-agent/cmd/agent/main.go) retains the original readiness timestamp when refreshing the same ready generation. The launcher records its first check immediately before the first Get, after initializing the Kubernetes client. The 100 ms ticker is a target period. It places no upper bound on the time between completed API requests.

The [lifecycle procedure](LIFECYCLE.md) locates creation of the launcher cgroup and successful execution on the kernel's `mono_raw` clock. Trace timestamps carry a ±1 µs representation allowance. The reader separately timestamps containerd notifications. The [stage analysis](FIGURE.md) clips the lifecycle segments to the part of the wait after readiness. The start of the launcher executable, entry into Go main and the first check are distinct events. Client initialization is part of the interval from main to first check. The endpoints alone cannot identify CPU starvation or scheduler delay as a cause. The release time precedes file and log output and does not measure when the workload later begins.

## Independent diagnostics

The Azure pilot runs the [QCPU probe](probe_private_clocks.py) against worker A before, during and after each series on the private network. Separate bursts cover admission and closure. Each burst requests 24 exchanges. The [replay](timing.py) checks source hashes, reruns the [summary](replay_private_clocks.py) and compares the reported anchors, host boot IDs, clock sources and ordering. The series window in `CLOCK_MONOTONIC` starts with the worker's ready message and ends with the worker trace close. The during burst starts after the first creation receipt on the pilot. At least one complete worker exchange must fall in the series window. This checks coverage of the wave as a whole.

For a pilot send and return at a and d and worker receipt and response at b and c, the feasible worker-minus-pilot offset is [c − d, b − a] under locally constant offset and nonnegative path delays. The narrowest valid exchange per burst must have width at most 50 ms. The raw samples retain timeouts. Each burst's CSV row gives both offset endpoints and the selected sample index. No cross-host subtraction, UTC conversion or use of the pilot clock enters the primary margins, their components or the lifecycle intervals. RAW and MONOTONIC readings are never subtracted from each other.

## Repeated starts

One UID contributes at most one margin. Re-reading the API or collecting the same bytes from the runtime log cannot increase the denominator. The two log paths check collection of the same output. Pod-level quantiles summarize the individual starts. Variation across five waves is reported separately for each level.
