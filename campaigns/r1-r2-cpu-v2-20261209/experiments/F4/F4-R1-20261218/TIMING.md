# F4 timing and uncertainty

F4 measures elapsed time and CPU use locally. The [fixed-count generator](METRICS.md) uses Go's monotonic clock for its elapsed interval and measures CPU consumption of the generator and its reaped children. The worker's monotonic invocation interval includes launching the command and receiving its result. It brackets a wider period than the generator timer. Throughput uses the generator's own elapsed time.

A Kubernetes observation or a verifier receipt on the pilot requires a time interval when compared with an event on worker A. The [clock assessment](f4_clockcheck.py) returns bounds on worker `CLOCK_MONOTONIC` in integer nanoseconds. It uses no timestamp from the computer that supervises the experiment.

## Evidence per attempt

The [acquisition helper](clocks_legacy.py) uses the [9 December private probe](probe_private_clocks.py) and [replay](replay_private_clocks.py). The Azure pilot exchanges UDP messages with worker A over the private subnet. Each burst requests 24 exchanges. The attempt archive retains `clocks/LABEL.json`, `clocks/LABEL-summary.json` and `clocks/LABEL-anchors.json`. The raw file contains the host identities, synchronization status, tool digests, local clock readings, observations and timeouts. The assessment requires matching script bytes, an exact summary replay on both the pilot and the reviewing host, and the same selected anchor. It rejects duplicate JSON keys, inconsistent identities, changes of boot, time namespace, clock source, resolution or kernel, unsynchronized hosts and out-of-order reads.

The phases are ordered and disjoint. The `before` observations precede the invocation, `load1` through `loadN` sample around the workload, `after` follows the invocation and `close` brackets the final collection phase. The workload flags set by the probe wrapper reflect the phase label. They cannot establish that the generator was running. A timeout remains in the count of requests and contributes no timestamps. Each burst must supply a usable anchor.

For a scheduled load burst the [controller](run.py) estimates the pilot start from the planned worker start and the midpoint of the preceding offset bracket. The pilot records its target as `planned_start_ns`. Scheduling uncertainty, process launch latency and network delay can move the actual sampling interval. Only packet timestamps enter the overlap counts and causal bounds.

For one complete exchange let a and d be the pilot monotonic readings at send and receipt. Let b and c be the corresponding worker readings at receipt and reply. The worker invocation window is half-open `[L, R)`. Two counts describe overlap.

| Field | Inclusion rule |
| --- | --- |
| `observed` | All four readings are present in a complete observed exchange. |
| `during` | The worker readings satisfy `L ≤ b ≤ c < R`. |
| `during_full` | The same exchange also satisfies `L ≤ lower(P(a))` and `upper(P(d)) < R` after projection. |

Both overlap counts refer to the outer worker invocation. They cannot establish which individual operation ran at a given instant. Short invocations can overlap only part of a burst. The assessment reports a zero count explicitly and leaves trial eligibility to the acquisition checks.

## Projecting a pilot event

Packet ordering gives the worker-minus-pilot offset bracket `[c − d, b − a]` at the sampled exchange under the assumption that the offset is stable over that exchange. The replay selects the narrowest usable bracket in each burst, breaking ties by sample number. Its width must be at most 50 ms. This threshold concerns an observed packet exchange. The selected bracket is a measurement of relative offset uncertainty, independent of any claim about absolute UTC accuracy.

Let A be the smallest selected lower limit minus 50 ms and B the largest selected upper limit plus 50 ms. `offset_ns` returns the signed pair [A, B]. The two margins allow for unobserved variation. The projection P(x) for a pilot time x starts with `[x + A, x + B]`. It intersects that interval with nonnegative worker time and applies two causal constraints using every observed exchange.

- For each d strictly earlier than x, raise the lower bound to at least c.
- For each a strictly later than x, lower the upper bound to at most b.

Strict comparisons leave equal clock readings unresolved. Empty intersections invalidate the projection. The resulting endpoints are inclusive. Use the latest possible time of an event to establish that it preceded a worker action. For two bounded events the conservative elapsed interval extends from the later event's lower bound minus the earlier event's upper bound to the later event's upper bound minus the earlier event's lower bound. Overlap can leave the order unresolved.

## Signed reports

A worker identity sample brackets the realtime read between two monotonic reads. Subtracting the later and earlier reads from realtime yields lower and upper limits for realtime minus monotonic. The assessment takes the envelope [U, V] over these worker samples and checks the pilot's envelope separately, including its endpoint readings. Each width must remain strictly below 50 ms. The packet probe reads realtime first. The preceding local sample's end and the packet's own monotonic reading bracket that realtime read. The assessment checks that this broader interval is compatible with the corresponding guarded envelope.

The agent's signed `issuedAt` value s is a whole Unix second. For a verified revision for the tracked Pod, let q be the pilot's creation receipt and y the watch receipt for that revision. The tracked decision is submitted only after the creation receipt. The lower bound for signing is the greater of `lower(P(q))` and `s × 1,000,000,000 − V − 50,000,000`. The upper bound is `upper(P(y))`. The second records authoring time. Signing may finish later than the end of that second. The verifier's execution time is separate from the watch receipt. Report identity and validity require the public evidence and policy checks in addition to this clock calculation.

These intervals depend on the assumed stability of the clocks between samples. The method assumes that the monotonic offset stays within [A, B] and that the worker's realtime offset stays below V plus the margin. Sampled bounds and synchronization flags cannot exclude a transient between reads. No symmetry of one-way delays, interpolation or probability of coverage is assumed. The overhead of running probes on the measured host is part of the measurement configuration.

## Offline use

Call `assess(folder, worker_boot, pilot_boot, interval, created_ns)` after checking the archive against its manifest. Supply the attempt directory containing `clocks/`, both boot IDs, the worker invocation interval and the pilot creation receipt. The returned `project(pilot_ns)` and `bounds(issued_s, received_ns, uid)` functions provide event-specific lower and upper limits. The remaining fields can be serialized. The caller must match the supplied UID and the clock evidence to that same attempt. Run `python -B -m unittest -q test_f4_clockcheck` to exercise the [synthetic cases](test_f4_clockcheck.py) without any network access.
