# F1 timing and clock checks

## Measurement domain

Each measurement consists of one sequential batch on `runtimeguard-worker-a`. Elapsed time is the difference of the generator's two local `CLOCK_MONOTONIC` readings around the batch. User and system CPU time come from the corresponding resource counters for the process and its waited children. The acquisition controller launches the generator and the responder on that host without switching time namespaces. The replay verifies the generator's stated clock and the observed boot identities. The clock records identify the responder's time namespace. The generator does not independently record a namespace identifier.

The timing operands for each measurement share a host and clock domain. Paired comparisons subtract durations from the same block. No pilot, SSH controller, UTC or network timestamp enters the performance estimates. A single batch spans 2,000 attempts. Dividing a batch duration by its exposure yields an average, with no observation of individual execution latencies. Timestamp units in the clock table are nanoseconds. The unit and the reported clock resolution alone cannot establish measurement accuracy.

## Acquisition and replay

The pilot at `10.44.1.30` sends UDP requests to worker A at `10.44.1.20` using [the QCPU probe](probe_private_clocks.py) and [the campaign wrapper](clocks_legacy.py). Each burst requests 24 exchanges. The raw JSON preserves timeouts, participant metadata and all observed timestamps. Each burst also has summary and anchor files. [The offline validator](timing.py) requires the QCPU script hashes recorded by the collector to match the pinned versions and verifies the local source files against those pins. It recomputes [the QCPU summary](replay_private_clocks.py) and the wrapper's selected anchor and compares their contents with the saved files and the pilot replay.

Each burst must have the expected participant, boot UUIDs, synchronized status, positive reported clock resolution, complete sample index sequence and at least one usable exchange. Pilot and worker boot IDs must differ. Within each block, kernel, time namespace, clock source and resolution must stay constant on each host. Each host's monotonic readings, their local end bounds and the `CLOCK_MONOTONIC_RAW` readings must remain ordered. A recorded planned pilot start, if present, must precede or equal the first observed send.

For each observed exchange let $a,d$ be the pilot send and return timestamps and $b,c$ the worker receive and reply timestamps. Under the local constant-offset approximation over that exchange, nonnegative path delays give the feasible worker-minus-pilot offset interval

$$
   [L,U] = [c-d,\ b-a].
$$

The replay rejects empty monotonic intervals and selects the narrowest interval in each burst, breaking ties by the earliest sample index. The selected width must be at most 50,000,000 ns. This limit applies to the selected exchange. Other valid exchanges may be wider and remain in the archive. This diagnostic needs no assumption of symmetric delays. It supplies neither an absolute UTC accuracy estimate nor an uncertainty term for local CPU or elapsed time.

## Observed coverage and stability

The block replay checks eight positive, ordered and nonoverlapping half-open generator intervals $[s_i,e_i)$. The last observed reply on the worker in `before` must precede the first start. The first observed worker receive in `after` must be at or beyond the last end. The `during` burst must contain at least one complete worker-side exchange in a single measurement, satisfying $s_i \le b \le c < e_i$. Exchanges in setup gaps or crossing a measurement boundary do not count. The pilot need not send and receive within that same interval. Coverage is determined from timestamps because the wrapper's workload flags encode phase labels. The standalone `admission` and `closure` bursts are checked independently without generator windows.

The validator also checks for inconsistent time readings. Each metadata clock pair brackets the realtime read between two monotonic reads $m_0,m_1$. Its realtime-minus-monotonic interval is $[r-m_1,r-m_0]$. On each host the span from the smallest lower to largest upper endpoint across all such pairs must stay below 50 ms. Packet reads take realtime first, so the preceding local end and the packet's first monotonic read bracket that realtime read. Each resulting interval must intersect the metadata range expanded by 50 ms on each side. Each observed interhost monotonic interval must likewise intersect the envelope of selected burst intervals expanded by 50 ms on each side. These checks detect some inconsistencies at the times sampled. They cannot exclude changes between observations, guarantee a drift rate, or certify every measurement individually.

The flat records returned by `timing.assess(folder, windows, worker_boot, pilot_boot)` follow acquisition order. `timing.check_burst(folder, label, worker_boot, pilot_boot)` returns one record for an independent session boundary.

| Fields | Interpretation |
| --- | --- |
| `requested`, `observed`, `timeouts` | Counts across the entire burst |
| `position_1` through `position_8` | Complete worker exchanges in each measurement, in execution order |
| `during`, `covered_positions` | Sum of position counts and number of positions with nonzero counts. All counts are zero for standalone bursts |
| `sample`, `lower_ns`, `upper_ns`, `width_ns` | Zero-based selected exchange index and its offset limits and width |
| `pilot_send_ns`, `pilot_reply_ns`, `pilot_mono_ns` | Selected exchange endpoints and their integer midpoint on the pilot |
| `worker_first_ns`, `worker_last_ns` | Earliest observed receive and latest observed reply in the burst on the worker |
| `worker_boot_id`, `pilot_boot_id` | Boot identities checked against the session |
| `delta_lower_ns`, `delta_upper_ns` | Feasible change relative to the first selected interval, $[L_i-U_0,U_i-L_0]$. Both are zero for the reference itself, including standalone checks |
| `worker_wall_span_ns`, `pilot_wall_span_ns` | Metadata range widths over the assessed block, repeated on each row, or over the sole standalone burst |

## Reproduction

Run the offline synthetic tests from this directory with `python -B -m unittest -v test_timing`. The tests cover asymmetric paths, a single covered position, boundary ties, gaps, unobserved exchanges, the exact 50 ms limit and inconsistent records. The main [block verifier](verify.py) supplies the eight actual generator windows to the same validator when replaying an acquired F1 block.

With the complete F4 archive under `../../F4/F4-R1-20261218/sessions`, run `python -B test_timing.py --f4` for an additional software compatibility check. This check used temporary copies of clock records from 49 archived F4 slot attempts and three session admissions. The test relabeled `load1` as `during` and `close` as `closure`, and divided each F4 invocation bracket into eight adjacent synthetic windows. The replay accepted all 199 clock bursts. These fixtures test file compatibility and attribution code only. They contribute no F1 measurements.
