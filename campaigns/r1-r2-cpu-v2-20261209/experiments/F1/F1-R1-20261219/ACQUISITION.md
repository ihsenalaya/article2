# F1 | Acquisition notes

## Admission attempt 20261219T014203Z-solo

The first reservation stopped before any pilot or benchmark call. Kubernetes had reported Ready while it still exposed the previous worker boot identity. The controller saved that early view in memory. After staging, the three node hooks were present but the initial cluster identity and the live worker boot did not agree. The controller rejected admission. A new read after the stop matched the worker's current boot ID and showed the expected programs. The [hold](sessions/20261219T014203Z-solo/hold.json) and [power ledger](sessions/20261219T014203Z-solo/power.jsonl) cover this attempt. There is no measurement to include or replace.

The revised admission waits for the current host boot IDs on both Kubernetes nodes and checks the same worker agent and node state again after the baseline checks. The boot equality requirement remains in force. The workload and observer binaries, order and statistical plan are unchanged.

## Admission attempt 20261219T014626Z-solo

The second admission matched the live boot IDs but the worker's Kubernetes enrollment changed before the hook checks finished. The two enrollment records did not match. The early record was not persisted, so the precise changed field is unknown. Again the [reservation](sessions/20261219T014626Z-solo/power.jsonl) stopped before any pilot. The next controller checks for all three baseline hooks before taking the first cluster snapshot. It requires two identical complete reads of the agent identity, node and live state, three seconds apart, before admission. An incomplete pair during startup triggers another readiness check. After admission the original strict identity checks still apply.

For a documented acquisition failure the supervisor now permits up to four minutes to diagnose and explicitly confirm a retry within the reservation. It requires a recorded exclusion and the same baseline. The retry has a fresh identifier. The interval cannot extend the allocation deadline or use the reserved exit time.
