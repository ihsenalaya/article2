# F1 | Acquisition notes

## Admission attempt 20261219T014203Z-solo

The first reservation stopped before any pilot or benchmark call. Kubernetes had reported Ready while it still exposed the previous worker boot identity. The controller saved that early view in memory. After staging, the three node hooks were present but the initial cluster identity and the live worker boot did not agree. The controller rejected admission. A new read after the stop matched the worker's current boot ID and showed the expected programs. The [hold](sessions/20261219T014203Z-solo/hold.json) and [power ledger](sessions/20261219T014203Z-solo/power.jsonl) cover this attempt. There is no measurement to include or replace.

The revised admission waits for the current host boot IDs on both Kubernetes nodes and checks the same worker agent and node state again after the baseline checks. The boot equality requirement remains in force. The workload and observer binaries, order and statistical plan are unchanged.
