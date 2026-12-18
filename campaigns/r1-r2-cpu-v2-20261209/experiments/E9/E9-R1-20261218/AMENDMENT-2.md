# E9 · Collection amendment 2, after two evaluable trials

## U1-01-436814299358

The [interrupted deployment](sessions/20261218T145821Z-solo/slot-U1-01-436814299358/) reached 48 Running Pods. The remaining two (indices 006 and 024) failed before the load was armed. Their Kubernetes statuses report StartError, exit code 128, and a stopped sandbox. The [four relevant containerd records](sessions/20261218T145821Z-solo/slot-U1-01-436814299358/sandbox.log) show sandbox exit status 255 followed by failed StartContainer calls with the same IDs. The records establish the order, without identifying why the sandboxes exited. The pilot reached its 240 s readiness timeout. No measurement window or update series started. The archive includes the initial probe, watches, verdicts and available worker observations. The worker sampler had no schedule and produced no file.

## Preparation for subsequent attempts

Before sending the first signed decisions for each batch of at most eight Pods, verify SANDBOX_READY with the local CRI on every assigned worker. Match namespace, Pod name and Pod UID. Save the sandbox receipts in the journal and abort on timeout. This check is outside the measurement window. Require empty enforcement tables between deployments, allowing up to 45 seconds for teardown. Repeat the interrupted position with fresh UIDs after a new pilot. All policy requests, enforcement and admission components, generator, calibration duration, warm-up, measured duration and factor levels stay fixed. Preserve the two previous completed positions. Startup comparisons can depend on the preparation procedure and the relative phases of polling and submission. Report the preparation change when interpreting them.

## Additional offline checks

The replay now marks an interrupted pilot journal as unfinished when deriving the attempt ledger. The original source result stays immutable. Independent signature checks, UID activity counts and a conservative overlap check supplement the original endpoints. The documentation of the worker clock now reflects the applied patch. Pilot receipt durations and previously recorded measurements are unchanged.

## Preflight interruption

[The next reservation](sessions/20261218T152335Z-solo/) stopped before instrument deployment or any trial. Inventory JSON ended at byte 196608 during the idle check. SSH channel completion now requires EOF or channel close as well as an exit code, with both streams drained. A regression test exercises late data after exit status. The controller performs a fresh preflight on the next reservation.
