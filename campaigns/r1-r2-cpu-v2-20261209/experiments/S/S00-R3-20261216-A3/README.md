# RuntimeGuard S · Technical attempt A3

The original experiment and [A2](../S00-R3-20261216-A2/README.md) both stopped before any formal reservation. A3 uses their original reservation identifier, clock, budget, 120-slot order, protocols, workload, agent binaries and scoring criteria. See recovery.json for the debit to the remaining SC09 allowances. The scope remains three CPU VMs. The original qualification data remain in their original directories.

The technical changes affect pre-enrollment only. The supervisor uses its own lock, leaving the formal writer lock exclusive to the existing controller. The expected original agent and three LSM programs must be present in two successive snapshots before staging. A second pair of reads checks continuity across staging before agent selection. Every attempted pre-enrollment read is journalled. Missing attachments may be awaited only during original agent initialization. A lost agent, map change, residual rules or invalid snapshot after readiness remains disqualifying. No manual restart of the agent is permitted to address cleanup.

Fresh controls, SC09, four pilots and an independently recoverable freeze precede formal acquisition. All pilot observations and diagnostics remain outside the sample. The adjudication thresholds and all generated scripts except the directory bindings in prepare.py and roster.py are identical to the first attempt.

## Startup stop

Azure temporarily returned a provisioning state with no power state for the pilot. The adapter required a singleton and raised an exception before SSH, enrollment or any cluster change. Subsequent read-only instance views showed the pilot running. All requested resources were released and verified. No control, diagnostic, pilot or formal start occurred. See instance-view-incident.json. The next transport must accept only a confirmed running state and may poll a pending state without issuing another start.
