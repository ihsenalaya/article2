# Resume the assigned direct conditions after pair 2 collection

Run this adapter with the original second private session, its frozen campaign checkout, restricted signer, and the local lifecycle driver. `independent_direct_check.py` must be beside the adapter. The frozen checkout must have revision `441749166c66b3af3880413366ada4c5420244ca` and the four local executable digests listed in `protocol/direct-inputs.json`. The adjacent first session supplies the reference for previously observed fixture UIDs.

```sh
python3 -B resume_direct_session.py --session "$s/session-02" \
  --azure-dir "$camp/azure" --signer "$s/signer.json"
```

This default command reads the raw record and runs the local evidence verifier. It checks all 48 original returns and effects against a second independent reconstruction, verifies the original control phase and two-workload overlap on each worker, compares the four current UIDs to the saved policy bindings, and checks all 20 live appraisals at their original verification times. Each of four unresolved rows is matched to a previous-pair UID and its recorded digest in the live watch. The two collection stop times must each follow the last workload attempt by at least the prespecified 65 seconds. Collected protected mismatches, if any, are preserved. The never-started Tetragon condition and all remaining assignments are checked for absence before recovery proceeds.

For the running session, the host coordinator first executes `r2-restore.py --phase isolate` with the same `--session` and `--azure-dir`. Wait for its successful exit and `recovery/isolation.json`. Start the coordinator in a persistent terminal (e.g. tmux) using the following command.

```sh
python3 -B resume_direct_session.py --session "$s/session-02" \
  --azure-dir "$camp/azure" --signer "$s/signer.json" --driver ./r2-restore.py --run
```

The coordinator locks the session, preserves the exact initial `started` condition bytes and fingerprints the prior measurements. It checks Kubernetes and worker kernel identities, absence of the two experimental protections, and absence of residual RuntimeGuard LSM programs using read-only queries before closing that condition at the actual time of the check. The tool records the verified isolation receipt, fingerprints of the recheck and an ordered event journal. It then invokes the original Tetragon routines for pair 2 and the original frozen measurement functions for the prescheduled alternating arms of pairs 3–10. All fixture identities must remain distinct across the two sessions. Existing arm directories block a second invocation.

`qualification/direct-session-recovery.json` links the adapter and lifecycle-driver SHA-256, source condition and release, all existing RG2 measurements, receipt and observable milestones. `qualification/trial-02/runtimeguard/pre-recovery-condition.json` retains the initial open condition. The final `condition.json` preserves the original start time and records `resumed_after_collection`, updated closure time and live journal summary. Audit the results using the final `condition-provenance.csv`, which also reports the pre-recovery condition and source. The controller writes `qualification/recovered-series-summary.json` and invokes the driver's finalization on experiment completion or a caught failure. Restoration, temporary access removal and confirmed Azure deallocation are recorded by `r2-restore.py` under `recovery/finalization.json` and at the session root.
