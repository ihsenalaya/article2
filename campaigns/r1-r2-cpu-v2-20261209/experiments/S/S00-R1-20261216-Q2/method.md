# Amendment within S · archived derivative

Author authorization on 16 December, no change to the original epoch, workload or signed schema. The original tag points at bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4. Keep both the [earlier pilot 07](../S00-R1-20261216/calibration/pilot-07/) and [Q2 pilot 03](calibration/pilot-03/) as adverse historical observations. Neither counts as formal data. Q2 uses its own numbering.

## Scope of the code change

The reference from Q2 pilot 04 onward is **v1.0.0 + leaf-cleanup-only**. The baseline column in the frozen roster denotes this derivative for all formal rows. [Commit 2f14b04](https://github.com/ihsenalaya/article2/commit/2f14b0438c6fd567e3cd04b6b30d2901d82f9b34) contains the [exact changes in main.go](fixes/main.diff), [additional cleanup function](fixes/cleanup.go.in), [focused test](fixes/cleanup_test.go.in) and [generator](fixes/apply.py). Compare against the identically instrumented S baseline. Keep the two original source trees and build flags from the plan. To rebuild use the protocol build.sh in an empty private directory, run python3 -B fixes/apply.py on its baseline subdirectory, gofmt -w baseline/ebpf-agent/cmd/agent/main.go there, then bash fixes/build.sh with the build root as argument. Check [build](fixes/build.log), [reference digest](leaf.json) and [raw GHCR manifest](fixes/remote.manifest).

The agent remembers IDs separately from the active list. No rule removal runs during the transition from launcher to application. After the ordinary revocation, when the old Pod no longer exists, the cleanup pass checks the actual cgroup hierarchy, skips the current set already handled by normal revocation and retries failures. It does not clear a live ID. The original rule writer, authorization logic, BPF programs, launcher, application, admission, network policy and startup mechanism are unchanged. No OCI hook is added to this reference. The other images retain their previously verified digests.

## Interpretation

The observed archived S2 and derivative S2 pilots both show launcher exit before application creation and application execution before activation. In Q2 the original had 12 forbidden receipts, the derivative had 46 and 28 in its two commissioning runs. Each record is preserved. These counts reflect distinct start windows. The observations support the same ordering and do not establish timing equivalence. Tracking historical membership adds bookkeeping and a cleanup cost after Pod disappearance. This comparison therefore describes a corrected derivative with common measurement instrumentation. It cannot be cited as performance of the untouched release.

The archived S2 cleanup failure left 27 network and 3 file rules. It was captured before a planned replacement with the newly built derivative. The inherited revision socket was still present after the previous agent left. Four automatic container restarts occurred before any workload in Q2 pilot slot 06. Its failed launch is retained separately. Between versions, only when no managed fixture remains, the collector now checks that the socket has no owner before unlinking it. No restart is used as a rule-cleanup step. No interrupted slot is silently retried.

## Later observation and validity

SC09 failed after formal S-063. The original qualification holds only for its recorded pilots. See the [failure reconstruction and separate follow-up](incident.md). The comparison in this directory uses only the first derivative for the formal baseline. Neither the archived pilot observations nor any future measurements on the second candidate may be pooled with it. The startup endpoint and post-deletion validity are reported separately.
