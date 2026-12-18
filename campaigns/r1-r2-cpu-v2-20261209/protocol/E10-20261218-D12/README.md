# Replaying E10 results through D12

Run from the root of the campaign branch using Python 3.11 or later. The accounting check uses only the standard library. The additional offline tests require the Python cryptography package with Ed25519 support.

~~~sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol/E10-20261218-D12
python3 -B "$p/replay.py"
python3 -B "$p/replay.py" --tests
~~~

The [results directory](../../experiments/HCPU/E10-20261218-D12/README.md) contains device observations, the redacted inference ledger, separate closure evidence and incident commitments. Before counting, the replay verifies file hashes, the scoped rosters and their links to the recorded measurements. An unplanned slot, a gap or an inconsistent outcome stops the replay. The recorded outcomes are data-specific regression checks. They are not success criteria for future acquisition.

## Acquisition and verification

* [D3 and D4 schedule](inference-session.json) preserves the segment boundary and the single separately identified technical recovery. Each inference row commits to attempt, service receipts and the verifier archive. Each published Pod digest commits to its original UTF-8 UID. The 15-second acceptance window remained unchanged. [Receipt timing](receipt_time.py) bounds waiting for real UTC on apparently future reports without shifting verification time.
* [D2D roster](gpu-plan.json) and [D12 session](gpu-session.json) have different commitments. The former orders ten grant and withhold pairs. The latter binds the controller, observation code, image and retirement checks. [trial_probe.py](trial_probe.py) separates a recorded effect from agreement with the expected effect. The two qualification probes remain strict. Formally enrolled observations retain unexpected outcomes.
* Each row links Pod, leaf, PID, TID, call interval, event, policy, reports and terminal retirement. Comparison of the restored operator across boots uses the executable digest. The PID and container were checked against that boot's own runtime record. The original receipt bytes can differ between boots. Two empty table readings are recorded after each withdrawal.

## Prospective changes only

[next_setup_profile.py](next_setup_profile.py) is a build-time transform for reviewed private templates. It is not the measured D12 program. Only a dedicated device-opening profile may omit Qwen verification and the inference tool mount. That profile cannot transition to inference. Hardware readiness, the image actually used, live authorization, external verification, retirement and shutdown remain mandatory. D12 historical preparation took about 97 s for the image and a further 142 s for weights and inventory. No speedup is claimed without a new measurement.

The [network plan](network-next/plan/schedule.json) fixes ten source slots for future use. The signed-frame adapter consumes external records. Independent listener placement, a working private path, kernel-level event attribution and hardware verification still need to be established. The comparison module performs two decision-only evaluations on the same request digest, observation time, identity, report and prerequisites. Only the T compliance requirement changes. Both branches have no key-delivery capability. Caller-supplied premises must be independently verified against original records. A simulation of these premises cannot establish a live refusal or prove the behavior of a key service. The network tests use synthetic fixtures only.
