# H0 A7 | Single-entry verification on one confidential H100

The commissioning target is the pinned A6 numerical profile. A7 changes coordination and session paths. It preserves the model, image, policies, numerical controls, engine parameters, signed admission checks and single GPU requirement. The assignment, keys, nonces, container, cgroup and generation are collected afresh for each Pod.

## Operational changes

The A6 controller needed a second WSL connection while its lease was active. A7 uses a single Linux parent with a local signer, an independent lease process, the verifier and the collection subprocesses. The owner checks VM identity, the previous release, the new targeted Azure stop and the remaining time before dispatch. The daily stop from the previous lease was allowed to pass before starting. The local process also stops on a lost tunnel or stalled progress. No first-time registration, model download, engine substitution or E10 key request belongs in this sequence.

The public [A6 launcher](../H100-launch-20261218-A6/README.md) provides the exact vLLM warm-up option and the controller checks. A7 regenerates both the Python and shell paths. A stale shell path was discovered and corrected before allocation. The stage directory, handler, hook and restoration timer must all refer to A7. The private preparation compared the archive with the staged files, checked the code before starting the reservation and ran the real verifier on archived evidence in a disposable local workspace. The independent shutdown margin remains 15 minutes. A local deadline stops work ahead of the Azure schedule.

The deployment uses a new session annotation and refreshed ConfigMaps. Workload updates require the pre-existing UID, generation, API, namespace, name and spec, followed by a fresh version check on write. The agent, manager and GPU plugin stay on the designated single-node host. Managed workload activation requires actual enforcement at the relevant leaf. The sequence orders device access with permission, the withheld permission, the Transformers reference, and vLLM. Failures are retained and end the dependent sequence. Device denial requires a matched event and EPERM. A workload that never obtained a release contributes no numerical result.

## Evidence scope

The private assignment verifier checks the CPU report and attestation key, the vTPM certification and quote, and the NVIDIA signatures against a fresh challenge. The mapping also includes observations by host software. The public export replaces host and workload identifiers with digests where appropriate. It retains the policy and decision commitments, the evidence sequence, verification mode, observed return values and any disclosed denials. The independent report replay checks signatures at issuance time. Live receipts are counted separately.

`bindings.py` compares the recorded mapping with the observation, device, UID, container, leaf, generation, policy, challenge, vTPM key, signed permit and signed report. Its consistency check does not authenticate external issuers by itself. A signature-consistency output has limited scope. In particular, `hardware_verified` and `may_release` remain false in the commissioning verifier. The reported controls cannot establish a full key-release chain or concurrent or long-form decoding accuracy.

## Reproduction

From the repository root with Python 3.10 or later, use the public commands below. They do not contact Azure.

```sh
p=campaigns/r1-r2-cpu-v2-20261209/protocol
a="$p/H100-launch-20261218-A6"
b="$p/H100-launch-20261218-A7"
python3 -IB "$a/test_a6.py"
python3 -IB "$a/test_integrated.py"
python3 -IB "$b/test_build.py"
python3 -IB "$b/replay7.py"
```

With a copy of the complete private archive and the matching verifier executable, run the archived signature checker first. Use the original private reports module on PYTHONPATH. No private file should be published.

```sh
python3 -B "$p/H100-launch-20261218-A5/verify_private.py" "$ledger" "$verifier" > review.local.json
cmp review.local.json "$ledger/review.json"
python3 -IB "$b/export_private.py" "$ledger" > events.local.json
cmp events.local.json "campaigns/r1-r2-cpu-v2-20261209/experiments/HCPU/H100-launch-20261218-A7/events.json"
```
