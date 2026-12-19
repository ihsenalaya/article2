# D2D · GPU Device Enforcement

**Experiment 3 in the E10 reviewer guide** · [1. Authorized Inference](../E10-valid-20261218-D3/README.md) · [2. Binding Integrity](../E10-binding-20261218-Q8/README.md)

When Kubernetes assigns a visible confidential GPU to a Pod, does
RuntimeGuard enforce the Pod's device permission on a new open of
`/dev/nvidia0`? Can the return value be traced to the kernel decision
and the signed runtime report for that same process?

**Observed on 18 December 2026.** On one confidential H100 boot, ten
ordered pairs of fresh Pods made one read-only open per Pod. Each
pair ran in fixed order, first with the target permission, then without it.
Both Pods had an assigned GPU and a valid authorization to run the probe.

| Arm | Permission on `/dev/nvidia0` | Observed result | Post-open report | Verified reports across the arm |
|---|---|---:|---|---:|
| `grant` | Present | 10/10 opened | Valid, `conform` | 69 |
| `withhold` | Absent | 10/10 attributed `EPERM` | Valid, `violation` | 72 |
| **Formal series** | **10 pairs** | **20/20 matched** | **20 closed Pods** | **141** |

**D2D** names the experiment. **D12** identifies the reservation and
publication that contain it. The two preliminary control Pods and their
15 reports are separate. Earlier D2C attempts remain in the
[acquisition history](#acquisition-history).

The measured operation ends when the system call returns. The probe
immediately closes a successful descriptor. The experiment makes no
measurement of revoking an existing descriptor or stopping a running
CUDA computation. No model was launched and no batch key was requested.

| Reader goal | Start here |
|---|---|
| Recompute all counts and check the published files without a GPU | [Public reproduction](#public-reproduction) |
| Follow the path from the signed decision to the kernel | [Architecture](#architecture) |
| Match the environment, Pod specification and policies | [Configuration](#configuration) |
| Build the exact static executable without opening a device | [Rebuild the probe](#rebuild-the-probe) |
| Repeat the measurement in a provisioned laboratory | [Acquisition workflow](#acquisition-workflow) |
| Interpret one grant and one refusal | [First pair](#first-pair) |
| Reconcile the original events and counters with the public rows | [Archive verification](#archive-verification) |
| Understand the interrupted starts and the successful configuration | [Acquisition history](#acquisition-history) |

## Public reproduction

Use Bash, Git, tar and Python 3.11 or newer. The first three blocks use
the standard library and were tested with CPython 3.12.16. Keep Python
assertions enabled. Use one shell throughout. The public checks work on
committed bytes without cloud credentials, a cluster or a GPU.

### 1. Extract the pinned inputs and run the published readers

Start inside a clone of [ihsenalaya/article2](https://github.com/ihsenalaya/article2)
containing [the evidence snapshot](https://github.com/ihsenalaya/article2/tree/159e0d1df0cd48c29a959073fbb81eda3d96c58d).
For a new clone use
`git clone --filter=blob:none --no-checkout --single-branch --branch revision/r1-r2-cpu-v2-20261209 https://github.com/ihsenalaya/article2.git`
and enter `article2`. A partial clone may fetch objects during extraction.
`git archive` preserves the original line endings and works in a sparse checkout.

```bash
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
REV=159e0d1df0cd48c29a959073fbb81eda3d96c58d
C=campaigns/r1-r2-cpu-v2-20261209
P="$C/protocol"
H="$C/experiments/HCPU"
D="$P/E10-20261218-D12"
R="$H/E10-20261218-D12"
A="$P/H100-activation-20261218-A3"
F="$P/E10-live-20261218-D1/plan/frozen.json"
B="$H/H100-launch-20261218-A5/build.json"
WORK=$(mktemp -d)
git archive "$REV" -- "$D" "$R" "$F" "$B" "$A/device.c" \
    "$A/device_authority.py" "$A/guest_device.py" | tar -xf - -C "$WORK"
cd "$WORK"
python3 -B -c 'import sys; sys.exit(0 if __debug__ and sys.version_info >= (3, 11) else 1)'
python3 -B "$D/check_gpu.py" "$R"
python3 -B "$D/replay.py"
python3 -B "$D/test_receipt_time.py"
```

The [device reader](../E10-20261218-D12/check_gpu.py) independently
recomputes the public counts and verifies the closure file digest.
Expect `grant_opened=10`, `withhold_attributed_eperm=10`, `matched=20`,
`verified_reports=141`, `control_reports_excluded=15`, `missing=0` and
an empty `held` list. The [release reader](../E10-20261218-D12/replay.py)
also checks the [25-file manifest](../E10-20261218-D12/manifest.json),
D3/D4 accounting, roster order and distinct Pod UID commitments across
the 40 counted device and inference observations in this release. Its
`device` object is the D2D result. The ten [receipt-time tests](../E10-20261218-D12/test_receipt_time.py)
are software checks and contribute no hardware observations.

### 2. Link the design, roster, session and closure

The two `schedule_sha256` fields have different referents.
[The inventory](../../experiments/HCPU/E10-20261218-D12/gpu.json)
points to the [20-slot roster](../E10-20261218-D12/gpu-plan.json).
[The closure](../../experiments/HCPU/E10-20261218-D12/gpu-closure.json)
points to the [enclosing D12 session](../E10-20261218-D12/gpu-session.json).
The [D1 design](../E10-live-20261218-D1/plan/frozen.json) supplies the
parent coordinates. The [provenance file](../../experiments/HCPU/E10-20261218-D12/provenance.json)
records which bundle was used.

<details>
<summary>Check the source and artifact digests</summary>

```bash
python3 -B - "$D" "$R" "$F" "$A" "$B" <<'PY'
from pathlib import Path
import hashlib, json, sys

d, r, design, a, build = map(Path, sys.argv[1:])
read = lambda path: json.loads(path.read_bytes())
sha = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
plan, session = read(d / "gpu-plan.json"), read(d / "gpu-session.json")
inv, end = read(r / "gpu.json"), read(r / "gpu-closure.json")
assets = read(r / "provenance.json")["measured_assets"]["D12"]
assert sha(design) == session["design_sha256"] == plan["parent_sha256"]
parents = [s["slot"] for s in read(design)["slots"] if s.get("family") == "device"]
assert len(parents) == 20 and parents == [x["parent"] for x in plan["slots"]]
assert session["slots"] == plan["slots"]
assert sha(d / "gpu-plan.json") == session["device_plan_sha256"] == inv["schedule_sha256"]
assert sha(d / "gpu-session.json") == end["schedule_sha256"]
assert sha(r / "gpu.json") == end["inventory_sha256"]
assert assets["frozen_sha256"] == end["frozen_sha256"]
assert assets["bundle_sha256"] == session["assets_sha256"]
assert assets["controller_sha256"] == session["controller_sha256"]
assert session["operator_images"]["original"]["binary_sha256"] == end["closed"]["manager_sha256"]
assert sha(d / "trial_probe.py") == session["predicate_sha256"]
assert sha(d / "receipt_time.py") == session["receipt_time_sha256"]
assert sha(a / "device.c") == "c75c3db49feb22c32dd08efcd1f95162893e1800c8f8b19715dc09ee467e0143"
assert sha(a / "device_authority.py") == "6cf6a9484ee9df074f16cbcd1a3700962d558324292f51209bb7bc4dbff5a1d5"
assert sha(a / "guest_device.py") == "fe62bb0397d20787eec62785cc930bf0a35f8ce1b4455371298b56f1ecac3d4f"
assert read(build)["binary_sha256"] == "06b0ce97ef53daed598a9d47d95bdb6f8de80439c78a711105e2f9be283b15ef"
image_id = "docker.io/" + read(design)["platform"]["image"]
assert hashlib.sha256(image_id.encode()).hexdigest() == inv["cohort"]["image_sha256"]
print("D1 parents, D2D roster, D12 session, source files and closure agree")
PY
```

</details>

### 3. Reconstruct the ten pairs

Read the observed effects before comparing them with the planned arm.
The following check prints reports per pair and counts the controls
separately. It deliberately recomputes agreement from the projected
fields instead of using `expected_effect_and_report` as its input.

```bash
python3 -B - "$D" "$R" <<'PY'
from pathlib import Path
from collections import Counter
import json, sys

d, r = map(Path, sys.argv[1:])
plan = json.loads((d / "gpu-plan.json").read_bytes())
inv = json.loads((r / "gpu.json").read_bytes())
controls, rows = inv["controls_excluded"], inv["observations"]
assert len(controls) == 2 and [x["slot"] for x in controls] == plan["qualification"]
assert len(rows) == len(plan["slots"]) == 20 and not inv["held"] and not inv["not_started"]
for field in ("pod_uid_sha256", "application_cgroup", "pid"):
    assert len({x[field] for x in controls + rows}) == 22
reports, matches = Counter(), Counter()
previous_end = controls[-1]["end_ns"]
print("pair   grant     withhold   reports (grant / withhold)")
for number in range(1, 11):
    pair = rows[2 * number - 2 : 2 * number]
    for j, x in enumerate(pair):
        expected = plan["slots"][2 * number - 2 + j]
        assert all(x[k] == expected[k] for k in ("slot", "pair", "arm"))
        assert x["pair"] == number and x["arm"] == ("grant", "withhold")[j]
        assert x["pid"] == x["tid"] and x["mode"] == 1 and x["generation"] == 2
        assert previous_end < x["begin_ns"] <= x["event_ns"] <= x["end_ns"]
        previous_end = x["end_ns"]
        assert x["pre_valid"] and x["pre_authorized_and_compliant"] and x["post_valid"]
        assert x["pre_conformance"] == "conform"
        assert x["pre_sequence"] == 1 < x["post_sequence"] < x["reports_verified"]
        assert x["terminal"] == "revoked" and x["tables_empty_00"] and x["tables_empty_01"]
        outcome = (x["opened"], x["errno"], x["decision"],
                   x["post_conformance"], x["post_authorized_and_compliant"])
        observed_match = outcome == ((True, 0, 0, "conform", True),
                                     (False, 1, 1, "violation", False))[j]
        assert observed_match == x["expected_effect_and_report"]
        reports[x["arm"]] += x["reports_verified"]
        matches[x["arm"]] += int(observed_match)
    grant, withheld = pair
    print(f'{number:02}     {grant["effect"]:9} {withheld["effect"]:10}',
          grant["reports_verified"], "/", withheld["reports_verified"])
excluded = sum(x["reports_verified"] for x in controls)
assert matches == {"grant": 10, "withhold": 10}
assert reports == {"grant": 69, "withhold": 72} and excluded == 15
print(sum(matches.values()), "matched,", sum(reports.values()), "reports,", excluded, "control reports excluded")
PY
```

These values are regression checks for the pinned publication. For a new
acquisition retain every complete observation, even when it differs from
the expected effect. A different outcome calls for review of that row.

## Architecture

**D** is the signed `AIPlacementDecision`. The operator derives the
`RuntimeSecurityPolicy` **P** for the assigned workload. The agent
applies P to the application cgroup and emits signed runtime reports
**T**. The kernel enforces the rule when the process calls `open`.

```mermaid
flowchart TB
    subgraph External["External controller"]
        I["OpenBao Transit"] -->|signed D| C["Acquisition controller"]
        V["Platform and report verifier"] --> C
        C --> A["Device-only authority"]
        R["Per-Pod archive"]
    end
    subgraph Guest["Confidential VM with K3s and one H100"]
        K["Kubernetes API and RuntimeGuard operator"] -->|P| E["RuntimeGuard agent"]
        E -->|rules for application cgroup| L["BPF LSM file_open"]
        W["Fresh Pod running /rg-device"] -->|one open| L
        L -->|return value| W
        L -->|device event| E
        E --> S["vTPM-signed T and local archive"]
        B["Guest bridge"] -->|permission to attempt| W
        W -->|descriptor result and errno| B
    end
    C -->|publish D| K
    A -->|prepare and confirm| B
    S --> V
    E -->|timestamped event| R
    B -->|assignment and syscall interval| R
    C -->|verification and closure receipts| R
```

There are two decisions in each trial. The controller authorizes the
**attempt** on both arms. The kernel determines whether this process may
**open the device** under the current P. The GPU stays assigned and visible
in both arms. Withholding the device permission leaves D active through
the post-open report. The controller withdraws D later for cleanup.

| Component | Role and implementation reference |
|---|---|
| Device-only transaction | The [external authority](../H100-activation-20261218-A3/device_authority.py) and [guest bridge](../H100-activation-20261218-A3/guest_device.py) coordinate prepare and confirm. Both receipts have `scope=device-only`, `may_launch_model=false` and `may_release_key=false`. |
| Assignment | [Observation code](../H100-activation-20261218-A3/assignment_control.py) relates the Pod and process to the host GPU assignment. Device attestation and the host's Pod-to-GPU mapping are separate checks. |
| Static probe | [device.c](../H100-activation-20261218-A3/device.c) checks the character device, waits on a local socket, records one system call and reports the result. |
| Kernel and agent | The [file-open hook](../../../../ebpf-agent/bpf/agent.bpf.c#L461-L519), [event definitions](../../../../ebpf-agent/bpf/common.h) and [reporting code](../../../../ebpf-agent/cmd/agent/main.go) describe the path. The measured agent is identified by the [A5 build](../../experiments/HCPU/H100-launch-20261218-A5/build.json), including its overlays and embedded BPF object. |
| Attribution | [trial_probe.py](../E10-20261218-D12/trial_probe.py) links the call, one matching event, counter changes and a valid signed report. The [public reader](../E10-20261218-D12/check_gpu.py) checks the exported fields and their digests. |

## Configuration

### Host and controller

The first rows describe the installed and qualified bench. D12 records
the session-specific identities and observations separately. When
replicating the run, capture the actual versions during that boot.

| Layer | Configuration and provenance |
|---|---|
| Confidential platform | One Azure `Standard_NCC40ads_H100_v5`, AMD SEV-SNP, vTPM, Secure Boot, cgroup v2 and one NVIDIA H100 NVL. Require confidential computing on and ready. [Bench qualification](../../experiments/HCPU/H100-install-20261218-A3/README.md) |
| Kernel and GPU | `7.0.0-1019-azure-fde` with BPF LSM, NVIDIA driver `595.91.07` and NVIDIA Container Toolkit `1.20.1`. [Launch baseline](../../experiments/HCPU/H100-launch-20261218-A5/README.md) |
| Kubernetes | [K3s `v1.37.4+k3s1`](../../experiments/HCPU/H100-install-20261218-A1/README.md), containerd, NVIDIA runtime class and [pinned NVIDIA device plugin](../H100-R7-20261217/k3s-r7/plugin-bootstrap.json). |
| Authorization | OpenBao 2.7.3 Transit on the controller, signed placement decision, independent policy and hardware checks, authenticated device-only exchange. [Commissioning architecture](../H100-activation-20261218-A3/README.md) |
| Operator | D12 candidate with `RG_E10_STRICT_RETIREMENT=true`. Preserve the authenticated P specification and generation on explicit withdrawal. Restore the original image at closure. [Session commitments](../E10-20261218-D12/gpu-session.json) |
| Enforcement | Agent built with Go 1.25.0 on linux/amd64. Enforcement mode `enforce`, hook mode `1`, evidence mode `real`, native T signature `ecdsa-p256-sha256`. Hold agent, rule-table identities, boot, driver, GPU and image fixed across both controls and all ten pairs. |

### Measured Pod

The following settings were checked against the 20 formal Pod records
and both controls. The application container ran the probe in the
pinned vLLM image. No Qwen weights were mounted into this container.

| Field | Observed value |
|---|---|
| Image | `vllm/vllm-openai@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484`, `imagePullPolicy=Never` |
| Entrypoint | One container, command `["/rg-device"]`, `NVIDIA_DRIVER_CAPABILITIES=compute,utility` |
| Scheduling | Single selected node, `runtimeClassName=nvidia`, `nvidia.com/gpu=1` limit in the submitted manifest. The admitted Pod had a request and limit of one. |
| Lifecycle | `restartPolicy=Never`, `activeDeadlineSeconds=245`, `terminationGracePeriodSeconds=2`, probe alarm 240 s. Zero container restarts. |
| Isolation | No host PID or shared process namespace. `automountServiceAccountToken=false`, `enableServiceLinks=false`, read-only root filesystem, privilege escalation disabled, all capabilities dropped, `RuntimeDefault` seccomp. |
| Mounts | Read-only executable file at `/rg-device` and read-only per-Pod control directory at `/run/rg-control`. The probe uses the local Unix socket `device.sock`. |
| Device | `/dev/nvidia0` present as a character device with major **195** and minor **0** on this host. A missing node or a different device number is a setup failure. |

The full image ID from the running container includes the registry
prefix `docker.io/`. The public `cohort.image_sha256` is the SHA-256
of this complete UTF-8 image ID. Step 2 reconstructs that value.
It differs from the OCI digest after `@sha256:`.

### Policy contrast

The two arms use `aiops.imperium.io/v1alpha1`, derivation
`runtime-guard-policy-derivation/nvidia-v1`, applied generation **2**
and exactly one application leaf. All four policy classes default to
`deny`. The lists below are the effective values checked in the archived
policies. Each Pod also has its own identity, D and P digests.

| Rule | Grant | Withhold |
|---|---|---|
| `exec.allowedPaths` | `/rg-device` | `/rg-device` |
| `fileAccess.allowedPathPrefixes` | `/dev/null` | `/dev/null` |
| `networkEgress` | No allowed CIDR | No allowed CIDR |
| `deviceAccess.vendor` | `nvidia` | `nvidia` |
| `deviceAccess.requireConfidentialGPU` | `true` | `true` |
| `deviceAccess.allowedDevicePaths` | `/dev/nvidiactl` and `/dev/nvidia0` | `/dev/nvidiactl` only |

The intended permission difference is the single target entry.
On each arm the active P must show `Verified=True`,
`EnforcementReady=True` and the expected cgroup. The controller checks
that the assignment and relevant rule snapshots agree before and after
the call. Keep the Pod, cgroup and process IDs observed on the current
run. The first pair's IDs below are historical examples.

<details>
<summary>Deployment fingerprints and source provenance</summary>

All entries are SHA-256. The D12 records distinguish an image digest, a
running executable, the controller bundle and the source of the check.
The archived controller supplied the device observer. The public
`trial_probe.py` contains the adjustment for formal observations and
the offline `review` function.

| Artifact | Digest |
|---|---|
| Device executable | `a9b544ec33e95fb8af09af0e94b3911569c613b7ca0662456b9d6357d71f9298` |
| D12 observer template `device_batch.py` | `8085c0378e702b4da48927ee8b37eccf1ba972251b8a0fbd312d7794576657be` |
| D12 formal observer `probe.py` | `da97e0527fcbf94d841dd0b26bdd695ceb1d23c64f574e7922bda734dbb10590` |
| Public `trial_probe.py` | `8c7dada5c89ae7bf2fc77e60569330448106fe3c479cfd9961582326c3f4a014` |
| Agent image | `0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756` |
| Agent executable | `06b0ce97ef53daed598a9d47d95bdb6f8de80439c78a711105e2f9be283b15ef` |
| Embedded BPF object | `92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f` |
| D12 manager image | `3c6333f49499c63422245af318b010b4fa979d16405629c205069295a6cdfaac` |
| D12 manager executable | `247045e558d9bfda1f90f090f1b8805de3341b2c90c4633c6a119967acf783db` |
| Restored manager executable | `91f7044c88760ecc1977bec666eee9d3ed5d399df15cbea9b1b7038ab5996cc2` |
| OpenBao executable | `3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8` |
| NVIDIA device plugin image | `c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca` |
| Bundled K3s containerd template | `de4a4afa4ca30e777da8331e8f26bad3616c4fce89cf0c38ea81bf4387c0ce36` |

Consult [gpu-session.json](../E10-20261218-D12/gpu-session.json) for the
manager patch, original image and archive, controller, collector,
readback, rollback, profile and receipt-time digests. A fresh run needs
its own trust material. Original identities and platform measurements
remain in the protected run archive.

</details>

## Rebuild the probe

Use the workspace from step 1 on Linux x86-64. The build below produced
the **819,664-byte** D12 binary from the public C source. The matching
toolchain was Ubuntu 22.04, GCC 11.4.0 (`gcc-11`
`11.4.0-1ubuntu1~22.04.5`), `binutils` `2.38-4ubuntu2.14` and
`libc6-dev:amd64` `2.35-0ubuntu3.19`. Static linking embeds code from the
system libraries. A different toolchain can produce a different digest.

```bash
mkdir "$WORK/probe-build"
cp "$A/device.c" "$WORK/probe-build/device.c"
(
    cd "$WORK/probe-build"
    gcc -O2 -static -s -o device device.c
    python3 -B - <<'PY'
from pathlib import Path
import hashlib

raw = Path("device").read_bytes()
assert len(raw) == 819664
assert hashlib.sha256(raw).hexdigest() == "a9b544ec33e95fb8af09af0e94b3911569c613b7ca0662456b9d6357d71f9298"
print("D12 probe matches byte for byte")
PY
)
```

GCC 11.4.0 warned that the probe ignores the return value of its
diagnostic write to standard output. The source checks the separate
write to the control socket. The build above preserves the measured
source and the original binary digest.

This block only builds and hashes the executable. The in-Pod process
requires its assigned character device and the controller-managed
authorization channel. The [C source](../H100-activation-20261218-A3/device.c)
checks both before performing the single target open.

## Acquisition workflow

A new hardware acquisition requires a provisioned confidential host, the
trusted controller and verifier bundle, a working guest bridge, freshly
enrolled attestation and signing identities, and an isolated evidence
directory. The public reproduction and probe build need none of these.

### Before the first formal Pod

1. **Freeze the roster.** Record the [D1 design](../E10-live-20261218-D1/plan/frozen.json),
   the D2D roster, enclosing session and their digests separately. Reserve
   each attempt before creation. Keep an interrupted attempt under its
   own ID. The roster sets `slot_reissue=false`.
2. **Qualify the boot.** Verify the confidential platform, vTPM,
   GPU readiness, device assignment mechanism, image, operator,
   enforcing agent and empty starting tables. Record the boot, agent,
   table IDs and GPU identity. Confirm the original operator can be
   restored. Keep the two authorities for platform verification and
   permission to attempt the probe distinct.
3. **Run two excluded controls.** Use `D2D-control-grant` followed by
   `D2D-control-withhold`. Check each arm strictly through withdrawal
   and cleanup. The historical controls had eight and seven verified
   reports respectively. Their outcomes qualify the configuration.
   Neither control may fill a formal slot.
4. **Use the recorded order.** For `NN=01` through `10`, run
   `D2D-F-gpu_allow-NN` followed by `D2D-F-gpu_deny-NN`. Create one
   fresh Pod and process for each call. Wait for the previous Pod's
   closure before starting the next. The pair number identifies an
   ordered comparison on the same boot.

### One measured open

1. **Establish identity.** Reconcile the Kubernetes Pod UID and
   container, CRI process, application cgroup, node, Kubelet assignment,
   device number and GPU evidence. Require zero restarts. Confirm the
   device is visible to the running container on both arms.
2. **Apply the signed decision.** Match D, the derived P and the applied
   generation to the leaf and the planned device list. Capture the
   first valid T with `authorizationState=authorized`, `conformance=conform`
   and a positive verifier verdict. Start a continuous archive of
   prepared reports, published reports and verifier receipts.
3. **Authorize one attempt.** The guest bridge checks the local peer.
   The controller checks the platform, assignment and initial evidence
   before confirming the device-only transaction. Both the prepare
   and confirm records set `may_launch_model` and `may_release_key` to
   false. Save the observation and the pre-open rule snapshot.
4. **Measure one call.** The probe verifies character device `195:0`.
   It records worker `CLOCK_MONOTONIC` immediately around
   `open("/dev/nvidia0", O_RDONLY | O_CLOEXEC | O_NOFOLLOW)`, saves
   `errno` and closes any returned descriptor. It sends the result to
   the bridge and waits for controlled exit. Record the file descriptor
   outcome, device number, start and end times.
5. **Attribute the event.** Require exactly one target event with the
   same application cgroup, host PID and TID, `mode=1` and
   `begin_ns ≤ event_ns ≤ end_ns`. The process is single-threaded for
   this operation, so PID and TID agree. Confirm the post-open
   assignment and rule snapshot still match the initial observations.
6. **Check the post-open T.** Match the cgroup, Pod UID, monitor epoch,
   policy generation, policy hash, decision hash and trust binding across
   the two reports. Verify the signed post-open T and the differences
   in `deviceAccessAllowed` and `deviceAccessDenied`. Check agreement
   using the table below. Capture this evidence while D is still active.

| Criterion | Grant | Withhold |
|---|---|---|
| System call | `fd >= 0`, `errno=0` | `fd=-1`, `errno=1` (`EPERM`) |
| Device event | `mode=1`, `decision=0` | `mode=1`, `decision=1` |
| Counter changes (allowed, denied) | `(+1, 0)` | `(0, +1)` |
| Post-open report | `valid=true`, `conform` | `valid=true`, `violation` |
| Post-open authorization state | `authorized` | `authorized` |
| `authorized_and_compliant` | `true` | `false` |

A valid T can faithfully report a violation. An `EPERM` alone cannot
identify which check denied the call. The same-process kernel event,
counter increment and signed post-open T establish attribution here.
A complete contrary result stays in the formal series with
`matched_expected_effect=false`. A missing event, ambiguous counter,
incomplete binding or technical error enters the incident record.

### Retirement and closure

1. Preserve the observed effect and post-open evidence first. Explicitly
   set D's status to `revoked` and read back the same decision UID.
   Keep the process present for the signed authorization transition.
2. Verify a later signed T with `authorizationState=revoked` on the
   original leaf before exit. Preserve the first confirmed revocation
   and the final signed report. More reports can appear between them.
3. Read back the same P identity, specification and generation. Require
   `decision=rejected`, `verificationStatus=Failed` and a false `Verified`
   condition with reason `DecisionRevoked`. An `unknown` authorization
   state cannot establish withdrawal.
4. Complete retirement and remove the decision and Pod. Check the API
   tail against the published sequence and require two empty readings
   of `exec_rules`, `file_rules`, `net_rules` and `cgroup_configs`.
   Keep the reservation, return code, verifier receipts and final
   commitment alongside the original attempt.
5. After the final pair, restore the original manager. Match the executable
   digest across boots and check the PID and container against the CRI
   observation for that boot. The [D12 closure](../../experiments/HCPU/E10-20261218-D12/gpu-closure.json)
   records controller exit 0, no incident and `PowerState/deallocated`
   at `2026-12-18T19:06:12Z`. Its 1,479.35 seconds include startup and
   shutdown. The USD 2.8683 figure is an estimate at USD 6.98 per hour.

### Timekeeping

Use one worker monotonic clock for syscall attribution. The
[receipt-time helper](../E10-20261218-D12/receipt_time.py) checks
report issue time against actual UTC. For an apparent lead of at
most one second, it allows up to 1.1 seconds to reach issue time.
A larger lead or a timeout stops verification. The verifier still
evaluates the original report at real time.

The [session](../E10-20261218-D12/gpu-session.json) separately records
the reservation guard. The preflight required at least seven fresh
ten-second readings, the latest under 20 seconds old, with a corrected
peak below 2.5 seconds. The absolute guard remained five seconds.
D12 used a 3,600-second ceiling including a 900-second shutdown reserve.
These historical values describe the acquisition. They do not measure
kernel latency.

## First pair

These are the first two formal rows in
[gpu.json](../../experiments/HCPU/E10-20261218-D12/gpu.json).
The event offsets below are differences on the worker clock, measured
from the start of each individual call.

| Field | `D2D-F-gpu_allow-01` | `D2D-F-gpu_deny-01` |
|---|---:|---:|
| Application cgroup | 14812 | 15445 |
| Host PID = TID | 11501 | 13396 |
| Event offset | 27,601 ns | 25,100 ns |
| End offset | 72,302 ns | 55,901 ns |
| Decision and result | 0, opened | 1, `EPERM` |
| Pre-open → post-open sequence | 1 → 3 | 1 → 4 |
| First signed revocation in the archive | 5 | 6 |
| Final sequence and verified report count | 7 | 8 |

For the second Pod, the event occurred 25,100 ns into a 55,901 ns
interval. It matches the target cgroup and process. The return was
`EPERM`, the denied counter advanced by one and report 4 was valid
with `violation`. The authorization was still active at report 4.
The first verified withdrawal came later at report 6. Treating the
denial as a consequence of that withdrawal would reverse the recorded
order.

The report counts vary because reports continue through retirement.
Seventeen formal Pods contributed seven reports each. Grant 09
contributed six, and withhold 01 and 10 contributed eight each.
Thus `17 × 7 + 6 + 2 × 8 = 141`. The unit of observation is the open.

## Archive verification

The public release contains pseudonymous identifiers, times, event
fields and digests. The descriptor, per-report counter values and raw
signatures reside in the closed archive. The optional block below is
for its custodian. It uses [the original review function](../E10-20261218-D12/trial_probe.py)
and compares the archived records with the public projection. It
reads stored verifier verdicts. Independent signature verification
requires the original trust anchors and signed platform evidence.

Use the same shell as step 1. Set `D12_ARCHIVE` to the absolute path of
a detached read-only D12 run directory containing `gpu-controls/` and
the two qualification directories. Keep this archive outside the
checkout. The block prints only aggregate counts.

<details>
<summary>Compare the closed archive with the public inventory</summary>

```bash
python3 -B - "$D" "$R" "${D12_ARCHIVE:?Set the detached D12 archive path}" <<'PY'
from pathlib import Path
import hashlib, json, sys

d, r, archive = map(Path, sys.argv[1:])
sys.path.insert(0, str(d.resolve()))
from trial_probe import review

read = lambda file: json.loads(file.read_bytes())
sha = lambda file: hashlib.sha256(file.read_bytes()).hexdigest()
digest = lambda value: hashlib.sha256(value.encode()).hexdigest()
data = read(r / "gpu.json")
area = archive / "gpu-controls"
assert sha(archive / "device") == "a9b544ec33e95fb8af09af0e94b3911569c613b7ca0662456b9d6357d71f9298"
assert sha(area / "probe.py") == read(area / "freeze")["probe"]
groups = [data["controls_excluded"], data["observations"]]
assert list(map(len, groups)) == [2, 20]
counts = [0, 0]
for group, rows in enumerate(groups):
    for i, row in enumerate(rows):
        arm = ("grant", "withhold")[i % 2]
        slot = row["slot"]
        if group == 0:
            w, = [f for f in archive.glob(arm + "-*") if f.is_dir()]
            assert slot == "D2D-control-" + arm
        else:
            w = area / slot
            assert row["arm"] == arm and sha(area / (slot + ".verified")) == row["receipt_sha256"]
            assert read(area / (slot + ".rc")) == 0
        result = review(w, arm)
        assert result["matched_expected_effect"] == row["expected_effect_and_report"]
        assert result["increments"] == ((1, 0) if arm == "grant" else (0, 1))
        obs = read(w / "observation")
        assert obs == read(w / "last.json") and obs["ContainerDeviceObserved"]
        assert digest(obs["UID"]) == row["pod_uid_sha256"]
        assert sha(w / "observation") == row["observations_sha256"]
        assert sha(w / "before.json") == sha(w / "after.json") == row["configuration_sha256"]
        assert sha(w / "active") == row["policy_sha256"]
        assert sha(w / "map-pins") == data["cohort"]["agent_and_tables_sha256"]
        for key, label in (("Boot", "boot"), ("GPU", "gpu"), ("ImageID", "image")):
            assert digest(obs[key]) == data["cohort"][label + "_sha256"]
        call = read(w / "result.json")
        assert (call["major"], call["minor"]) == (195, 0)
        assert (call["begin"], call["end"], call["errno"]) == (row["begin_ns"], row["end_ns"], row["errno"])
        assert read(w / "events") == [[row[k] for k in
            ("event_ns", "application_cgroup", "pid", "tid", "mode", "decision")]]
        active = read(w / "active")
        assert active["spec"]["derivation"]["decisionHash"] == row["decision_sha256"]
        paths = ["/dev/nvidiactl"] + (["/dev/nvidia0"] if arm == "grant" else [])
        assert sorted(active["spec"]["deviceAccess"]["allowedDevicePaths"]) == sorted(paths)
        assert active["status"]["appliedCgroupIDs"] == [str(row["application_cgroup"])]
        assert active["status"]["appliedPolicyGeneration"] == row["generation"]
        spool = w / "archive" / obs["UID"]
        files = sorted(spool.glob("*.published.json"))
        assert len(files) == row["reports_verified"]
        assert len(list(spool.glob("*.verified"))) == len(list(spool.glob("*.prepared.json"))) == len(files)
        for index, file in enumerate(files, 1):
            frame = read(file)
            prepared = read(spool / f"{index:020}.prepared.json")
            verdict = read(spool / f"{index:020}.verified")
            assert verdict["valid"] and verdict["raw"] == sha(file)
            assert all(frame[k] == prepared[k] for k in ("status", "spec"))
            t = frame["status"]
            assert t["evidenceSequence"] == index and t["podUID"] == obs["UID"]
            assert t["policyGeneration"] == row["generation"] and t["decisionHash"] == row["decision_sha256"]
            assert t["policyHash"] == active["spec"]["derivation"]["policyHash"]
            assert not t.get("lossUnknown") and not t.get("eventsDroppedSinceLastEvidence")
        for stage in ("pre", "post"):
            frame = files[row[stage + "_sequence"] - 1]
            assert sha(frame) == row[stage + "_report_sha256"]
            t = read(frame)["status"]
            assert t == read(w / (stage + "-T.json"))["status"]
            assert t["authorizationState"] == "authorized" and t["conformance"] == row[stage + "_conformance"]
        assert sha(files[-1]) == row["terminal_report_sha256"]
        assert read(files[-1])["status"]["authorizationState"] == "revoked"
        revoked = read(w / "revoked-before-exit")
        assert row["post_sequence"] < revoked["seq"] <= len(files)
        assert revoked["controller_mono_ns"] <= read(w / "finish-confirmed")["controller_before_ns"]
        assert read(files[revoked["seq"] - 1])["status"]["authorizationState"] == "revoked"
        assert read(w / "retire-reread")["status"]["decision"] == "revoked"
        mark = read(w / "withdrawn-policy-observed")
        retired = read(w / f'withdrawn-policy-{mark["sample"]:02d}')
        assert retired["spec"] == active["spec"] and retired["metadata"]["uid"] == active["metadata"]["uid"]
        assert retired["metadata"]["generation"] == row["generation"]
        assert retired["status"]["decision"] == "rejected" and retired["status"]["verificationStatus"] == "Failed"
        assert any(c["type"] == "Verified" and c["status"] == "False" and c["reason"] == "DecisionRevoked"
                   for c in retired["status"]["conditions"])
        for n in (0, 1):
            empty = read(w / f"removed-{n:02}.json")
            assert set(empty) == {"exec_rules", "file_rules", "net_rules", "cgroup_configs"}
            assert all(values == [] for values in empty.values())
        counts[group] += len(files)
assert counts == [15, 141]
print("Archive matches 2 controls and 20 formal Pods, 15 and 141 reports respectively")
PY
```

</details>

For the three report digests use the actual published files at the
recorded sequences. The API snapshot and published file can carry
different metadata even when their `status` fields agree. Likewise,
`policy_sha256` commits to the complete active policy file.
`decision_sha256` is the signed decision digest in the derivation and
report. The fields have different meanings.

## Acquisition history

The main changes concerned the kernel interface, collection of the last
reports and preservation of policy identity during withdrawal. The
permission contrast stayed the same. The early records explain the
choice of configuration for D12.

| Stage | What happened | What changed or was retained |
|---|---|---|
| [A3 commissioning](../../experiments/HCPU/H100-install-20261218-A3/README.md) | The first image import lacked the digest alias. The first instrumented agent failed kernel verification. The deployed BTF exposed a four-argument BPF hook. | Verify the manifest and image alias, match the hook declaration to the recorded ABI, preserve earlier denials and check the loaded executable. Both commissioning opens used the corrected agent. |
| [A3 report collection](../H100-activation-20261218-A3/README.md) | Sampling the latest API object captured reports 1 and 3 for the grant. Cleanup still showed four residual cgroup configurations. | [A4 software work](../../experiments/HCPU/H100-install-20261218-A4/README.md) added ordered archival and retirement checks. [A4 device commissioning](../H100-device-20261218-A4/README.md) captured the removal boundary and drained the report stream. Keep the two A4 records separate. |
| [D1 controls](../../review/HCPU/E10-live-20261218-D1/README.md) | The initial pair had the expected return values but lacked terminal revocation evidence. | The second pair kept the processes present until signed withdrawal. Both reached revoked state at sequence 6. These were qualification controls. |
| D2 and D2B | D2 stopped during the withhold control. D2B stopped during the grant control. Both recorded the result of the open but failed to close the complete qualification pair. | No formal slot was reserved in either series. The [earlier schedule](../E10-device-20261218-D2/schedule.json) documents the original device design. Use the D2D roster for D12. |
| D2C during D5A | Three complete pairs yielded six verified opens and 38 reports. Attempt seven, `D2C-F-gpu_allow-04`, opened successfully. Its fourth archived report carried `unknown`. Three reports verified, and both table reads were empty. | Signed revocation before exit was unconfirmed. Keep the seventh attempt on hold and the other 13 slots unstarted. The [D2D plan](../E10-20261218-D12/gpu-plan.json) commits to that inventory under `historical_inventory_sha256`. |
| D6 and D7 qualification | D6 again observed `unknown`. In D7, the decision API confirmed `revoked` but the grant probe's signed T remained at sequence 4 and still said `authorized`. The agent logged generation 2 then 3. | Preserve the authenticated policy generation. The D7 logs identified a generation change. The explanation involving a fallback specification came from code review and regression tests. No final D7 specification snapshot confirmed that explanation directly. |
| D8–D10 | The revised manager preserved the original P on withdrawal. An apparently future report during D8 led to [bounded receipt timing](../E10-20261218-D12/receipt_time.py) in later sessions. | Require explicit status readback and signed revocation on the same leaf. Wait for actual UTC within the stated bound. D3 and D4 keep their own results. D11 was unused. |
| [D12 acquisition](../E10-20261218-D12/gpu-session.json) | A new boot, agent and table identities, retirement procedure and timing logic defined a fresh series. | Start with two controls, then all 20 new D2D slots. Combining six D2C opens with fourteen new ones would violate the single-boot design. All 20 closed. The controller restored the original operator and confirmed deallocation. |

The intermediate D2, D2B, D2C, D6 and D7 details above come from archived
controller records. The public [D12 results](../../experiments/HCPU/E10-20261218-D12/README.md)
and [device plan](../E10-20261218-D12/gpu-plan.json) establish the
formal boundary. The original D2C inventory digest is
`2ec76bec5461ecbfc1d6091f5ae055eb8b956ee8e11209201fc7dfd4a6678c62`.

**Setup time.** D12 retained the common preflight. The archived
[setup milestones](../../experiments/HCPU/E10-20261218-D12/provenance.json)
place the image check at 97.077 s and the cache checkpoint at 238.947 s,
an additional 141.870 s. Checking the cache did not launch Qwen.
The [later device-only preparation](../E10-20261218-D12/next_setup_profile.py)
is a proposed change and contributed no D12 measurement.

### Replication checklist

- Record the probe and image digests, boot, GPU, agent, table identities,
  operator and run-specific D and P identities. Confirm the same assigned
  device on both arms before comparing permissions.
- Keep the two strict control Pods outside the 20 formal slots. Preserve
  arm order, each actual effect and every partial or adverse observation.
- Match one open to one attributed event and one counter increment.
  Check the post-open report while D is active. Verify withdrawal and
  cleanup independently.
- Archive the full report sequence and the public projection separately.
  Record closure, restoration and power-state receipts before finalizing
  the new inventory. Use a new run directory and new identifiers.
