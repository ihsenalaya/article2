# D3 · Authorized inference on a confidential H100

**Experiment 1 in the E10 reviewer guide.** Can a freshly enrolled Pod run
all ten encrypted batches under RuntimeGuard enforcement while its decision
remains active, then retire with signed evidence of withdrawal?

**Observed on 18 December 2026.** Ten evaluable sessions on two boots
produced **100 guarded key deliveries, 1,000 classifications and 708
verified reports**. Eleven D3 attempts were recorded. The held attempt is
preserved in the [incident history](#acquisition-history).

| To reproduce or inspect | Start here |
|---|---|
| Recompute the published counts without a GPU | [Public replay](#public-replay) |
| Follow a request from admission to a classified document | [Architecture](#architecture) and [session workflow](#session-workflow) |
| Match the host, Pod, engine, runtime policy and input order | [Measured configuration](#measured-configuration) |
| Verify the exact application source and policy lists | [Reconstruct the application inputs](#reconstruct-the-application-inputs) |
| Understand the setup attempts and the recovery of session 06 | [Acquisition history](#acquisition-history) |
| Prepare an independent hardware replication | [Replication checklist](#replication-checklist) |

**D3** identifies the experiment. **D8** and **D10** identify the two
acquisition segments. **D12** is the publication that brings their
results together. The [D3 schedule](schedule.json) defines the scientific
conditions. The [combined session record](../E10-20261218-D12/inference-session.json)
identifies the preserved D8 observations, the D10 execution order and the
recovery. The [inference ledger](../../experiments/HCPU/E10-20261218-D12/inference.json)
also contains D4, whose withdrawal after batch three is a separate endpoint.

## Public replay

Use Bash, Git, tar and Python 3.11 or newer with the standard library.
The command blocks were tested with Python 3.12.16 and use the same shell. The first block extracts committed
bytes into a temporary directory, preserving the original line endings and
directory structure. Start inside a clone of
[`ihsenalaya/article2`](https://github.com/ihsenalaya/article2)
containing the [evidence snapshot](https://github.com/ihsenalaya/article2/tree/9bb6cb9e3ef8aa351f7d108b515e9e1af0f0e4f7).
That snapshot predates this guide. A fresh checkout can be obtained with
`git clone --filter=blob:none --no-checkout --single-branch --branch revision/r1-r2-cpu-v2-20261209 https://github.com/ihsenalaya/article2.git`.
Change to the cloned repository before running the block. A partial clone
may fetch missing objects during extraction.

```bash
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
REV=9bb6cb9e3ef8aa351f7d108b515e9e1af0f0e4f7
C=campaigns/r1-r2-cpu-v2-20261209
P="$C/protocol"
H="$C/experiments/HCPU"
D="$P/E10-valid-20261218-D3"
F="$P/E10-20261218-D12"
R="$H/E10-20261218-D12"
Q="$H/E10-live-20261218-D1/q8"
L="$P/E10-live-20261218-D1"
WORK=$(mktemp -d)
git archive "$REV" -- "$D" "$F" "$R" "$Q/linkage.json" "$Q/valid-08/manifest.json" \
  "$L/plan/frozen.json" "$L/app/e10_workload.py" "$P/E10-local-20261218-C1/matrix.py" \
  "$P/E10-owner-P1/workload.json" "$P/H100-R3-20261217" \
  "$P/H100-launch-20261218-A6/stack.json" "$H/H100-launch-20261218-A11/events.json" \
  "$H/HCPU-R1-20261217/kind/batches.json" | tar -xf - -C "$WORK"
cd "$WORK"
python3 -B "$F/replay.py"
python3 -B "$F/check_inference.py" "$R" --self-test
```

[replay.py](../E10-20261218-D12/replay.py) checks 25 committed files,
the schedules and the published results. Its output covers several
experiments. [check_inference.py](../E10-20261218-D12/check_inference.py)
checks the combined inference projection, including the held record.
Expect `positive=10`, `positive_deliveries=100`, `positive_outputs=1000`
and `positive_reports=708`. The combined totals of 21 attempts, 20
evaluable sessions and 1,238 reports include D4. None of these commands
starts a cloud resource, accesses a cluster or requests a key.

### Isolate D3 and verify the segment boundary

This independent check links the design to the schedule and reads the
published rows in order. It also checks the recovery against its parent.
Run Python with assertions enabled.

```bash
python3 -B - "$D" "$F" "$R" "$L" <<'PY'
from pathlib import Path
import hashlib, json, sys

d, f, r, live = map(Path, sys.argv[1:])
read = lambda file: json.loads(file.read_bytes())
sha = lambda file: hashlib.sha256(file.read_bytes()).hexdigest()
plan = read(d / "schedule.json")
session = read(f / "inference-session.json")
ledger = read(r / "inference.json")
history = read(r / "provenance.json")["history"]
cohort = session["cohorts"][0]
assert sha(live / "plan/frozen.json") == plan["parent_sha256"] == session["design_sha256"]
assert sha(d / "schedule.json") == cohort["sha256"]
assert plan["profile_sha256"] == session["profile_sha256"]
assert cohort["standalone_assets_superseded"] == plan["assets_sha256"]
assert len(plan["slots"]) == 10 and plan["withdraw_after_lot"] is None
assert all(x["rows"] == [{"arm": "guard", "lot": i} for i in range(1, 11)]
           for x in plan["slots"])
rows = [x for x in ledger["detail"] if x["slot"].startswith("D3-F-valid-")]
kept = session["D8_preserved"]
assert [(x["slot"], x["verification_sha256"]) for x in rows[:5]] == [
    (x["slot"], x["verified_sha256"]) for x in kept]
assert [x["slot"] for x in rows[5:]] == cohort["ordered_slots"]
assert [x["series"] for x in rows] == ["D8"] * 5 + ["D10"] * 5
held = history["E10-chain-20261218-D8"]["hold"]
assert held["counted"] is False and held["slot"] == "D3-F-valid-06"
assert [x["slot"] for x in ledger["held"]] == [held["slot"]]
assert session["recovery"][rows[5]["slot"]]["parent"] == "D8/" + held["slot"]
assert len({x["pod_uid_sha256"] for x in rows}) == 10
assert all((x["lots_decrypted"], x["classifications"]) == (10, 100) for x in rows)
for segment, expected in (("D8", 349), ("D10", 359)):
    reports = [x["verified_reports"] for x in rows if x["series"] == segment]
    assert sum(reports) == expected
    print(segment, reports, sum(reports))
print("D3", len(rows), sum(x["lots_decrypted"] for x in rows),
      sum(x["classifications"] for x in rows), sum(x["verified_reports"] for x in rows))
PY
```

| Segment | Counted slots in order | Reports per session | Keys | Classifications | Reports |
|---|---|---|---:|---:|---:|
| D8 | 01, 02, 03, 04, 05 | 92, 62, 66, 65, 64 | 50 | 500 | 349 |
| D10 | 06-R1, 07, 08, 09, 10 | 93, 66, 69, 68, 63 | 50 | 500 | 359 |
| **D3** | **10 distinct Pods** | | **100** | **1,000** | **708** |

For example, a reviewer tracing slot 06 should find the held D8 record
in `held`, the parent link in `recovery` and the D10 row for `06-R1` in
`detail`. Only the latter contributes ten batches and 93 verified reports.

<details>
<summary>Check the original linkage reader separately</summary>

```bash
python3 -B "$D/test_d3_linkage.py"
python3 -B "$F/test_receipt_time.py"
```

[LINKAGE.md](LINKAGE.md) documents a single-cohort archive format with
consecutive cumulative exports. The [linkage reader](d3_linkage.py)
expects those prefixes and the original slot names. The final D8/D10
publication uses two boots and a separately named recovery. Use the D12
replay above for that ledger. The two test suites exercise the reader
and receipt clock with fixtures. Neither contributes a hardware observation.

</details>

## Architecture

D3 measures the positive path for **an already authorized inference**.
The external laboratory controller constructs decision **D** from the
frozen profile and obtains an Ed25519 signature from OpenBao Transit.
The Kubernetes operator derives runtime policy **P**. The node agent
enforces it and emits signed reports **T**. The key service evaluates
the current authorization and evidence for each batch.

```mermaid
flowchart TD
    C["External controller · fixed profile and schedule"] -->|decision to sign| B["OpenBao Transit"]
    B -->|signed D| C
    C -->|publish D| O["K3s · RuntimeGuard operator"]
    O -->|derive P for the Pod| A["Node agent · BPF LSM"]
    A -->|enforce before first execution| W["Held container → vLLM → one H100 CC"]
    A -->|signed T reports| V["External verifier"]
    HW["VM, vTPM, GPU evidence and host assignment"] --> V
    V -->|current report and verification| K["Guarded batch key service"]
    C -->|current D and P| K
    K -->|batch challenge| W
    W -->|recipient proof| K
    K -->|one wrapped key per granted batch| W
    W -->|signed receipts and classifications| C
    C -->|withdraw after batch 10| O
```

Arrows show logical dependencies. The controller hosts the broker and
calls an external verifier process. The application exchanges signed
messages through the controller's channel. It has no Kubernetes service
account token. OpenBao signs D, while the broker makes the batch-release
decision. The D3 records establish a preconfigured decision profile.
A live OPA evaluation was measured separately in E10-owner-P1.

| Stage | Implementation reference | What the reviewer should match |
|---|---|---|
| Input and schedule | [D1 design](../E10-live-20261218-D1/plan/frozen.json), [D3 schedule](schedule.json) | Model, ordered document IDs, ten guard requests in every slot |
| Admission and observation | [D1 preflight](../E10-live-20261218-D1/app/e10_preflight.py), [device binding](../E10-live-20261218-D1/app/device_binding.py), [typed gate reader](../E10-live-20261218-D1/gate_q4/live_gate.py) | Pod, generation, node, container, cgroup and GPU assignment remain consistent |
| Guarded delivery | [E10 broker](../E10-live-20261218-D1/gate/e10_broker.py), [C2 broker](../E10-vtpm-20261218-C2/broker.py), [signer](../E10-vtpm-20261218-C2/cmd/sign/main.go) | Fresh challenge, recipient proof, signed evidence and one recorded result per request |
| Inference | [Channel](../E10-live-20261218-D1/app/e10_channel.py), [guest application](../E10-live-20261218-D1/app/e10_workload.py) | Decryption, ordered classification, response signature and result continuity |
| Collection and withdrawal | [Linkage checks](d3_linkage.py), [receipt timing](../E10-20261218-D12/receipt_time.py), [session record](../E10-20261218-D12/inference-session.json) | Report chain, original attempt, terminal state, empty tables and restoration |

These files explain the implementation. The exact deployed build is
identified by the recorded hashes below. A checkout of the current
operator alone cannot recreate the patched manager used on the bench.

## Measured configuration

### Host and controller

| Layer | Configuration and provenance |
|---|---|
| Confidential host | One Azure `Standard_NCC40ads_H100_v5`, AMD SEV-SNP, vTPM and one NVIDIA H100 NVL. Both segment readbacks confirmed CC, Secure Boot and cgroup v2. See [bench qualification](../../experiments/HCPU/H100-install-20261218-A3/README.md). |
| Kernel and runtime | The [bench record](../../experiments/HCPU/H100-launch-20261218-A5/README.md) documents `7.0.0-1019-azure-fde`, BPF LSM, NVIDIA driver `595.91.07` and NVIDIA Container Toolkit `1.20.1`. The [installation record](../../experiments/HCPU/H100-install-20261218-A1/README.md) documents K3s `v1.37.4+k3s1`. |
| Worker software | K3s with containerd, the [pinned NVIDIA plugin](../H100-R7-20261217/k3s-r7/plugin-bootstrap.json), NVIDIA runtime class and a guarded OCI start. Use the active configuration digest below. |
| Agent | [A5 build](../../experiments/HCPU/H100-launch-20261218-A5/build.json), Go 1.25.0 linux/amd64, embedded target BPF object, enforce mode. |
| Manager | D3 candidate with `RG_E10_STRICT_RETIREMENT=true`, followed by restoration of the previous image. Match the candidate binary and patch in [inference-session.json](../E10-20261218-D12/inference-session.json). |
| Decision signer | OpenBao 2.7.3 on the controller. The archived executable matched across D8 and D10. Each deployment needs its own trusted signing and verification identities. |

The host versions above are the installation and qualification baseline.
The workload and runtime hashes below come from the D3 records. The
subsequent inventory of the restored VM cannot establish a D3 VBIOS,
runc or containerd version. In particular, the active containerd
configuration during D3 had a different digest from the restored one.

<details>
<summary>Deployment fingerprints and build provenance</summary>

All entries are SHA-256. The manager and agent image entries are requested
OCI manifest digests, distinct from executable hashes and archive hashes.
Internal `.invalid` names identify preloaded images. They are local labels.
The D8 and D10 application, profile, loaded executables and active
containerd configuration were compared across the archived records.

| Object | Digest |
|---|---|
| Workload image `vllm/vllm-openai` | `cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484` |
| Manager during D3 | `3c6333f49499c63422245af318b010b4fa979d16405629c205069295a6cdfaac` |
| Manager executable | `247045e558d9bfda1f90f090f1b8805de3341b2c90c4633c6a119967acf783db` |
| Manager patch | `3d829443f0971e55c8b33a9a1da9d5684216f30756f935f5dba77fa02dd9deee` |
| Restored manager | `f61da3554fd3d9f87f49334984265873824232dff3291bc14bde5b27a613b3d8` |
| Agent image | `0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756` |
| Agent executable | `06b0ce97ef53daed598a9d47d95bdb6f8de80439c78a711105e2f9be283b15ef` |
| Embedded BPF object | `92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f` |
| NVIDIA device plugin | `c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca` |
| Active containerd configuration | `e006d1c75d65b2573ad04095740f6aee970836605a0ff384aa77846d1fb70632` |
| OpenBao executable | `3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8` |
| Runtime profile source | `617660781a8c34b9a7b7a69b2ff9f544ae2b18b4714f490a6ad187260c42f914` |

For each segment, compare `measured_assets.D8` or `measured_assets.D10`
in [provenance.json](../../experiments/HCPU/E10-20261218-D12/provenance.json).
The bundles differ. The D10 combined reservation supersedes the
standalone D3 asset and lease metadata. Its `cohorts[0].sha256` still
matches the scientific schedule. Do not select the later P1 build.

</details>

### Pod and enforcement

The following settings were checked against the ten counted Pods.
They describe the measured application container. The laboratory
controller supplies the enrollment, assignment, policy and verified
mounts before release. This table is insufficient to start an authorized
workload by itself.

| Field | Value |
|---|---|
| Runtime and resources | `runtimeClassName=nvidia`, one `nvidia.com/gpu` requested and limited, `imagePullPolicy=Never` |
| Lifetime | `restartPolicy=Never`, `activeDeadlineSeconds=490`, `terminationGracePeriodSeconds=4` |
| Isolation | One application container, private PID namespace, `automountServiceAccountToken=false`, `enableServiceLinks=false` |
| Container security | `readOnlyRootFilesystem=true`, `allowPrivilegeEscalation=false`, all capabilities dropped, `RuntimeDefault` seccomp |
| Read-only application mounts | `/models/Qwen2.5-7B-Instruct`, `/opt/rg-verified`, `/opt/rg-dispatch.py`, `/run/rg-session` |
| Writable scratch | `emptyDir` at `/tmp` with 12 GiB limit and memory-backed `emptyDir` at `/dev/shm` with 4 GiB limit |
| Policy | `RuntimeSecurityPolicy`, `aiops.imperium.io/v1alpha1`, generation 2 observed, `enforce`, evidence mode `real` |
| Rights | Default deny for execution, file access, egress and devices. 26 executable paths, 201 file prefixes, one loopback CIDR and five device paths. Confidential NVIDIA GPU required. |

The four allowlists can be recovered from the later
[workload export](../E10-owner-P1/workload.json). Their sorted values
match all ten archived active D3 policies. The comparison below covers
only these four lists. P1 owner-specific requirements are outside D3.
Preserve the workload-specific path review recorded in the
[Q7 profile](../../experiments/HCPU/E10-live-20261218-D1/q7/freeze.json).
The observed process paths depend on the container layout.

### Engine and application

| Component | Fixed value |
|---|---|
| Model | `Qwen/Qwen2.5-7B-Instruct`, revision `a09a35458c702b33eeacc393d103063234e8bc28`, BF16. [Manifest with file hashes](../H100-R3-20261217/inputs.json). |
| Inference stack | vLLM 0.34.0, PyTorch 2.14.0, PyTorch CUDA 13.0, Transformers 5.22.2, tokenizers 0.23.3, flashinfer-python 0.7.3. [Stack](../H100-launch-20261218-A6/stack.json) and [image package inventory](../../experiments/HCPU/H100-R7-20261217/image.json). |
| Engine | `dtype=bfloat16`, `tensor_parallel_size=1`, `max_model_len=4096`, `max_num_seqs=1`, `gpu_memory_utilization=0.70` |
| Initialization | `seed=60001`, `trust_remote_code=False`, `generation_config=vllm`, `enable_flashinfer_autotune=False`, synchronous `InprocClient` |
| Sampling | `temperature=0`, `max_tokens=1`, `logprobs=1` |
| Warm-up | Four fixed prompts with labels A, B, C, A and token IDs 32, 33, 34, 32. Excluded from the 1,000 classifications. |

The application used the following environment settings on both boots.

```text
HF_HUB_OFFLINE=1
TRANSFORMERS_OFFLINE=1
VLLM_NO_USAGE_STATS=1
DO_NOT_TRACK=1
VLLM_CONFIDENTIAL_COMPUTE=1
VLLM_RAISE_ON_LOGIT_NANS=1
VLLM_USE_FLASHINFER_SAMPLER=0
VLLM_USE_DEEP_GEMM=0
VLLM_ENABLE_V1_MULTIPROCESSING=0
VLLM_WORKER_MULTIPROC_METHOD=spawn
NVIDIA_DRIVER_CAPABILITIES=compute,utility
OMP_NUM_THREADS=4
TOKENIZERS_PARALLELISM=false
INPUTRC=/dev/null
```

## Reconstruct the application inputs

### Documents and labels

Use the [CFPB input manifest](../HCPU-R1-20261217/inputs.json) and its
[selector](../HCPU-R1-20261217/assets.py). The source is
`bidyadhar/cfpb_sample_complaints` at revision
`f7cac4ddc30791922532114ccbbed905d64edc94`. The SHA-256 of `source.csv`
is `dc394d7816653895cfa5c3de233f5b64fd7ca59b17fc402b7488e952d672a921`.

1. Read the CSV as `utf-8-sig`. Sort by SHA-256 of the UTF-8 bytes of
   `rg-hcpu-v1/` followed by the complaint ID.
2. Keep records marked `Consent provided` with 150–3000 characters after
   stripping whitespace. Deduplicate globally by SHA-256 of the stripped
   UTF-8 narrative. The document ID is SHA-256 of `CFPB/` plus complaint ID.
3. Draw 100 records round-robin from the three sorted product groups,
   retaining rank within each group. Split the result into ten consecutive
   groups of ten. Compare the ID matrix with `documents` in the D1 design.
4. Use the exact `text()` prompt in [h0.py](../H100-R3-20261217/h0.py)
   and the [adapter](../H100-R3-20261217/model_adapter.py). Apply the model's
   chat template to one user message with the generation prompt enabled.
   Tokenize without additional special tokens.

| Response | Token ID | Product |
|---|---:|---|
| A | 32 | Credit card |
| B | 33 | Credit reporting or other personal consumer reports |
| C | 34 | Student loan |

Every counted session processes the **same 100 document IDs**. The total
of 1,000 counts repeated classifications. It gives no estimate of accuracy
across 1,000 independent documents. Keep narratives and decrypted batches
outside the publication tree.

### Check the exact source bytes without loading the model

The deployed application combines the R3 templates with the changes
in [A6](../H100-launch-20261218-A6/assemble.py),
[A9](../H100-launch-20261218-A9/assemble9.py) and the
[D1 overlay](../E10-live-20261218-D1/app/overlay.py). The following
block reproduces both deployed Python module digests **in memory**.
It also checks the 100 document IDs, model revision, stack, policy lists
and original D1 source references. It requires the public replay
workspace from above. No model weights or raw narratives are read.

```bash
python3 -B - "$P" "$H" "$L" <<'PY'
from pathlib import Path
import hashlib, json, sys

p, h, live = map(Path, sys.argv[1:])
r3 = p / "H100-R3-20261217"
read = lambda file: json.loads(file.read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
design = read(live / "plan/frozen.json")
for source, expected in design["source_pins"].items():
    assert sha((p / source).read_bytes()) == expected, source
batches = read(h / "HCPU-R1-20261217/kind/batches.json")
assert [b["ids"] for b in batches] == design["documents"]
assert len(batches) == 10 and all(len(b["ids"]) == 10 for b in batches)
assert len({i for b in batches for i in b["ids"]}) == 100
model = read(r3 / "inputs.json")["model"]
stack = read(p / "H100-launch-20261218-A6/stack.json")
assert (model["name"], model["revision"]) == (design["platform"]["model"],
                                             design["platform"]["revision"])
assert stack["complete"] is True and stack["image"] == design["platform"]["image"]
assert stack["packages"]["vllm"] == "0.34.0" and design["seed"] == 60001

rights = read(p / "E10-owner-P1/workload.json")["rights"]
lists = {
    "exec": sorted(rights["exec_policy_request"]["allowed_exec_paths"]),
    "fileAccess": sorted(rights["file_policy_request"]["allowed_file_paths"]),
    "networkEgress": sorted(rights["network_policy_request"]["allowed_cidrs"]),
    "deviceAccess": sorted(rights["gpu_access_request"]["allowed_device_paths"]),
}
digest = sha(json.dumps(lists, sort_keys=True, separators=(",", ":")).encode())
assert digest == "fc4f42c605795f7e0325b0d592f19ab00a9d6175995e0d45178d004f1c932304"

def once(src, needle, replacement):
    assert src.count(needle) == 1
    return src.replace(needle, replacement, 1)

source = (r3 / "h0.py").read_bytes().decode()
source = once(source, "OPTIONS = dict(dtype=",
              "OPTIONS = dict(enable_flashinfer_autotune=False, dtype=")
pins = {"VLLM_USE_DEEP_GEMM": "0", "INPUTRC": "/dev/null",
        "VLLM_ENABLE_V1_MULTIPROCESSING": "0"}
before = "    setup_environment()"
source = once(source, before,
    "    check(all(os.environ.get(k)==v for k,v in " + repr(pins) +
    '.items()),"unapproved H0 engine environment")\n' + before)
before = "        params=SamplingParams("
source = once(source, before,
    '        check(type(llm.llm_engine.engine_core).__name__=="InprocClient","wrong engine client")\n'
    "        print('H0 vLLM client verified InprocClient',flush=True)\n" + before)
app = (live / "app/e10_workload.py").read_bytes()
adapter = (r3 / "model_adapter.py").read_bytes() + b"\n\n" + app
assert sha(source.encode()) == "6decea1e389525dc1eb2f8f9a43559a4a3e2350033274f6970de34bae6d1dfd7"
assert sha(adapter) == "0bcdf8f0c44281153afb6cf53a81715168a016a12a884bbe2fa74d16b6e90e63"
print("100 document IDs, 4 policy lists, h0.py and model_adapter.py verified")
PY
```

This reconstructs the application modules. The complete container
launch also depends on the trusted dispatcher, the runtime helpers and
the provisioned trust material described below.

## Session workflow

The unit is **one fresh Pod for ten consecutive guarded batches**.
A single successful classification or one signed T cannot close a slot.

1. **Prepare the segment.** Verify the image and model cache, controller
   bundle, operator and agent digests, device plugin, runtime helpers
   and clock record. Confirm the previous segment's restoration. Use a
   fresh enrollment on the current boot. Require a successful device
   control with permission and an attributed refusal without it. Exclude
   both controls from D3. Check withdrawal and cleanup for each.
2. **Reserve one slot.** Follow the original order in `schedule.json`.
   Every row has `arm=guard` and lots 1 through 10. Assign a unique attempt
   ID before creation. Keep the Pod held at the OCI boundary while reading
   the actual node, Pod UID, container, cgroup, assignment, model and
   image. The `parent` and `previous_epoch` fields are schedule references.
   A Q8 Pod never supplies a D3 observation.
3. **Authorize and enforce.** Construct D for the observed workload and
   selected profile. Sign it with Transit and publish it. The operator
   derives P. Match the applied generation to the observed generation,
   the applied cgroup to the workload leaf and `EnforcementReady=True`.
   Check the fresh platform evidence and the assigned GPU before release.
   The controller must see a usable decision collection and live evidence.
   Keep the workload held if a mandatory check is missing.
4. **Start and qualify the engine.** Release the protected application.
   Check the model revision, tokenizer, package versions, synchronous
   vLLM client, finite CUDA result and four warm-up token IDs. Corroborate
   the process and GPU with the host assignment, CUDA and NVML observations.
   Require zero container restarts. A hardware measurement alone does
   not identify a Kubernetes Pod.
5. **Process each batch.** The broker prepares ten separate AES-256-GCM
   ciphertexts with independent keys and fresh 12-byte IVs. Associated
   data bind the batch index and ordered document IDs. The broker creates
   the next challenge. The guest proves possession of its session recipient
   key. The controller checks the challenge and signature, reads D,
   verifies a newer signed T for the current policy and checks authorization
   again before wrapping the batch key. Record the request sequence, lot,
   evidence digest, broker decision and delivery. A grant must lead to a
   matching decryption receipt from the guest.
6. **Validate the output.** Require the same ten IDs in order, 1–4095
   input tokens, exactly one output token with the recorded label
   mapping, a finite prediction score and a positive elapsed interval.
   Verify the signed response and result chain before advancing.
   Continue through lot ten. D remains active during these deliveries.
7. **Retire before removing the Pod.** After the final result, confirm
   withdrawal of D, reread P with unchanged specification and generation
   and a rejected status, then verify a signed T with authorization
   `revoked`. An unknown state is inconclusive. Remove the Pod and
   require two empty readings of the execution, file, network and
   cgroup tables. Archive the terminal verification and cleanup receipts
   before admitting the next slot.
8. **Close the segment.** Restore the original operator and runtime
   helpers, verify their binary or file digests, and record independent
   confirmation of deallocation. Retain the original verification results,
   including any held attempt. Preserve the boot boundary in the export.

### What changes between batches

For example, the fourth request in D3 follows three verified deliveries.
The controller expects the same session and active decision, the fourth
batch's document IDs, a new challenge, an advancing report sequence and
a current authorization. A successful D3 run records ten grants. In
`inference.json`, `fourth_released` is null for D3 because that field
belongs to the separate D4 withdrawal endpoint. Use `lots_decrypted`
and `classifications` to count D3 work.

The [guest code](../E10-live-20261218-D1/app/e10_workload.py) verifies
Ed25519 commands and uses an RSA-3072 recipient with PSS/SHA-256 proof
of possession. Key wrapping uses OAEP/SHA-256 with the encoded request
as its label. The [companion signer](../E10-vtpm-20261218-C2/cmd/sign/main.go)
covers the request separately from the native report. Inspect the
[broker journal logic](../E10-vtpm-20261218-C2/broker.py) for the
one-use request and delivery transitions. Never publish plaintext,
unwrapped keys, credentials or private signing material.

### Time limits and evidence

| Clock or parameter | Value | How to interpret it |
|---|---:|---|
| Application Pod | 490 s | Active deadline, with a separate 4 s termination grace period |
| Decision | 480 s | Controller sets the deadline relative to issuance. Expiry is separate from the Pod deadline. |
| Report acceptance | 15 s | The verifier's acceptance window stayed unchanged between segments. Each report must also satisfy the other freshness checks. |
| D10 apparently future-dated report | At most 1 s lead | Wait at most 1.1 s for actual UTC. Hold if the lead is larger, time stalls or the record changes. Save the observation and verifier outcome. |
| D3 clock parameters | 5 ms, 4 s, 5 s | The schedule names these `local_gap_limit_ms`, `prospective_hold_seconds` and `clock_guard_seconds`. They serve different checks. |
| D10 preflight | At least 7 fresh readings | Ten-second spacing, last sample under 20 s old, corrected peak under 2.5 s. Preserve the full prelaunch series. |

The [receipt reader](../E10-20261218-D12/receipt_time.py) waits on a
monotonic bound while observing real UTC. It does not substitute a
synthetic verification time during acquisition. The reservation clock
and shutdown margin in the combined session record govern the controller.
They do not extend the validity of D or T. The historical dates and
reservation amounts have no role in a new run.

The ten restricted report sequences contained 678 reports marked
`authorized` and 30 marked `revoked`, all with `conformance=conform`.
This cross-check counted the archived status fields. The public ledger
provides the 708 total and the per-session counts. The terminal reports
explain why report count, current authorization and key delivery must
be recorded separately.

## Acquisition history

These records explain how the working setup was reached. Earlier
qualifications and incomplete attempts remain outside the ten D3
sessions. A new replication can start from the final configuration.

| Stage | What was observed | What carried forward |
|---|---|---|
| [A5](../../experiments/HCPU/H100-launch-20261218-A5/README.md) to [A7](../../experiments/HCPU/H100-launch-20261218-A7/README.md) | A5 reached the Transformers reference, but six vLLM starts yielded no numerical result. [A6](../../experiments/HCPU/H100-launch-20261218-A6/README.md) stopped before a model Pod. A7 stopped at the final Transformers report. | Verify the actual engine and final report. The A6 build disabled FlashInfer autotuning. |
| [A8](../../experiments/HCPU/H100-launch-20261218-A8/README.md) and [A9](../../experiments/HCPU/H100-launch-20261218-A9/README.md) | A8 loaded the model but recorded a runtime violation. A9 produced the expected IDs on both engines, with an unresolved authorization checkpoint. | Keep the pinned in-process engine settings. Check the report while the GPU process can still be attributed. |
| [A10](../../experiments/HCPU/H100-launch-20261218-A10/README.md) and [A11](../../experiments/HCPU/H100-launch-20261218-A11/README.md) | A10 reached valid outputs and then failed the shutdown check. A11 qualified both engines through controlled retirement. | The [A11 workflow](../H100-launch-20261218-A11/README.md) takes a live GPU sample, lets Python callbacks finish under the active policy, then performs the signed checkpoint before withdrawal. |
| [D1 qualification and Q2–Q4](../../review/HCPU/E10-live-20261218-D1/README.md) | The initial controls lacked a terminal revoked report. Q2 did not observe a matching P. Q3 reached the broker but its generic decision list lacked a usable collection version. | Observe withdrawal before Pod removal. Use the typed collection reader and check kind, API version, completeness and resource version. |
| [Q4–Q8](../../review/HCPU/E10-live-20261218-D1/README.md) | Workload process lookups exposed missing path coverage. Q7 recorded the reviewed profile. Eight Q8 sessions closed before an interruption in the next cycle. | Keep the pinned profile, a private PID namespace and fresh identity checks. Keep Q7 cost measurements and Q8 receipts separate from D3. |
| Retirement qualification before D8 | Earlier checks could leave authorization unknown or change the policy generation during withdrawal. | The candidate manager ran with `RG_E10_STRICT_RETIREMENT=true`. D3 preserved the applied specification and generation and verified revocation before removal. |
| D8 | Slots 01–05 closed. Slot 06 produced 100 outputs but live verification stopped at report 56. The saved file timestamp preceded the reported issue time by 26.922 ms. | Keep the attempt held with zero counted outputs. Timing is a possible cause. The original detailed verifier failure was unavailable. |
| D9 | The existing runtime handler differed at byte 247. The D8 and D9 handler files also differed there. The switch stopped before slot reservation. | No model started. Verify the three original helper digests before activating the session-specific paths. |
| D10 | The controller temporarily applied the two required path changes under timed restoration. The receipt reader recorded bounded waits and verifier outcomes. | Link 06-R1 to D8/06, then count 07–10. Restore and verify all three original helpers. D4 follows the D3 segment and has its own outcome rules. |

For D8–D10 use the [incident and asset commitments](../../experiments/HCPU/E10-20261218-D12/provenance.json)
and the [combined plan](../E10-20261218-D12/inference-session.json).
The D8 and D10 measured bundles have different digests. Both used the
same model, workload, manager and verifier. The boot and receipt timing
changed. The D10 duration also covers D4, so it cannot be reported as
D3-only inference time.

## Replication checklist

**For a reviewer with Git access**, run the public checks above. Record
the evidence revision, Python version, segment counts and any failed
assertion. The reader verifies the redacted projection and commitments.
The hashes alone cannot revalidate the original hardware signatures.

**For an independent hardware run**, provision an equivalent confidential
testbed with new laboratory identities. Obtain the measured controller
bundle, preloaded OCI images, manager patch, runtime helpers, verified
model cache, signer and verifier builds, trust reference material and
the authorized input corpus. Some artifacts are represented in this
repository only by their digests. A different build or platform should
be recorded as a separate replication with its own inventory.

- **Before the first slot**, freeze the inputs, profile and slot order.
  Capture boot and version information, qualifying device observations,
  clock checks, helper hashes and the restoration baseline.
- **For every attempt**, record original and replacement IDs, Pod UID
  digest, decision and policy commitments, generation, attestation and
  assignment references, T sequence, ten per-lot outcomes, output counts,
  termination evidence and the two cleanup reads. Preserve unexpected
  outcomes. A lost or ambiguous observation stays in the ledger.
- **At export**, check unique Pods, source document order, per-request
  receipts and closure against the restricted originals. Publish the
  redacted counts with the original attempts, segment differences and
  asset digests. Report missing evidence separately. The observed 708
  reports are a historical count. A new run can have a different report
  count because the observation duration varies.

The endpoint is completion of an authorized, guarded workload followed
by verified retirement. This experiment measures neither model accuracy
nor the cost of the gate. The [paired Q7 study](../../review/HCPU/E10-live-20261218-D1/README.md)
has its own controls and denominators.
