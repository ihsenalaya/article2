# Binding Integrity · Evidence and workload identity

**Experiment 2 in the E10 reviewer guide** · [Experiment 1, D3 Authorized Inference](../E10-valid-20261218-D3/README.md)

Do the placement decision, the enforced policy, the signed runtime report
and the request for a batch key all refer to the same enrolled workload?

**Result.** The offline verifier rejected **128 of 128 binding comparisons**.
The inputs came from **eight closed Q8 Pods** on one confidential H100
boot. Each Pod contributed its initial enrollment and first signed guarded
request to 16 comparisons. During acquisition the eight Pods had received
80 test keys and produced 800 classifications. The retrospective step
issued no keys and made no requests to a running broker.

| Reader goal | Where to start |
|---|---|
| Recompute 128 from the published CSV and JSON | [Public reproduction](#public-reproduction) |
| Trace one Pod from its enrollment to its first request | [Architecture](#architecture) and [worked example](#worked-example) |
| Identify what each of the 16 conditions measures | [Binding conditions](#binding-conditions) |
| Match the host, Pod, engine, rules and software versions | [Configuration](#configuration) |
| Reconstruct the positive sessions and their archived evidence | [Acquisition workflow](#acquisition-workflow) and [archive review](#archive-review) |
| Understand the successive corrections and the stopping point | [How the configuration evolved](#how-the-configuration-evolved) |

**D1** is the acquisition campaign on 18 December 2026. **Q8** is the
functional series under a new decision issuer within D1. **Binding** is
one family of checks on its closed records. The separate D3 acquisition
used a later controller. Its ten sessions do not enter this calculation.

## Public reproduction

Use a Bash shell with Git, tar, `cmp` and Python 3.11 or newer. Steps 1–3 use
only the Python standard library. Step 4 also uses `cryptography`.
The blocks run in order in the same shell. They read committed files,
including on a sparse checkout, and write only to a new temporary directory.
Keep Python assertions enabled. The checked environment used CPython
3.12.16 and `cryptography` 48.0.1.

### 1. Extract the evidence snapshot

Start inside a clone of [ihsenalaya/article2](https://github.com/ihsenalaya/article2)
containing [the snapshot before this guide](https://github.com/ihsenalaya/article2/tree/78392db11def35dbe234708e4f5958e32ba172b1).
For a new clone use
`git clone --filter=blob:none --no-checkout --single-branch --branch revision/r1-r2-cpu-v2-20261209 https://github.com/ihsenalaya/article2.git`
and enter `article2`. A partial clone may fetch objects during extraction.

```bash
set -euo pipefail
umask 077
cd "$(git rev-parse --show-toplevel)"
REV=78392db11def35dbe234708e4f5958e32ba172b1
C=campaigns/r1-r2-cpu-v2-20261209
P="$C/protocol"
H="$C/experiments/HCPU"
D="$P/E10-live-20261218-D1"
R="$H/E10-live-20261218-D1"
Q="$R/q8"
WORK=$(mktemp -d)
git archive "$REV" -- "$D/plan" "$R" "$P/E10-owner-P1/workload.json" \
    "$P/H100-launch-20261218-A6/stack.json" "$H/HCPU-R1-20261217/kind/batches.json" \
    | tar -xf - -C "$WORK"
cd "$WORK"
python3 -B - "$D" "$Q" <<'PY'
from pathlib import Path
import hashlib, sys

assert __debug__ and sys.version_info >= (3, 11)
d, q = map(Path, sys.argv[1:])
pins = {
    d / "plan/frozen.json": "7a0d2b2639cc3889435ca2f0e1043c2305127c79d07d0756e882bc68ced7399c",
    q / "freeze.json": "bd2e26ea6194db9c347fe7a331e3e6c38f142d4559476f7a204bed88b8e47f2f",
    q / "linkage.json": "318ff974808572cebe422446f07d83ba2295907a740df0af91d9d023f75065dd",
    q / "valid-replay.json": "384ed566b29ad78e1196967d3c64e02599127d562f38b90ddab1cb9ba2e62bd3",
    q / "valid-08/SHA256SUMS": "1605c73e8e1be849f988c03698b35e75abdf17884a899d028ae5489807d1fb47",
    q / "contrasts/summary.json": "36f2094381df9df121ab76ddbaf0fa6a21ccd279ea5998bf70d216706c4c22c1",
    q / "contrasts/conditions.csv": "8a917ba189437bc458d8c6b8516be0efd0ff23d0cdca9ddd6501dafaa6ba574d",
}
for path, digest in pins.items():
    assert hashlib.sha256(path.read_bytes()).hexdigest() == digest, path
print("Verified", len(pins), "file digests")
PY
```

### 2. Reconcile the 16 conditions

The [CSV](../../experiments/HCPU/E10-live-20261218-D1/q8/contrasts/conditions.csv)
and [JSON](../../experiments/HCPU/E10-live-20261218-D1/q8/contrasts/summary.json)
contain two families. Compare them row by row, match the condition names
to the [frozen design](../E10-live-20261218-D1/plan/frozen.json), then
select `family == "binding"`. The design reserves ten slots per condition.
The observed denominator comes from the eight archived contexts.

```bash
python3 -B - "$D" "$Q" <<'PY'
from pathlib import Path
from collections import Counter
import csv, json, sys

d, q = map(Path, sys.argv[1:])
plan = json.loads((d / "plan/frozen.json").read_bytes())
cases = Counter(s["case"] for s in plan["slots"] if s.get("family") == "binding")
assert len(cases) == 16 and set(cases.values()) == {10}
base = q / "contrasts"
s = json.loads((base / "summary.json").read_bytes())
assert s["schema"] == "rg-e10-q8-contrasts/v1" and s["historical_only"] is True
assert s["may_release"] is False and s["external_hash_pins_supplied"] is False
assert all(s[k] == 0 for k in ("new_hardware_runs", "keys_released",
           "live_hardware_denials", "independent_physical_negative_trials"))
n = s["distinct_positive_pods"]
assert n == s["initial_platform_contexts"] == s["first_signed_guard_challenges"] == 8
with (base / "conditions.csv").open(newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))
by_id = {(r["family"], r["case"]): r for r in s["observations"]}
assert len(by_id) == len(s["observations"]) == len(rows) == 18
assert set(by_id) == {(r["family"], r["case"]) for r in rows}
for row in rows:
    obs = by_id[row["family"], row["case"]]
    assert all(str(obs[k]) == v for k, v in row.items()), row["case"]
    assert obs["comparisons"] == sum(obs[k] for k in ("rejected", "unexpected", "unsupported"))
binding = {name: r for (group, name), r in by_id.items() if group == "binding"}
assert set(binding) == set(cases)
assert all(r["comparisons"] == r["rejected"] == n and
           r["unexpected"] == r["unsupported"] == 0 for r in binding.values())
assert all(r["with_cofailures"] == (n if r["cofailures"] else 0)
           for r in binding.values())
rejected = sum(r["rejected"] for r in binding.values())
also = sum(r["with_cofailures"] for r in binding.values())
assert (rejected, rejected - also, also) == (128, 48, 80)
print("Binding:", rejected, "rejected,", rejected - also, "alone,", also, "with other findings")
PY
```

The expected line is `Binding: 128 rejected, 48 alone, 80 with other findings`.
“Alone” means the archive lists no second failing check. The unfiltered
JSON total of 136 rejections includes eight report-age comparisons.
Another eight entries belong to the incomplete-report condition. Keep
both quality rows separate from Binding.

### 3. Tie the comparisons to the eight source Pods

Use the [Q8 reservation plan](../../experiments/HCPU/E10-live-20261218-D1/q8/freeze.json),
[identity inventory](../../experiments/HCPU/E10-live-20261218-D1/q8/linkage.json),
[verification receipts](../../experiments/HCPU/E10-live-20261218-D1/q8/valid-replay.json)
and [last cumulative export](../../experiments/HCPU/E10-live-20261218-D1/q8/valid-08/).
The join uses the physical slot and the enrollment file digest. The
positive batch rows carry the parent design label. Earlier `valid-NN`
directories are prefixes of the same observations.

```bash
python3 -B - "$P" "$H" "$D" "$Q" <<'PY'
from pathlib import Path
import hashlib, json, sys

p, h, d, q = map(Path, sys.argv[1:])
read = lambda path: json.loads(path.read_bytes())
sha = lambda data: hashlib.sha256(data).hexdigest()
plan, freeze = read(d / "plan/frozen.json"), read(q / "freeze.json")
assert freeze["design_sha256"] == sha((d / "plan/frozen.json").read_bytes())
assert len(freeze["cycles"]) == 10
link, replay = read(q / "linkage.json"), read(q / "valid-replay.json")
cycles = link["cycles"]
receipts = {r["slot"]: r for r in replay["records"]}
assert len(cycles) == link["distinct_pods"] == len(receipts) == len(replay["records"]) == 8
assert link["cohort"] == "Q8" and link["distinct_lot_nonces"] == 80
for key in ("uid_sha256", "container_sha256", "leaf", "assignment_hash", "binding_sha256",
            "session_sha256", "recipient_sha256", "attestation_nonce_sha256", "decision_hash",
            "policy_hash", "enrollment_challenge_sha256", "enrollment_file_sha256"):
    assert len({c[key] for c in cycles}) == 8, key
for key in ("boot_sha256", "boot_label_sha256", "agent_sha256", "stack_pin", "gpu_sha256"):
    assert len({c[key] for c in cycles}) == 1, key
prefix = q / "valid-08"
for line in (prefix / "SHA256SUMS").read_text().splitlines():
    digest, name = line.split()
    assert sha((prefix / name).read_bytes()) == digest, name
arms = [json.loads(row) for row in (prefix / "arms.jsonl").read_bytes().splitlines()]
assert len(arms) == 80
assert read(prefix / "manifest.json")["design_sha256"] == freeze["design_sha256"]
for i, c in enumerate(cycles, 1):
    f = freeze["cycles"][i - 1]
    assert c["slot"] == f["uid_slot"] == f"D1-Q8-valid-{i:02}"
    assert c["design"] == f["parent"] == f"D1-F-valid-{i:02}"
    assert f["previous_epoch"] == f"D1-Q7-valid-{i:02}"
    assert c["issuer_sha256"] == freeze["decision_pin_sha256"]
    assert c["boot_sha256"] == freeze["boot_sha256"] and c["generation"] == 2
    assert c["image_sha256"] == sha(plan["platform"]["image"].encode())
    assert c["revoked"] is True and c["empty_reads"] == 2
    r = receipts[c["slot"]]
    assert r["enrollment_sha256"] == c["enrollment_file_sha256"]
    assert r["native_signatures"] == c["reports"] == c["verified_live"] + c["verified_at_retirement"]
    assert r["platform_signatures_checked"] and r["historical_only"] and not r["may_release"]
    assert r["companion_signatures"] == r["proofs_of_possession"] == c["grants"] == 10
    assert r["outputs"] == c["classified"] == 100
    assert len(f["rows"]) == len(r["observations"]) == 10
    for lot, obs in enumerate(r["observations"], 1):
        a = arms[10 * (i - 1) + lot - 1]
        assert f["rows"][lot - 1] == {"arm": "guard", "lot": lot}
        assert a["cycle"] == i and a["slot"] == c["design"] + f"-L-{lot:02}"
        assert a["lot"] == obs["lot"] == lot and a["arm"] == obs["arm"] == "guard"
        assert obs["valid"] and obs["observed_delivery"] and obs["authorized_and_compliant"]
        assert obs["reason"] == "grant" and len(a["documents"]) == 10
        assert all(a[k] for k in ("valid", "signature_verified", "authorized_and_compliant",
                                  "delivered", "decrypted"))
live = sum(c["verified_live"] for c in cycles)
retired = sum(c["verified_at_retirement"] for c in cycles)
assert (live, retired) == (517, 32)
assert live + retired == replay["totals"]["native_signatures"] == link["reports"] == 549
assert sum(len(a["documents"]) for a in arms) == replay["totals"]["outputs"] == 800
held = read(q / "hold-09.json")
assert held["closed"] == 8 and held["held"] == "D1-Q8-valid-09" and held["usable_from_hold"] == 0
assert held["not_reserved"] == ["D1-Q8-valid-10"]
print("Q8:", len(cycles), "Pods,", len(arms), "lots, 800 classifications,", live + retired, "reports")

stack = read(p / "H100-launch-20261218-A6/stack.json")
assert stack["complete"] and stack["image"] == plan["platform"]["image"]
assert stack["packages"]["vllm"] == "0.34.0"
batches = read(h / "HCPU-R1-20261217/kind/batches.json")
assert [b["ids"] for b in batches] == plan["documents"]
assert len({i for b in batches for i in b["ids"]}) == 100
rights = read(p / "E10-owner-P1/workload.json")["rights"]
rules = {
    "exec": sorted(rights["exec_policy_request"]["allowed_exec_paths"]),
    "fileAccess": sorted(rights["file_policy_request"]["allowed_file_paths"]),
    "networkEgress": sorted(rights["network_policy_request"]["allowed_cidrs"]),
    "deviceAccess": sorted(rights["gpu_access_request"]["allowed_device_paths"]),
}
digest = sha(json.dumps(rules, sort_keys=True, separators=(",", ":")).encode())
assert digest == "fc4f42c605795f7e0325b0d592f19ab00a9d6175995e0d45178d004f1c932304"
print("Matched model image, 100 document IDs and four policy lists")
PY
```

### 4. Check the published analysis and inventory

The [summary reader](../E10-live-20261218-D1/plan/summary/README.md)
checks continuity across all eight prefixes. The [published analysis](../../experiments/HCPU/E10-live-20261218-D1/q8/analysis/report.json)
records a single source, `valid-08`. Use that single input for byte-for-byte
verification. Passing all eight to `--verify` changes the list of sources.
The
[D1 accounting script](../E10-live-20261218-D1/plan/coverage_d1.py)
also reads other D1 families. Use it to compare the archived inventory
with a fresh calculation. It needs `cryptography` for the separate
signature supplement. Use an environment with `cryptography==48.0.1`
to match this guide.

```bash
python3 -B "$D/plan/summary/report.py" --out "$WORK/all-prefixes" "$Q"/valid-0[1-8]
python3 -B "$D/plan/summary/report.py" --verify --out "$Q/analysis" "$Q/valid-08"
cmp "$WORK/all-prefixes/valid-sessions.csv" "$Q/analysis/valid-sessions.csv"
python3 -B "$D/plan/summary/test_report.py"
python3 -B "$D/plan/test_coverage_d1.py"
python3 -B "$D/plan/coverage_d1.py" > "$WORK/recomputed.json"
python3 -B - "$R/coverage.json" "$WORK/recomputed.json" <<'PY'
from pathlib import Path
import json, sys

original, actual = [json.loads(Path(f).read_bytes()) for f in sys.argv[1:]]
assert original == actual
rows = [r for r in actual["functional_inventory"]["conditions"] if r["family"] == "binding"]
assert len(rows) == 16 and all(r["planned"] == 10 for r in rows)
assert all(r["retrospective"] == dict(comparisons=8, rejected=8, unexpected=0, unsupported=0)
           for r in rows)
print("D1 inventory reproduced, 16 binding conditions")
PY
```

These checks establish consistency of the public records. The per-Pod
signature counts come from the historical verifier. Rechecking original
signatures requires the corresponding closed records. See
[archive review](#archive-review).

## Architecture

**D** is the signed `AIPlacementDecision` for a specific workload.
**P** is the `RuntimeSecurityPolicy` derived from D and applied to the
workload's cgroup. **T** is the signed runtime report from the agent.
The **companion** is a separate signature linking the request to the
enrollment and to the native report. The recipient proves possession of
the key enrolled for the Pod.

```mermaid
flowchart TB
    subgraph A["Acquisition on the confidential H100"]
        I["OpenBao Transit on controller"] -->|signed D| K["K3s API and RuntimeGuard operator"]
        K -->|applied P| E["eBPF agent and cgroup"]
        E -->|enforcement| W["One Pod with vLLM and Qwen"]
        E -->|runtime observations| V["vTPM signing on the guest"]
        V -->|signed T and companion| B["External controller, verifier and broker"]
        K -->|decision and policy state| B
        B -->|fresh batch challenge| W
        W -->|recipient proof| B
        B -->|authorized wrapped batch key| W
        W -->|decryption and output receipts| B
        B --> X["Closed records for Q8 slots 01 to 08"]
    end
    subgraph R["Offline review"]
        X --> Y["Validate each complete session"]
        Y --> Z["Initial enrollment and first request per Pod"]
        Z --> C["16 binding conditions per Pod"]
        C --> S["Aggregate CSV and JSON"]
    end
```

The controller hosted the broker and invoked the verifier. OpenBao Transit
signed placement decisions. The batch-key path was implemented by the
[controller](../E10-vtpm-20261218-C2/controller.py),
[broker](../E10-vtpm-20261218-C2/broker.py) and
[workload](../E10-live-20261218-D1/app/e10_workload.py).
The [D1 deployment description](../E10-live-20261218-D1/README.md)
defines this integration. The later P1 owner-policy service is outside
this path.

| Record | Link the reviewer should check |
|---|---|
| Platform and assignment | Bind the boot, attested GPU, assigned device, node, container, process and cgroup to the observed Pod. The CUDA and NVML checks corroborate the assignment. |
| D and P | Match the Pod UID, decision and policy hashes, generation and applied cgroup. Check readiness before releasing the held workload. |
| T | Follow the sequence and digest chain. Check the decision, policy, generation, Pod UID, cgroup and monitor. Read conformance and authorization separately. |
| Enrollment | Bind the session to its own challenge, attestation nonce, recipient, assignment, D, P, node and GPU. |
| Request and reply | Match the session, arm, request number, lot, challenge and ciphertext digest. Verify the recipient proof, companion and exact T digest, then the delivery receipt. |
| Closure | Check the terminal signed withdrawal, final ledger, four numerical controls, successful exit and two empty reads of the enforcement tables. |

### Worked example

Follow `D1-Q8-valid-01` in [linkage.json](../../experiments/HCPU/E10-live-20261218-D1/q8/linkage.json).
Its parent is `D1-F-valid-01`. Its enrollment file digest is also the
`enrollment_sha256` of the matching entry in
[valid-replay.json](../../experiments/HCPU/E10-live-20261218-D1/q8/valid-replay.json).
The first batch receipt in
[arms.jsonl](../../experiments/HCPU/E10-live-20261218-D1/q8/valid-08/arms.jsonl)
uses `D1-F-valid-01-L-01`. This naming difference is intentional.

* The first guarded request is for lot **1** and has request sequence **1**.
  Its recorded native T sequence is **35**. T reports begin before the
  first request and advance on their own schedule.
* Q8/01 has **65** reports checked during execution and **4** at retirement.
  All ten deliveries are part of the positive-session check. Only the
  first exchange supplies the request for this Pod's binding comparisons.
* For example, `wrong_p` records a disagreement with the expected policy
  and a companion-signature failure. The row contributes **one** rejection
  for this Pod. The two findings concern the same request.

## Binding conditions

The rows below use the exact identifiers in the
[condition ledger](../../experiments/HCPU/E10-live-20261218-D1/q8/contrasts/conditions.csv).
Each row covers the same eight Pods. The last column reports the
additional findings recorded in the [summary](../../experiments/HCPU/E10-live-20261218-D1/q8/contrasts/summary.json).

| Condition | Consistency requirement | Rejected | Additional recorded finding |
|---|---|---:|---|
| `uncertified` | The signing key has a valid attestation-key certification. | 8/8 | None |
| `unapproved_boot` | The boot measurements match the approved PCR composite. | 8/8 | None |
| `stale_gpu` | The archived GPU attestations meet the freshness requirement. | 8/8 | None |
| `cross_session` | The enrollment and request identify the same session. | 8/8 | Request session disagrees |
| `wrong_d` | The report refers to the enrolled decision. | 8/8 | Companion signature |
| `wrong_p` | The report refers to the enrolled policy. | 8/8 | Companion signature |
| `wrong_generation` | The applied policy generation matches. | 8/8 | Companion signature |
| `wrong_uid` | The observed Pod UID matches the enrollment. | 8/8 | Companion signature |
| `wrong_node` | The node identity matches the assignment. | 8/8 | Companion signature |
| `wrong_cgroup` | The workload cgroup matches the enforced leaf. | 8/8 | Companion signature |
| `unassigned_gpu` | The GPU matches the independent device mapping. | 8/8 | Assignment digest |
| `wrong_recipient` | The possession proof belongs to the enrolled recipient. | 8/8 | Recipient commitment |
| `wrong_challenge` | The pending challenge matches the authenticated request. | 8/8 | Companion signature and recipient proof |
| `bad_signature` | The native T signature verifies against the recorded payload. | 8/8 | None |
| `stale_sequence` | The signed request has the pending request number. | 8/8 | None |
| `wrong_lot` | The requested batch matches the pending batch. | 8/8 | None |

Six rows account for **48** rejections with no additional failure
recorded. Ten rows account for **80** with at least one other failing
check. Use `with_cofailures` once per row. Summing individual reasons
would count `wrong_challenge` twice. These are repeated measurements on
eight Pod contexts. The result describes joint rejection where several
checks failed. It does not isolate a causal contribution from each check.

The [D1 plan](../E10-live-20261218-D1/plan/README.md) allocates 16 × 10
physical slots. The [D1 inventory](../../experiments/HCPU/E10-live-20261218-D1/coverage.json)
keeps the retrospective counts in a separate field. The 15 message
checks per signed companion in `valid-replay.json` are a different
verification step. Neither those checks nor Q7 cost measurements enter
the 128.

## Configuration

### Platform and versions

The host entries below come from installation and qualification. The Pod
settings, active policy counts, package versions and warm-up outputs were
checked against the eight retained Q8 records. Later D3 and P1 inventories
describe other launches.

| Layer | Reproduction setting and source |
|---|---|
| Host | One Azure `Standard_NCC40ads_H100_v5`, AMD SEV-SNP, vTPM, Secure Boot, NVIDIA H100 NVL in confidential mode and cgroup v2. [Host qualification](../../experiments/HCPU/H100-install-20261218-A3/README.md) |
| Kernel and NVIDIA runtime | `7.0.0-1019-azure-fde`, BPF LSM, driver `595.91.07`, Container Toolkit `1.20.1`. [Launch baseline](../../experiments/HCPU/H100-launch-20261218-A5/README.md) |
| Orchestration | [K3s `v1.37.4+k3s1`](../../experiments/HCPU/H100-install-20261218-A1/README.md), containerd, [NVIDIA device plugin](../H100-R7-20261217/k3s-r7/plugin-bootstrap.json) and guarded OCI start. Use the D1 images listed below. |
| RuntimeGuard | Agent in `enforce` mode. [Agent build](../../experiments/HCPU/H100-launch-20261218-A5/build.json), [typed decision reader](../E10-live-20261218-D1/gate_q4/live_gate.py), [C2 transport](../E10-vtpm-20261218-C2/README.md). |
| Decision signing | OpenBao 2.7.3 Transit on the controller, non-exportable Ed25519 decision key. Q8 issuer start `2026-12-18T11:44:18Z`, token lifetime 4,899 seconds. The [issuer freeze](../../experiments/HCPU/E10-live-20261218-D1/q8/freeze.json) records both public pins. |
| Evidence | Native T signature `ecdsa-p256-sha256`. Ed25519 controller commands, RSA-3072 recipient with PSS possession proof and OAEP key wrapping, AES-GCM batch encryption. [Workload protocol](../E10-live-20261218-D1/app/e10_workload.py) |
| Model | [Qwen/Qwen2.5-7B-Instruct](../H100-R3-20261217/inputs.json) revision `a09a35458c702b33eeacc393d103063234e8bc28`, BF16, offline weights. |
| Packages | vLLM 0.34.0, PyTorch 2.14.0, CUDA 13.0 as reported by PyTorch, Transformers 5.22.2, tokenizers 0.23.3, flashinfer-python 0.7.3. [Package manifest](../H100-launch-20261218-A6/stack.json) |
| Engine | `tensor_parallel_size=1`, `max_model_len=4096`, `max_num_seqs=1`, `gpu_memory_utilization=0.70`, `seed=60001`, `trust_remote_code=False`, `generation_config=vllm`, `enable_flashinfer_autotune=False`, synchronous `InprocClient`. |
| Predictions | `temperature=0`, `max_tokens=1`, `logprobs=1`. Four numerical controls returned A, B, C, A with token IDs 32, 33, 34, 32. Exclude these from classification totals. |

For the application build, follow the [R3 engine](../H100-R3-20261217/h0.py),
[A6 assembly](../H100-launch-20261218-A6/assemble.py),
[A9 initialization](../H100-launch-20261218-A9/assemble9.py) and
[D1 overlay](../E10-live-20261218-D1/app/overlay.py).
The [source reconstruction in the D3 guide](../E10-valid-20261218-D3/README.md#check-the-exact-source-bytes-without-loading-the-model)
produces the same two application module digests as the Q7/Q8 controller
bundle. Use the D1 manager and Q8 enrollment records for this experiment.

### Pod and enforcement

| Setting | Value observed in Q8/01–08 |
|---|---|
| Container | One application container, private PID namespace, `runtimeClassName=nvidia`, `imagePullPolicy=Never`, `nvidia.com/gpu=1` in requests and limits |
| Lifetime | `restartPolicy=Never`, `activeDeadlineSeconds=490`, `terminationGracePeriodSeconds=4`, zero restarts |
| Access | `automountServiceAccountToken=false`, `enableServiceLinks=false`, read-only root filesystem, privilege escalation disabled, all capabilities dropped, `RuntimeDefault` seccomp |
| Read-only mounts | `/models/Qwen2.5-7B-Instruct`, `/opt/rg-verified`, `/opt/rg-dispatch.py` and `/run/rg-session` |
| Scratch | `emptyDir` at `/tmp` limited to 12 GiB and memory-backed `emptyDir` at `/dev/shm` limited to 4 GiB |
| P | `aiops.imperium.io/v1alpha1`, `RuntimeSecurityPolicy`, `enforcementMode=enforce`, `evidenceMode=real`, applied generation 2, `EnforcementReady=True` |
| Rules | Default deny for all four classes. 26 executable paths, 201 file prefixes, one egress CIDR (`127.0.0.1/32`) and five device paths. NVIDIA confidential GPU required. |

The four sorted lists in step 3 match all eight archived Q8 policies.
The [later public workload file](../E10-owner-P1/workload.json) supplies
these lists only. The canonical digest uses sorted JSON keys and compact
separators. The entire policy hash varies across Pods because of the
workload binding.

<details>
<summary>Application environment shared by all eight Pods</summary>

```text
RG_AUTHORIZED_PHASE=E10
RG_H0_PROFILE=E10-D1
RG_H0_STACK_SHA256=9a4bee8f7876eeaa07ad201be80e2a03cde73f98fcec0afa6ef6a5aacb363bec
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
VLLM_HOST_IP=127.0.0.1
NVIDIA_DRIVER_CAPABILITIES=compute,utility
GLOO_SOCKET_IFNAME=lo
NCCL_SOCKET_IFNAME=lo
OMP_NUM_THREADS=4
TOKENIZERS_PARALLELISM=false
INPUTRC=/dev/null
HOME=/tmp
HF_HOME=/tmp/hf
XDG_CACHE_HOME=/tmp/cache
TRITON_CACHE_DIR=/tmp/triton
CUDA_CACHE_PATH=/tmp/cuda
```

</details>

<details>
<summary>Build and deployment digests</summary>

All entries are SHA-256. OCI entries are manifest digests. The
`image_sha256` in `linkage.json` hashes the complete image reference
string, including `vllm/vllm-openai@sha256:`. The stack pin in the
environment and the byte digest of the package manifest are distinct.

| Artifact | Digest |
|---|---|
| Workload OCI image | `cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484` |
| D1 manager image | `f61da3554fd3d9f87f49334984265873824232dff3291bc14bde5b27a613b3d8` |
| D1 manager executable | `91f7044c88760ecc1977bec666eee9d3ed5d399df15cbea9b1b7038ab5996cc2` |
| Agent image | `0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756` |
| Agent executable | `06b0ce97ef53daed598a9d47d95bdb6f8de80439c78a711105e2f9be283b15ef` |
| OpenBao executable | `3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8` |
| Q8 profile source | `617660781a8c34b9a7b7a69b2ff9f544ae2b18b4714f490a6ad187260c42f914` |
| `stack.json` file | `b4a347f238270305c1581c7b11b4bf730e53b054a0e0aa8bc48c22b302306ea4` |
| Assembled `h0.py` | `6decea1e389525dc1eb2f8f9a43559a4a3e2350033274f6970de34bae6d1dfd7` |
| Assembled `model_adapter.py` | `0bcdf8f0c44281153afb6cf53a81715168a016a12a884bbe2fa74d16b6e90e63` |
| Original Q8 controller schedule | `dbeb3eab876f1103afa56e4a2bdf500b77cceef2399fcb5d781806085761eb1f` |

The manager, agent and OpenBao binary values come from the D1 archive.
Use [freeze.json](../../experiments/HCPU/E10-live-20261218-D1/q8/freeze.json)
for the controller source commitments and the decision issuer rotation.
New deployments require fresh trusted identities and their own evidence
digests.

</details>

## Acquisition workflow

A new acquisition needs a provisioned confidential guest, the private
controller and launch bundle, trusted platform and decision identities,
the cached model and the original source records. The public reproduction
above runs entirely on a CPU. Keep future acquisition IDs and results in
a separate directory.

1. **Freeze the inputs.** Check the [model files](../H100-R3-20261217/inputs.json)
   and the [ten ordered batches](../../experiments/HCPU/HCPU-R1-20261217/kind/batches.json)
   against `plan/frozen.json`. The same 100 CFPB documents appear once
   per Pod in ten groups of ten. The [product check](../../experiments/HCPU/E10-live-20261218-D1/q8/products-valid-08.json)
   distinguishes these 100 documents from the 800 measured predictions.
   Retain the original label order and four numerical controls.
2. **Qualify the platform.** Verify the boot, platform attestation, device
   plugin, protected runtime, agent, tables, issuer and user-space stack.
   The [Q8 device controls](../../experiments/HCPU/E10-live-20261218-D1/q8/controls.json)
   recorded a successful authorized open and an attributed `EPERM` for
   the withheld permission. Both controls reached signed revocation and
   two empty table reads. Exclude these probes from the eight model Pods.
3. **Reserve a fresh session.** Assign the physical slot before Pod
   creation. The [Q8 schedule](../../experiments/HCPU/E10-live-20261218-D1/q8/freeze.json)
   maps each `D1-Q8-valid-NN` to a design parent and a Q7 coordinate.
   Only the Q8 slot identifies the measured attempt. Observe the actual
   node, UID, container, cgroup, image, model and GPU while launch is held.
4. **Authorize and enroll.** Check the signed D, derived P and actual
   applied generation. Confirm the workload leaf and enforcement readiness.
   Bind the recipient to the current assignment and enrollment. Verify
   the attestation nonce, enrollment challenge and assignment record.
   The boot label and vTPM object span the series. The enrollment digest,
   Pod UID, recipient and workload binding are unique per Pod.
5. **Start the model.** Check the engine, package versions, CUDA result,
   four control tokens, and consistency of GPU assignment with CUDA and
   NVML observations. Check that the container has never restarted.
6. **Process lots 1–10 in order.** The broker opens one pending request
   for the next encrypted lot. The recipient signs its challenge. The
   controller checks the enrolled identity, current D and P, signed T,
   matching companion and possession proof. A successful response wraps
   the batch key for that recipient. Match the signed decryption and
   classification receipts to the ten input positions before advancing.
   Use the [application channel](../E10-live-20261218-D1/app/e10_channel.py)
   and [request format](../E10-vtpm-20261218-C2/request.go) as implementation references.
7. **Close and retire.** Preserve the result boundary, final command and
   response chain, complete report stream and model comparison. Require
   signed revocation, verified exit and two empty reads of the execution,
   file, network and cgroup tables. A successful tenth lot alone cannot
   close the slot. Keep an interrupted attempt under its original ID.
8. **Separate the two analyses.** Validate all ten exchanges per closed Pod
   before accepting that Pod as a source. For the Binding table select the
   initial platform context and first signed guarded request once per Pod.
   The complete-session check supplies eligibility, while the first
   exchange supplies the comparison unit.

### Clocks and validity windows

The [D1 gate](../E10-live-20261218-D1/gate_q4/live_gate.py) checks
a 15-second assignment interval and a permit lifetime of at most
15 seconds. The profile expires at the earlier of attestation time
plus 50 seconds and the decision payload's expiration. The checked
snapshot is bounded by the earliest of six seconds from its check, permit
expiry and profile expiry. The [workload](../E10-live-20261218-D1/app/e10_workload.py)
also applies a 15-second pending-delivery timer. These intervals serve
different purposes from the Transit signing-token lifetime, the Pod
deadline and the lease guard. Keep controller and guest monotonic
measurements on their respective machines.

## Archive review

The [linkage checker](../E10-live-20261218-D1/plan/q8_linkage.py) is
read-only. An archive custodian can run the following additional step
from the directory created in step 1 with `Q8_ARCHIVE` set to the
absolute path of a detached D1 acquisition root. The root must include
the Q8 schedule, reservation and closure records and the eight referenced
Pod directories. Public-only reviewers can skip this step.

```bash
python3 -B "$D/plan/q8_linkage.py" "${Q8_ARCHIVE:?Set the detached D1 archive path}" \
    "$Q" --count 8 | python3 -B -c '
from pathlib import Path
import json, sys
assert json.load(sys.stdin) == json.loads(Path(sys.argv[1]).read_bytes())
print("Archived Q8 linkage matches the published inventory")
' "$Q/linkage.json"
```

The eight Pod directories contain the observations, active policy,
transaction records, enrollment, per-lot requests, native reports,
verification receipts and retirement evidence. Keep these records
private. Use the [closed-record documentation](../E10-live-20261218-D1/negative/d1/README.md)
for the separate signature review. The [historical comparison method](../E10-live-20261218-D1/negative/d1/contrasts/README.md)
defines the selection and aggregate export. The recorded review used Q8
only, the eight closed slots in partial-cohort mode and archived platform
signatures and public keys. Its `external_hash_pins_supplied` field is
false. Independent provenance of the enrollment keys needs a separate
trusted source.

| Checkpoint | Expected record |
|---|---|
| Input cohort | Eight distinct Q8 physical slots, one boot, one issuer and one GPU. Each Q8 parent and previous-epoch suffix agrees with its slot. |
| Reports by slot, 01 through 08 | 69, 68, 69, 68, 69, 68, 69, 69. The 517 reports verified during execution and 32 verified at retirement sum to 549. |
| Receipt linkage | Each of the 80 grant records refers to a native report by digest and has a positive verification receipt. |
| Runtime state | 541 reports with `conform` and `authorized`, eight with `conform` and `revoked`. The terminal withdrawal changes authorization independently of conformance. |
| Historical verification totals | 549 native signatures, 80 companions, 80 recipient proofs, 168 signed commands and 176 signed responses. |
| Comparison output | Schema `rg-e10-q8-contrasts/v1`, eight initial contexts, eight first challenges, 16 binding rows, no unexpected or unsupported binding outcomes. |

The report-state split and receipt checks above were taken from the
archived records. The public projection publishes counts and digests.
It omits raw signed payloads, machine access details, recipient material,
plaintext documents and unredacted logs. The
[historical test receipt](../../experiments/HCPU/E10-live-20261218-D1/offline-171.json)
records Python 3.12.14 and eight comparison tests in a 171-test D1 suite.
Step 4 runs a separate set of 12 checks on reporting and accounting.

## How the configuration evolved

The [D1 acquisition log](../../review/HCPU/E10-live-20261218-D1/README.md)
records the attempts in order. Each correction applied to a fresh start.
Earlier runs explain the final configuration and retain their own counts.

| Stage | Observation | Consequence for reproduction |
|---|---|---|
| [Initial controls](../../experiments/HCPU/E10-live-20261218-D1/controls-01.json) | The opens had the expected effects. Both final reports still indicated authorization. The first design reservation was consumed before Pod creation. | Keep the control Pods present until a signed withdrawal is observable. The [second pair](../../experiments/HCPU/E10-live-20261218-D1/controls-02.json) reached revoked state at sequence 6. |
| Q2 | D creation and status were acknowledged. Thirteen reads found no matching P. The trace did not identify a unique cause. | Keep the launch interlock and require a matching enforced policy. Retire the held Pod and inspect the residual tables. |
| Q3 | vLLM started and the possession proof succeeded. The generic collection response lacked a usable `resourceVersion`. No delivery occurred. | Q4 used the [typed collection reader](../E10-live-20261218-D1/gate_q4/live_gate.py) with kind, API version, collection version and completeness checks. |
| Q4–Q5 | Accesses in the private `/proc/62` subtree fell outside the profile. Four exact paths in Q5 still omitted reads of `stat`, `limits` and `mounts`. | Q6 included the reviewed task subtree. The first complete run reached ten batches. This run remains part of Q6. |
| [Q6 cost interruption](../../experiments/HCPU/E10-live-20261218-D1/q6-hold.json) | A later load used the `/proc/63` subtree. A signed violation appeared at report 9. | [Q7](../../experiments/HCPU/E10-live-20261218-D1/q7/freeze.json) covered both 62 and 63 and their recorded tree aliases alongside 64 and 82. The profile retained private PID isolation, default deny and the device and network rules. Review these workload-specific paths when the process layout changes. |
| [Q7 issuer incident](../../experiments/HCPU/E10-live-20261218-D1/q7/close.json) | Two sessions closed. On the third, Transit returned HTTP 403 after the 3,600-second signing token had expired. The three-hour reservation outlasted the token. | Issue a fresh decision identity within the remaining allocation, check both public pins in the empty namespace, run fresh controls and begin Q8 at slot 01. The old two sessions stay in Q7. |
| [Q8/03 clocks](../../experiments/HCPU/E10-live-20261218-D1/clocks/) | A four-sample clock check after closure had a 14.577490 ms discrepancy against a 5 ms threshold. | Keep the closed functional session and exclude that timing set. Three new four-sample sets passed before the next unused start, 04. |
| [Q8/09 retirement](../../experiments/HCPU/E10-live-20261218-D1/q8/hold-09.json) | Ten lots completed and T72 marked a valid output boundary. A separate cumulative lease-clock guard stopped cleanup. A reading after the stop showed 5.02719 s against 5 s. | The settled chain, exit verification, final comparison and two empty reads were missing. Exclude 09 and leave 10 unreserved. The [lease record](../../experiments/HCPU/E10-live-20261218-D1/lease-summary.json) confirms deallocation. Restoration was unverified at that point. |

### Replication checklist

- Keep the original data snapshot and record the software and input
  digests used by the repeat. Use a new destination for every export.
- Compare the eight closed physical IDs with their design and enrollment
  records. Verify the complete positive sessions before selecting first
  requests. Never add cumulative prefixes together.
- Report the number of source Pods, conditions, rejections and comparisons
  with other failures separately. Preserve the two quality rows in the
  source export and exclude them from the Binding calculation.
- If the public checks disagree, identify the first mismatched digest,
  slot or condition. Preserve the source snapshot and the diagnostic
  output so the difference can be investigated.
