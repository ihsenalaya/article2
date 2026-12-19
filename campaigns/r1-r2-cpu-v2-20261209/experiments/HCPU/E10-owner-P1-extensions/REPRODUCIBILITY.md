# RuntimeGuard E10 · Reviewer guide for the enriched owner policy

**Question.** After OPA accepts a request to start a model, can RuntimeGuard
withhold the first application launch when the submitted hardware evidence
fails the model owner's requirements? What do the subsequent signed reports
establish about an admitted workload?

**Evidence snapshot** · [`c22710a441a9b6b5f33e9a59e45724ddaad23761`](https://github.com/ihsenalaya/article2/tree/c22710a441a9b6b5f33e9a59e45724ddaad23761)
on `revision/r1-r2-cpu-v2-20261209` · acquisition on 19 December 2026.
The snapshot predates this guide. All commands below run on local files or
a disposable CPU service. None requires a live cluster, GPU, cloud account,
model download or production credential.

| Reviewer goal | Procedure | What a successful check establishes |
|---|---|---|
| Inspect the published results | [Public replay](#1-public-replay) | File commitments, CPU signatures, outcome counts, timing and consistency of the redacted records |
| Re-evaluate the access policy | [OPA replay](#2-opa-replay) | Case 1 and three fresh CPU requests with the original Rego |
| Rebuild the implementation and repeat the decision paths | [CPU rehearsal](#3-cpu-rehearsal) | Real OPA, OpenBao Transit and Go checks with simulated hardware and kernel state |
| Compare hardware and software versions | [Implementation](#4-implementation-and-versions), [guest](#guest-inventory-after-p9) and [Kubernetes](#kubernetes-inventory-after-restoration) | Separate the original P9 measurements from two later inventories. The second boot reported a different VBIOS. |
| Check the post-admission finding | [P1-B analysis](#6-post-admission-analysis) | Independent arithmetic on the published reports and observer counts |
| Verify original signatures and hardware or repeat acquisition | [Hardware workflow](#5-hardware-workflow) and [evidence access](#7-evidence-access-and-limits) | Requires additional material and, for new measurements, a separately provisioned confidential testbed |

**Main result.** OPA allowed all six hardware requests. Two workloads
started and four were refused before first execution. In [case 6](../E10-owner-P1/06/review.json),
the VM proof passed verification, the GPU proof was absent from the
submitted evidence and the agent returned `GPUProofMissing`. The two
post-admission observations cannot establish an outcome for a separate
policy write or remote command.

**Counting rule.** E10-owner-P1 comprises one formal CPU request and six
formal H100 requests. P9 names the reservation that completed the six.
P1-A and P1-B are retrospective analyses of the **same enriched case 3**.
The CPU rehearsal, diagnostic probes, previous acquisition incidents and
N10 network trials contribute zero additional P1 cases.

## 1. Public replay

### Obtain the exact input tree

Run the following sections in order in one Bash shell, on Linux x86-64.
Use a new directory. If the repository is already available locally,
start at `git rev-parse` inside that repository after setting `REV` and
`C`. The archive reads committed bytes and preserves LF line endings,
independent of the working tree. Keep the two Go modules side by side.

```bash
set -euo pipefail
umask 077
REV=c22710a441a9b6b5f33e9a59e45724ddaad23761
C=campaigns/r1-r2-cpu-v2-20261209
git clone --filter=blob:none --no-checkout --single-branch \
  --branch revision/r1-r2-cpu-v2-20261209 \
  https://github.com/ihsenalaya/article2.git article2-review
cd article2-review
git rev-parse --verify "$REV^{commit}"
WORK=$(mktemp -d)
mkdir "$WORK/tree"
P="$C/protocol/E10-owner-P1"
R="$C/experiments/HCPU/E10-owner-P1"
E="$C/protocol/E10-owner-P1-extensions"
H="$C/experiments/HCPU/E10-owner-P1-extensions"
N="$C/experiments/HCPU/E10-network-20261219-N10"
git archive "$REV" -- operator ebpf-agent "$P" "$R" "$E" "$H" "$N" \
  "$C/experiments/HCPU/H100-R7-20261217/image.json" \
  "$C/protocol/H100-R7-20261217/k3s-r7/plugin-bootstrap.json" \
  "$C/protocol/H100-R7-20261217/k3s-r7/plugin-ref.json" \
  "$C/protocol/H100-R3-20261217/inputs.json" \
  "$C/protocol/H100-launch-20261218-A6/stack.json" | tar -xf - -C "$WORK/tree"
cd "$WORK/tree"
```

The archive contains just the files needed to run the examples. Follow the
source links in the full repository for additional implementation details.
The partial clone may fetch objects while creating the archive. Prepare
Python and any optional tool or module caches before disconnecting.
The test environment for this guide used CPython 3.12.16,
`cryptography` 48.0.1, `cffi` 2.1.1 and `pycparser` 3.12. These are
replay-environment versions. The original acquisition did not pin every
Python package in a public lockfile. A pre-provisioned equivalent
environment may be selected by setting `PYTHON` to its absolute interpreter
path instead of creating the environment below.

```bash
python3.12 -m venv "$WORK/venv"
PYTHON="$WORK/venv/bin/python"
"$PYTHON" -m pip install cryptography==48.0.1 cffi==2.1.1 pycparser==3.12
```

### Verify without OPA, OpenBao or Go

```bash
"$PYTHON" -B "$R/verify.py"
"$PYTHON" -B "$E/post_admission.py"
(cd "$R" && "$PYTHON" -B -m unittest -q publication_test)
(cd "$P" && "$PYTHON" -B -m unittest -q session_enrollment_test rollout_p9_test)
(cd "$E" && "$PYTHON" -B -m unittest -q test_extensions test_post_admission)
```

Expect successful exits, CPU **1/1**, hardware **6/6**, development
**7/7 + 17 checks**, and **OPA re-executed False**. Those denominators
describe records verified by the script. It does not allocate hardware.
The second script checks 45 receipt projections. The three test commands
run 6 publication, 29 enrollment and rollout, and 13 extension tests. Use the explicit test names above.
The [extension controls](../../../protocol/E10-owner-P1-extensions/test_extensions.py)
and [post-admission tests](../../../protocol/E10-owner-P1-extensions/test_post_admission.py)
include checks on incomplete evidence and the distinction between validity
and authorization.

The following independent check ties the workload to its model manifest
and image, and the final preflight to its selected build. Run it at the
same tree root. The model digest covers the sorted compact JSON model
object. It is distinct from a digest of a single weight file.

```bash
"$PYTHON" -B - "$C" <<'PY'
import hashlib, json, pathlib, sys
c = pathlib.Path(sys.argv[1])
p = c / "protocol"
r = c / "experiments/HCPU/E10-owner-P1"
read = lambda path: json.loads(path.read_bytes())
sha = lambda b: hashlib.sha256(b).hexdigest()
m = read(p / "H100-R3-20261217/inputs.json")["model"]
w = read(p / "E10-owner-P1/workload.json")
stack = read(p / "H100-launch-20261218-A6/stack.json")
assert sha(json.dumps(m, sort_keys=True, separators=(",", ":")).encode()) == w["model_digest"]
img = read(c / "experiments/HCPU/H100-R7-20261217/image.json")
assert stack["complete"] is True and stack["image"] == w["image"] == img["image"]
assert len(img["packages"]) == 278
assert all(v in img["packages"][k] for k, v in stack["packages"].items())
plugin = p / "H100-R7-20261217/k3s-r7"
containers = read(plugin / "plugin-bootstrap.json")["spec"]["template"]["spec"]["containers"]
assert containers[0]["image"].split("@")[-1] == read(plugin / "plugin-ref.json")["image"]
s = read(r / "P9-session.json")
for name in ("preflight", "enrollment", "summary"):
    assert sha((r / f"P9-{name}.json").read_bytes()) == s[name + "_sha256"]
f = read(r / "P9-preflight.json")
assert sha((r / "P4-build.json").read_bytes()) == f["build_sha256"]
assert len(f["public_sha256"]) == 14
for name, digest in f["public_sha256"].items():
    assert sha((p / "E10-owner-P1" / name).read_bytes()) == digest, name
print(m["name"], m["revision"], len(m["files"]), sum(f["size"] for f in m["files"]))
print(stack["packages"], stack["torch_cuda"])
# To inspect all image packages, uncomment the following line.
# print(json.dumps(img["packages"], indent=2, sort_keys=True))
PY
```

Run the snippets without Python optimization so that assertions remain
active. The model inventory contains **12 files and 15,242,799,511 bytes**.
Verifying weight bytes on a machine requires the actual files.

## 2. OPA replay

The `downloads` list in the [input manifest](../../../protocol/H100-R3-20261217/inputs.json)
provides the release URLs and expected SHA-256 values for
`opa_linux_amd64_static` and `openbao_2.7.3_linux_amd64.tar.gz`.
Verify those files first. Put the static executable on `PATH` as `opa`
and the extracted OpenBao executable as `bao` for section 3. The archive
and the extracted executable have distinct digests.

The executable names below must resolve to actual binaries. Set an
absolute path directly if the tool is outside `PATH`. Compare bytes with
the [frozen pins](../E10-owner-P1/freeze.json) and [build log](../E10-owner-P1/cpu-run.log).
The same release string can describe different builds.

```bash
OPA=$(realpath "$(command -v opa)")
echo "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c  $OPA" | sha256sum --check
"$PYTHON" -B "$R/verify.py" --opa "$OPA"
"$PYTHON" -B "$E/prepare.py" --opa "$OPA"
```

The first command with `--opa` re-evaluates the archived CPU reader request
and reports **OPA re-executed True**. It reconstructs the six hardware
response commitments from public inputs. Only the restricted replay
can evaluate the exact six original Pod-bound OPA inputs again.
[prepare.py](../../../protocol/E10-owner-P1-extensions/prepare.py) creates
three unique requests signed by disposable principals. Under the same
enriched requirements the owner, reader and owner receive allow, deny
and allow. These are new launch requests, never remote commands in an
existing Pod.

## 3. CPU rehearsal

The [runner](../../../protocol/E10-owner-P1/run_cpu.sh) uses Go 1.25.14,
Bash, Linux child-process tracing, a private Unix socket, an executable
temporary filesystem, OPA and OpenBao. The simulated observer follows
its own short-lived child. Use an environment where this is permitted.
The rehearsal requires neither a loaded BPF program nor a Kubernetes
context. The observer simulation cannot prove host-level enforcement.

| Component | Version or identity used |
|---|---|
| OPA CLI | 1.23.3, Rego v1, build `709b0ad609bf523d997db014361069a2e2ba56c2`, compiled with Go 1.27.5 |
| OpenBao | 2.7.3, build `0439ef5812538733afb277b4445a54706edc1db7`, disposable local Transit signing service |
| Project toolchain | Go 1.25.14 linux/amd64, `CGO_ENABLED=0`, `-trimpath -buildvcs=false` for the CPU tools |
| Operator | [go.mod](../../../../../operator/go.mod) and [go.sum](../../../../../operator/go.sum), Kubernetes libraries 0.29.0, controller-runtime 0.17.0 |
| Agent | [go.mod](../../../../../ebpf-agent/go.mod) and [go.sum](../../../../../ebpf-agent/go.sum), cilium/ebpf 0.22.0, go-tpm 0.9.6, local replacement of the operator with `../operator` |

A populated Go module cache permits an offline run. Otherwise populate it
from the two pinned module trees first. Keep rehearsal output private.
It contains disposable identities and signed test material.

```bash
BAO=$(realpath "$(command -v bao)")
echo "3bc86bbae4adaa1c79bb84670a09d4add3a4a4533d8f7eae95e23127a64a6ff8  $BAO" | sha256sum --check
export GOWORK=off GOTOOLCHAIN=local
test "$(go env GOVERSION)" = go1.25.14
# Only needed to populate an empty module cache, with network access.
# (cd operator && go mod download)
# (cd ebpf-agent && go mod download)
OUT=$(mktemp -d)
GOPROXY=off PYTHON="$PYTHON" OPA="$OPA" BAO="$BAO" \
  bash "$P/run_cpu.sh" "$OUT"
"$PYTHON" -B - "$OUT/replay/summary.json" "$R/cpu-rehearsal.json" <<'PY'
import json, pathlib, sys
fresh, archived = [json.loads(pathlib.Path(f).read_bytes()) for f in sys.argv[1:]]
def outcomes(run):
    return [(x["case"], x["observed"], x["verified_D_to_P"],
             x["child_observer"]["exec_count"], x["child_observer"]["dropped"])
            for x in run["rows"]]
assert fresh["rehearsal"] is True
assert outcomes(fresh) == outcomes(archived)
assert len(fresh["agent_checks"]) == 17
assert set(fresh["agent_checks"]) == set(archived["agent_checks"])
print(outcomes(fresh))
PY
# Compare the five programs and two external binaries with the recorded build.
tail -n 7 "$R/cpu-run.log" | (cd "$OUT" && sha256sum --check)
```

The runner tests the Go packages, builds `gpu-decision`, `owner-policy`,
`verify-evidence`, `agent-owner-check` and `rg-observer`, and calls
[rehearsal.py](../../../protocol/E10-owner-P1/rehearsal.py).
[transit.py](../../../protocol/E10-owner-P1/transit.py) supplies the local
signing service. Attestations, hardware identity and map state are simulated.
Compare the seven outcomes and the 17 checks with
[cpu-rehearsal.json](../E10-owner-P1/cpu-rehearsal.json). Nonces,
timestamps, signatures and process identifiers vary. The five CPU binary
hashes in [cpu-run.log](../E10-owner-P1/cpu-run.log) were reproduced when
checking this guide. CPU binary hashes and deployment hashes have separate
manifests. The optional `verify.py --build` targets a historical P2 build
and is outside this procedure.

## 4. Implementation and versions

### Identify the measured stack

The [workload specification](../../../protocol/E10-owner-P1/workload.json)
fixes the image, model and requested rights. The [P9 preflight](../E10-owner-P1/P9-preflight.json)
identifies the controller files and deployment build. The [session ledger](../E10-owner-P1/P9-session.json)
records [`5f2700a35485a415ef1718cee27923b7c156ac5c`](https://github.com/ihsenalaya/article2/tree/5f2700a35485a415ef1718cee27923b7c156ac5c)
as the acquisition source. Section 1 uses the later evidence snapshot
because it also contains the results, the map replay adapter and P1-B.
The check above compares all 14 public P9 source hashes with the preflight.

| Layer | Version or configuration | Evidence and scope |
|---|---|---|
| Host | One Azure `Standard_NCC40ads_H100_v5`, H100 NVL, confidential computing ON, AMD SEV-SNP, vTPM, Secure Boot, Linux `7.0.0-1019-azure-fde` | [Bench](../H100-install-20261218-A3/README.md), [platform checks](../H100-launch-20261218-A5/README.md) and [P9 rollout](../../../protocol/E10-owner-P1/rollout_p9.py) |
| Azure image | Generation 2 ConfidentialVM, Linux, `cgpu-NCC-2404-base-image` version `2404.20261014.0` | Azure configuration read at 12:03:26 UTC on 19 December 2026 on the deallocated VM. The image reference matches the earlier bench record. Azure reported Secure Boot and vTPM enabled. |
| GPU enrollment | GH100, NVIDIA driver `595.91.07`, VBIOS `96.00.9F.00.04`, ES384 | Restricted P9 enrollment anchors. Their canonical JSON SHA-256 matches `trust_sha256` in the [public projection](../E10-owner-P1/P9-enrollment.json). |
| Orchestration | K3s `v1.37.4+k3s1` (build `75430119`), containerd, NVIDIA Container Toolkit `1.20.1` | [Installation record](../H100-install-20261218-A1/README.md) and [A5](../H100-launch-20261218-A5/README.md) describe this bench. P9 did not republish a complete component inventory. |
| RuntimeGuard | Operator, per-node agent, BPF LSM in enforce mode, OCI hold before the application, independent execution observer | [P4 build](../E10-owner-P1/P4-build.json) selected for P9. [Builder](../../../protocol/E10-owner-P1/build_p4.py) uses LLVM 14 and the target kernel header. |
| Inference | vLLM 0.34.0, PyTorch 2.14.0, Transformers 5.22.2, tokenizers 0.23.3, flashinfer-python 0.7.3 | [Image inventory](../../../protocol/H100-launch-20261218-A6/stack.json). Both restricted P9 application results agree. vLLM runs inference. |
| CUDA | Image `CUDA_VERSION=13.0.2`, PyTorch reports `13.0` | [Image metadata](../H100-R7-20261217/image.json) and the PyTorch build field record different levels of precision. |
| Weights | `Qwen/Qwen2.5-7B-Instruct`, revision `a09a35458c702b33eeacc393d103063234e8bc28`, four weight shards | [Input manifest](../../../protocol/H100-R3-20261217/inputs.json) includes sizes and digests for all 12 files. |

Record the following SHA-256 values separately. The OCI values identify
manifests. The build record also lists archive digests and seven binary
digests. The internal `.invalid` names are local image labels.

| Object | SHA-256 |
|---|---|
| Model manifest object | `bc3866abb6a2018c783cf7c09857a5e294e31e7d518eb0321013c76472917c6f` |
| `vllm/vllm-openai` | `cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484` |
| `P4-build.json` | `c9c9659adaaea3720e017bd701427a1d500d23783bd8703626e9fc85c9378b25` |
| Manager image | `f05c77d8c787a20f8103ce09da6237d9ba73b2098216c3a146a6c576ddeb41ff` |
| Agent image | `ea39834a0ca5e36081fa93ee66eae49f0716acb6445fbc91b8c6fa78fbf85996` |
| Target BPF object | `92563eeae21846711465685418680f362e90de990c09f95e4655c6a05fc5498f` |
| Deployed evidence verifier | `289b94b03d1e6d412be228f64f118a578556c5ffc4b555aea402a6ad586e18ca` |

### Guest inventory after P9

Two sources answer different questions. The acquisition ledger identifies
the software used for the formal requests. A read-only inventory on
19 December 2026 at 12:13:18 UTC identifies the installed software on
the same Azure VM after restoration and a fresh boot. No inference workload
was launched for either inventory. A device, Pod or process identity from a
later boot cannot be carried back into P9.

| Guest component | Direct observation |
|---|---|
| OS | Ubuntu 24.04.5 LTS (noble), x86-64, glibc 2.39, systemd 255, Python 3.12.3 |
| CPU and memory | AMD EPYC 9V84, 40 visible CPUs, one NUMA node, `MemTotal=328904128 kB`, 4096-byte pages |
| Kernel | `7.0.0-1019-azure-fde`, Ubuntu package `7.0.0-1019.19~24.04.1`, SMP PREEMPT, Secure Boot enabled, cgroup v2 |
| Active LSM order | `lockdown,capability,landlock,yama,apparmor,bpf,ima,evm` |
| BPF tooling | bpftool 7.7.0 reports libbpf 1.7. The Ubuntu `libbpf1` package has its own version below. |
| GPU | H100 NVL, 95,830 MiB reported memory, compute capability 9.0, driver and loaded module 595.91.07, VBIOS 96.00.9F.00.04 |
| OCI tools | NVIDIA Container Toolkit, CLI, library and runtime 1.20.1. K3s bundles runc 1.6.0 (`v1.6.0-0-g8445dfb`, OCI spec 1.3.0). |
| K3s tools | `v1.37.4+k3s1`, Go 1.26.12, bundled containerd and ctr `v2.3.8-k3s1`, crictl `v1.37.0-k3s1`. Ubuntu also has the separate `containerd.io` package 2.4.1. |

Read the CUDA values by layer. The driver reports a CUDA compatibility
level of 13.2 in `nvidia-smi`. The image environment records 13.0.2.
The installed `nvidia-cuda-runtime` distribution is 13.0.96, and the
PyTorch build reports 13.0. The image inventory lists **278 package
names**, including Triton 3.8.0, NumPy 2.2.6, safetensors 0.8.0, cuBLAS
13.1.1.3, cuDNN 9.24.0.43 and NCCL 2.31.2. Multiple distributions may be
present for a package. The application version fields identify the five
packages actually checked at inference time.

<details>
<summary>Kernel settings and package versions from the guest</summary>

Compare the running kernel with the `1019` profile in the
[kernel comparison](../H100-R7-20261217/kernel-comparison.json) and
[boot record](../H100-R7-20261217/after1019.log). The SHA-256 of
`/boot/config-7.0.0-1019-azure-fde` was
`ca7cadac3a88e8e7ac52fdcd1d8f05cb2c69bd5eab6998883a32e3e2b6ffa4ee`.
The SHA-256 of the live `/sys/kernel/btf/vmlinux` was
`dd167c3d20371474621051166bac1a9ea4c94664b5813bb5e0972ee6741ddc36`.
These identify the kernel configuration and BTF respectively. The
generated header and final BPF object have their own digests in P4.

```text
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_BPF_JIT=y
CONFIG_BPF_JIT_ALWAYS_ON=y
CONFIG_BPF_LSM=y
CONFIG_CGROUPS=y
CONFIG_CGROUP_SCHED=y
CONFIG_CGROUP_BPF=y
CONFIG_NAMESPACES=y
CONFIG_PID_NS=y
CONFIG_NET_NS=y
CONFIG_PERF_EVENTS=y
CONFIG_TRACEPOINTS=y
CONFIG_X86_64=y
CONFIG_AMD_MEM_ENCRYPT=y
CONFIG_EFI=y
CONFIG_EFI_STUB=y
CONFIG_HZ=1000
CONFIG_KPROBES=y
CONFIG_MODULE_SIG=y
CONFIG_BLK_DEV_DM=y
CONFIG_DM_CRYPT=m
CONFIG_TCG_TPM=y
CONFIG_TCG_CRB=y
CONFIG_SEV_GUEST=m
CONFIG_IOMMU_SUPPORT=y
CONFIG_OVERLAY_FS=m
CONFIG_SECURITY=y
CONFIG_SECURITYFS=y
CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor,bpf"
CONFIG_DEBUG_INFO_BTF=y
CONFIG_DEBUG_INFO_BTF_MODULES=y
CONFIG_FTRACE=y
CONFIG_BPF_EVENTS=y
```

These 31 guest package versions were checked against a second inventory.
All agreed after removing architecture qualifiers from the package names.
The second inventory contained 898 installed Debian packages. Its full
SHA-256 was `17619469e3e3e843625f64d4e600a988fcbebc104b9280535680763324f85ecc`.
The digest covers sorted, unique `binary:Package=Version` lines including
architecture qualifiers, in the C locale, with one LF after each line.
The replay tools, guest and image are separate environments. For example,
the guest interpreter reported Python 3.12.3 with cryptography 41.0.7,
while the review environment used Python 3.12.16 with cryptography 48.0.1.
The second guest also had Docker CE 29.9.0. The Kubernetes node reported
containerd as its runtime. The kernel module package
`linux-modules-nvidia-595-server-open-7.0.0-1019-azure-fde` was
`7.0.0-1019.19~24.04.1`.

```text
bpftrace=0.20.2-1ubuntu4.3
containerd.io=2.4.1-2~ubuntu.24.04~noble
libapparmor1=4.0.1really4.0.1-0ubuntu0.24.04.8
libbpf1=1:1.3.0-2build2
libbpfcc=0.29.1+ds-1ubuntu7
libc6=2.39-0ubuntu8.9
libelf1t64=0.190-1.1ubuntu0.1
libnvidia-container-tools=1.20.1-1
libnvidia-container1=1.20.1-1
libseccomp2=2.5.5-1ubuntu3.1
libssl3t64=3.0.13-0ubuntu3.16
libtss2-esys-3.0.2-0t64=4.0.1-7.1ubuntu5.1
libtss2-mu-4.0.1-0t64=4.0.1-7.1ubuntu5.1
libtss2-rc0t64=4.0.1-7.1ubuntu5.1
libtss2-sys1t64=4.0.1-7.1ubuntu5.1
libtss2-tcti-cmd0t64=4.0.1-7.1ubuntu5.1
libtss2-tcti-device0t64=4.0.1-7.1ubuntu5.1
libtss2-tcti-mssim0t64=4.0.1-7.1ubuntu5.1
libtss2-tcti-swtpm0t64=4.0.1-7.1ubuntu5.1
linux-image-7.0.0-1019-azure-fde=7.0.0-1019.19~24.04.1
linux-modules-7.0.0-1019-azure-fde=7.0.0-1019.19~24.04.1
mokutil=0.6.0-2build3
nvidia-container-toolkit-base=1.20.1-1
nvidia-container-toolkit=1.20.1-1
nvidia-driver-595-server-open=595.91.07-0ubuntu0.24.04.1
nvidia-kernel-common-595-server=595.91.07-0ubuntu0.24.04.1
nvidia-utils-595-server=595.91.07-0ubuntu0.24.04.1
openssl=3.0.13-0ubuntu3.16
python3-cryptography=41.0.7-4ubuntu0.4
python3=3.12.3-0ubuntu2.1
systemd=255.4-1ubuntu8.17
```

</details>

### Controller and Kubernetes components

The formal workload used **OPA 1.23.3** on the controller. The
[P9 adapter](../../../protocol/E10-owner-P1/p1_adapter_p9.py) checks
the OPA digest against the freeze and [owner.py](../../../protocol/E10-owner-P1/owner.py)
runs `opa eval` for each request. The adapter sends permitted decisions
to a controller-local **OpenBao 2.7.3** Transit service over a Unix socket.
The archived P9 OpenBao executable and the controller OPA executable
matched the SHA-256 values in sections 2 and 3. These releases were
verified using their binary version output. Neither decision path depends
on finding an OPA or OpenBao Pod on the worker.

The Kubernetes operator is a Deployment and the agent is a DaemonSet.
The Kubernetes client libraries in the Go modules have their own versions,
listed in section 3. The server version is given below.
The private owner-phase and verified-phase readbacks matched both
manager and agent image and binary digests in `P4-build.json`. Both
workloads were restored at closure. The historical [device plugin manifest](../../../protocol/H100-R7-20261217/k3s-r7/plugin-bootstrap.json)
pins `nvcr.io/nvidia/k8s-device-plugin` at
`sha256:c62cc3a8b7c35422067b0f8f7e9b04c935245d86edf1e16257951bee79f5a5ca`.
The [image labels](../../../protocol/H100-R7-20261217/k3s-r7/plugin-ref.json)
record revision `17ab9a55d400ecc8d5a6c781a35f2744907fdd60`.

### Kubernetes inventory after restoration

At 12:20:11 UTC on 19 December 2026 a second read-only check queried
the client, API server and node. At 12:20:33 UTC it checked Pod phases,
image references and the container runtime. The node reported Ubuntu
24.04.5 LTS, the same `7.0.0-1019-azure-fde` kernel and
`containerd://2.3.8-k3s1`. The NVIDIA utility reported CC mode ON
and the ready state. The API returned no standalone kube-proxy version.

**VBIOS differed between boots.** The enrolled P9 value and the first
inventory both read `96.00.9F.00.04`. The second inventory read
`96.00.88.00.11` with the same driver (595.91.07), GPU model and visible
memory. The Azure VM identity, kernel configuration digest and live BTF
digest matched across these two inventories. They do not prove physical
GPU continuity. P9 requires the approved GPU software baseline. Treat the
second observation as a configuration difference. It cannot certify a
fresh P9-equivalent enrollment or replace the original observation.

| Check | Observation |
|---|---|
| API server, client, kubelet | All `v1.37.4+k3s1`. Client and server Git commit `7543011913203918f19d4049d8cc58ab42d67605`, Go 1.26.12, linux/amd64. |
| Kustomize | `v5.8.1` from the client version response |
| Container Runtime Interface | containerd `v2.3.8-k3s1`, runtime API `v1`. The node and CRI responses agree with the bundled binary. |
| System Pods | CoreDNS 1.15.0 and NVIDIA device plugin running. Klipper Helm `v0.14.2-build20261207` succeeded and terminated with reason `Completed`. |
| Cached images | `rancher/mirrored-pause:3.10.2` and the pinned vLLM image were present. Cache presence alone does not establish execution. |
| RuntimeGuard | Agent and manager running. Both requested image digests match the P9 restoration receipt. Use the earlier P4 table for the formal owner phase. |

The plugin image matched the pinned manifest above. No Pod image named
`opa` or `openbao` appeared in the version query. The controller source
and executable digests establish their placement and versions for P9.

<details>
<summary>Image, binary and configuration digests after restoration</summary>

Compare the same kind of digest. The RuntimeGuard rows below use the
references requested in the Pod specifications. A local OCI import can
report a different image ID in container status. The CoreDNS and Helm
rows use the image IDs returned by Kubernetes. The pause entry comes
from the local image inventory.

| Object | SHA-256 |
|---|---|
| CoreDNS | `0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26` |
| Klipper Helm | `16eb9e59f826bc37a35fd1d128203100dbc75dce31d18e7a284fe7a35415b163` |
| Pause | `f548e0e8e3dc1896ca956272154dde3314e8cc4fde0a57577ee9fa1c63f5baf4` |
| Restored manager | `f61da3554fd3d9f87f49334984265873824232dff3291bc14bde5b27a613b3d8` |
| Restored agent | `0d55e6f26020bbf070fa31ba11428b8ac86ca2aeb796f57a61a7c2b68d187756` |
| K3s executable | `ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107` |
| K3s containerd, ctr and crictl executable bytes | `73c503b4bd71595d61cf8999f50623dd03b422ab001183d5d825072f14977aee` |
| K3s runc executable | `07e2cd1be0302c17dc2e26a6ed44c782db036af07b591390ba784ada52c1f544` |
| Active containerd configuration | `de4a4afa4ca30e777da8331e8f26bad3616c4fce89cf0c38ea81bf4387c0ce36` |

The containerd configuration digest also appears in the
[earlier K3s check](../H100-R7-20261217/k3s-final.log).
The listed executables were hashed on the second inventory boot.
The bundled runc executable reports libseccomp 2.6.2. The system package
`libseccomp2` in the guest inventory is version 2.5.5.

</details>

### Workload and acceptance criteria

The staged P9 configuration used the following vLLM parameters for the
classification workload. These values come from the archived application
configuration. The [earlier template](../../../protocol/H100-R3-20261217/h0.py)
and [A6 revision](../../../protocol/H100-launch-20261218-A6/README.md)
document its evolution. The staged bundle is required for byte identity.

| Parameters | Values |
|---|---|
| `dtype`, `tensor_parallel_size`, `gpu_memory_utilization` | `bfloat16`, `1`, `0.70` |
| `max_model_len`, `max_num_seqs`, `seed` | `4096`, `1`, `60001` |
| `trust_remote_code`, `generation_config`, `enable_flashinfer_autotune` | `False`, `vllm`, `False` |
| `temperature`, `max_tokens`, `logprobs` | `0`, `1`, `1` |

The [corpus selector](../../../protocol/HCPU-R1-20261217/assets.py) uses
the [pinned CFPB source](../../../protocol/HCPU-R1-20261217/inputs.json)
from `bidyadhar/cfpb_sample_complaints` at revision
`f7cac4ddc30791922532114ccbbed905d64edc94`. Check the `source.csv` SHA-256
against `dc394d7816653895cfa5c3de233f5b64fd7ca59b17fc402b7488e952d672a921`.
Read the CSV as `utf-8-sig`. Sort by SHA-256 of `rg-hcpu-v1/` followed by
the complaint ID. Retain consented narratives of 150–3000 characters after
stripping whitespace. Deduplicate globally by SHA-256 of the stripped UTF-8
text before grouping. Set the record ID to SHA-256 of `CFPB/` followed by
the complaint ID. Select 100 unique records round-robin across the three
sorted product groups, preserving rank within each group.
Lot 1 contains the first ten in order. The [broker](../../../protocol/E10-live-20261218-D1/gate/e10_broker.py)
encrypts each lot with AES-256-GCM and a fresh 12-byte IV. Associated data
bind the batch number and ordered IDs. The [model adapter](../../../protocol/H100-R3-20261217/model_adapter.py)
uses the H0 `text` function, a single user message, the tokenizer's chat
template with the generation prompt and no additional special tokens.

The [application](../../../protocol/E10-live-20261218-D1/app/e10_workload.py)
also runs a separate four-prompt numerical check with expected tokens
`[32, 33, 34, 32]` for labels A, B, C, A. Only the ten encrypted-lot
classifications count as outputs. The [lot checks](../../../protocol/E10-owner-P1/lot.py)
require the expected ID order, 1–4095 input tokens, one generated token,
positive elapsed time and the correct mapping from token to label.
Token 32 denotes Credit card, 33 denotes Credit reporting or other personal
consumer reports and 34 denotes Student loan. The endpoint is attributable
completion. The two positive runs have different output digests. Neither
accuracy nor identical generated text is an acceptance criterion.

### Where each decision is implemented

| Object | Producer and check |
|---|---|
| Launch authorization | [Owner request](../../../protocol/E10-owner-P1/owner.py) verifies the signed request and enrolled principal. [Rego](../../../protocol/E10-owner-P1/launch.rego) evaluates the role, workload and selected profile. The decision ID equals the fresh request ID. |
| D, the signed decision | [Transit](../../../protocol/E10-owner-P1/transit.py) signs an allowed decision with a non-exportable Ed25519 key. [Token validation](../../../../../operator/pkg/token/owner.go) checks owner constraints. |
| P, the runtime policy | The [operator](../../../../../operator/internal/controller/owner_policy.go) [derives](../../../../../operator/internal/controller/policy_derivation.go) the specification from D. The [API types](../../../../../operator/api/v1alpha1/owner_types.go) and [CRD](../../../../../operator/config/crd/bases/aiops.imperium.io_runtimesecuritypolicies.yaml) define the fields. |
| Evidence and release | [Component verifier](../../../protocol/E10-owner-P1/attestation.py), [trust checks](../../../../../ebpf-agent/internal/trustverify/trustverify.go), [owner gate](../../../../../ebpf-agent/internal/gpugate/owner.go) and [node agent](../../../../../ebpf-agent/cmd/agent/owner_linux.go) check the submitted evidence and independently verify the derivation before OCI release. |
| Runtime and T, the signed report | [BPF hooks](../../../../../ebpf-agent/bpf/agent.bpf.c) enforce runtime rights. The [native verifier](../../../../../operator/cmd/verify-evidence/main.go) evaluates T. The [separate observer](../../../protocol/E10-owner-P1/observer/verify.py) checks execution coverage through withdrawal. |

The policy revision hashes the canonical JSON containing the Rego digest
and owner data before insertion of the revision field. Request and response
hashes use sorted compact JSON with ASCII escaping. Use the serializers in
the linked code for signed bytes. The rights include separate execution,
file, network and NVIDIA controls. The execution and file rules default
to deny. Reproducing only the model and image omits these controls.

## 5. Hardware workflow

Read the [parent protocol](../../../protocol/E10-owner-P1/PROTOCOL.md),
[case definitions](../../../protocol/E10-owner-P1/cases.json) and
[P9 controller](../../../protocol/E10-owner-P1/series_p9.py) together.
The parent describes the original N10 enrollment. **P9 enrolled the
device once per reservation before any formal hardware request.**
This change matters for a repeat on a newly allocated device.

1. **Freeze the experiment.** Preserve the workload, rights, role mapping,
   profile definitions, expected outcomes and build identities. Case 1 is
   the existing [CPU receipt](../E10-owner-P1/01/receipt.json). The P8
   technical incident remains in the [attempt history](../E10-owner-P1/README.md).
   An inconclusive acquisition never counts as a rejection.
2. **Qualify the platform.** P9 checked prior restoration and a fresh boot.
   Two diagnostic Pods, one grant and one withhold, used independent
   challenges on the same node, boot and device. The AMD chain, report,
   TPM quote, GPU proofs and signed T were checked. The VM measurement,
   PCRs, attestation key, T key and GPU software had to match the approved
   baseline. The probes had to agree on the VCEK, GPU UUID, UEID and
   certificate chain. Diagnostic evidence never served as application proof.
3. **Enroll once.** The [enrollment rule](../../../protocol/E10-owner-P1/session_enrollment.py)
   restricts acceptable NVIDIA issuers to certified entries shared by both
   snapshots. The [P9 record](../E10-owner-P1/P9-enrollment.json) lists
   32 eligible entries and two active signers. The owner signed a plan
   binding the lease, session, boot, diagnostics, device, issuer set and
   parent freeze before the application switch. The GPU identity had
   changed since N10. A later case could not select a new device.
4. **Evaluate each request.** For cases 2–7, use one authenticated owner
   request aged 0–15 seconds inclusive and one fresh held container per
   case. The [P9 adapter](../../../protocol/E10-owner-P1/p1_adapter_p9.py)
   checks the commitment before OPA and rechecks the Pod assignment.
   Record the request, profile, Rego revision, OPA input and response
   digests. Only an authenticated allow leads to D, the derived P and
   independent agent verification.
5. **Collect fresh evidence.** The [challenge](../../../protocol/E10-owner-P1/attestation_live.py)
   binds the session, nonce, D and P hashes, node, Pod UID, cgroup,
   generation, certified T key name, recipient, GPU assignment, image and
   model. P status and later observations are excluded from the policy
   hash. The VM path verifies the SNP report, attestation key certification
   and quote. The GPU path verifies the signed NVIDIA Remote Attestation
   Service tokens. Preserve both the acquisition and the exact submitted
   subset. The agent checks the signed observations, current identity and
   permit. Evidence age must be below 50 seconds. The permit lasts at most
   15 seconds and expires sooner if component validity ends first.
6. **Apply the owner requirements.** Control requires two fresh valid
   components. Enriched also requires equality with both approved references.
   The VM reference is the TPM SHA-256 composite over PCRs 0, 2, 4 and 7,
   encoded in lowercase hex without a second hash. The GPU reference is
   SHA-256 of the UTF-8 UEID from the verified device token. Read the
   actual values from `P9-enrollment.json` under `references`. Cases 4
   and 5 use the predetermined alternative reference from the parent
   protocol on the same machine. Cases 6 and 7 present one family after
   collecting both. A GPU-only result cannot establish joint placement.
7. **Score and close.** For an approval, require observed application
   execution, a verified signed T, one guarded key delivery, decryption,
   synchronized GPU activity and ten verified outputs. For an agent
   refusal, require a signed refusal, a held OCI boundary, loss-free
   observation through withdrawal and zero starts, keys and outputs.
   Check the policy tables, withdrawal and cleanup before the next case.
   Missing logs, expiry, a failed verifier or a timeout are inconclusive.
   Keep the original attempt and link any technical retry separately.

The assignment digest appears in both `P.spec.binding.gpuAssignmentHash`
and `P.spec.derivation.evidenceHash`. They represent one mapping.
`T.status.trustBinding` binds enrollment separately. Attribution of GPU
work to a specific process also depends on privileged host observations.

### Expected outcomes

| Case and record | Submitted evidence or role | Decision | Application starts | Keys | Outputs |
|---|---|---|---:|---:|---:|
| [1 · CPU](../E10-owner-P1/01/receipt.json) | Reader | OPA · `RequestNotAuthorized` | 0 | 0 | 0 |
| [2 · H100](../E10-owner-P1/02/review.json) | Control, valid pair | `Approved` | 1 | 1 | 10 |
| [3 · H100](../E10-owner-P1/03/review.json) | Enriched, valid matching pair | `Approved` | 1 | 1 | 10 |
| [4 · H100](../E10-owner-P1/04/review.json) | Valid pair, different required VM reference | `VMReferenceMismatch` | 0 | 0 | 0 |
| [5 · H100](../E10-owner-P1/05/review.json) | Valid pair, different required GPU reference | `GPUReferenceMismatch` | 0 | 0 | 0 |
| [6 · H100](../E10-owner-P1/06/review.json) | Valid VM only | `GPUProofMissing` | 0 | 0 | 0 |
| [7 · H100](../E10-owner-P1/07/review.json) | Valid GPU only | `VMProofMissing` | 0 | 0 | 0 |

Case 1 stopped before issuance of D. The remaining six requests all
passed OPA. The [P9 summary](../E10-owner-P1/P9-summary.json) records
four valid pairs, two launches, four explicit agent refusals, two key
releases, 20 outputs, six cleanups and zero reported observer drops.
Cross-check [results.json](../E10-owner-P1/results.json) against each
`review.json` and adjacent `timing.json`. A launch counts the first
application dispatch once. Later process executions within that workload
are counted separately in section 6.

Both controllers were restored and their original images and binaries
checked. The independent Azure view recorded deallocation at 10:48:24 UTC
on 19 December 2026. One observation per condition supports a functional
comparison. It cannot estimate a population failure rate.

## 6. Post-admission analysis

Start with [preparation.json](preparation.json), the
[extension protocol](../../../protocol/E10-owner-P1-extensions/PROTOCOL.md)
and [P1-B.json](P1-B.json). Both extensions refer to attempt
`P1-F-03-fab338f46f2f0f9d`. The following check uses only section 1.
It matches the original case to the extensions and checks the report
sequence, digests, key receipt, counts and unmeasured endpoints.

```bash
"$PYTHON" -B - "$R" "$H" <<'PY'
from datetime import datetime
import json, pathlib, sys
r, h = map(pathlib.Path, sys.argv[1:])
read = lambda path: json.loads(path.read_bytes())
parent = read(r / "03/review.json")
a, b = read(h / "preparation.json"), read(h / "P1-B.json")
spec = a["archived_controls"]["spec"]
ref = a["baseline"]
assert ref == b["context"]["baseline"]
assert ref["case"] == parent["case"] == 3
assert ref["historical_attempt"] == parent["attempt"]
for field in ("policy_hash", "decision_hash"):
    assert ref["historical_" + field] == spec[field] == parent[field]
assert spec["same_object"] and spec["same_spec"] and spec["assignment_preserved"]
assert len(spec["stages"]) == 6 and spec["generation"] == 2
assert all(v is None for fields in a["extension_endpoints"].values() for v in fields.values())
assert b["context"]["additional_action_tested"] is False
assert all(v is None for v in b["context"]["additional_action"].values())
rows, obs = b["reports"], b["observer"]
assert [t["sequence"] for t in rows] == list(range(1, 46))
assert b["published_sequences_without_receipt"] == [46, 47]
assert all(x["payload_digest"] == y["previous_digest"] for x, y in zip(rows, rows[1:]))
assert all(t["valid"] and t["dropped"] == 0 and not t["loss_unknown"] for t in rows)
assert [t["authorized_and_compliant"] for t in rows] == [True] * 44 + [False]
assert rows[-1]["state"] == "revoked" and rows[-1]["conformance"] == "conform"
for name, seq in (("lot", 35), ("result", 42)):
    assert b[name]["report_sequence"] == seq
    assert b[name]["report_sha256"] == rows[seq-1]["report_sha256"]
assert b["lot"]["report_sha256"] == parent["workload"]["t_sha256"]
assert b["lot"]["outputs_sha256"] == parent["workload"]["outputs_sha256"]
assert obs["exec_count"] == sum(obs["exec_10s_bins"]) == 63
assert obs["exec_count"] + obs["exit_count"] == obs["recorded"] == obs["generated"] == 184
assert obs["complete"] and obs["withdrawn"] and obs["dropped"] == 0
assert (rows[-1]["exec_allowed"], rows[-1]["exec_denied"]) == (66, 0)
clock = {k: datetime.fromisoformat(v) for k, v in b["controller_utc"].items()}
assert (clock["lot"] - clock["protected-launch"]).total_seconds() == 67
print("6 policy samples | 45 reports | 44 eligible | 63 execs | 0 drops")
PY
```

**P1-A.** The [policy observations](../../../protocol/E10-owner-P1-extensions/observations.py)
cover two reads, selection, admission, the last sample and withdrawal.
All six refer to the same object, specification and generation 2.
Status changed from active to rejected at withdrawal. These samples
establish continuity at the observation points. No API write was tested.

**P1-B.** The [projection](../../../protocol/E10-owner-P1-extensions/project_post.py)
and [public checker](../../../protocol/E10-owner-P1-extensions/post_admission.py)
have different inputs. Restricted replay matched 518 indexed files and
checked the original signed reports. Public replay checks their redacted
projections and [checksums](P1-B-checksums.json). Of 47 archived reports,
T1–T45 had receipts. Report freshness used the original evaluation time
and a 15-second validity check. The largest observed age was five seconds.
T17 was stored one second after evaluation. Its eligibility agreed at
both times. T46 and T47 are excluded from the receipt series.

| Time on 19 December 2026, UTC | Recorded event |
|---|---|
| 10:41:39 | Controller records protected launch. |
| 10:42:41 | T35 issued, valid, authorized and conformant. |
| 10:42:46 | Controller logs the single lot 1 grant bound to T35. |
| 10:42:55 | T42 binds the verified result following T41. |
| 10:43:00 | Signed revocation time during shutdown. |
| 10:43:01 | T45 valid and conformant, authorization revoked. |
| 10:43:15 | Controller confirms termination. |

The 67 seconds span two controller markers. Kernel events use a separate
monotonic clock. The observer saw 63 successful executions across 60
numeric PIDs, including the first dispatch, and 121 task exits. The 62
subsequent executions cannot be attributed to individual callers from
these data. The agent counted 66 allowed execution checks and zero recorded
denials. A check and a successful execution measure different events.
Their difference cannot identify refusals.

**Interpretation.** T45 illustrates how a report can be valid while
authorization is inactive. There was no second key request, so no
post-revocation refusal or interruption of CUDA work was measured.
The [full finding](P1-B.md) concerns the ordinary application. There was
no separate `kubectl exec` request. Both the API decision and any subsequent
runtime decision for such a request remain unknown. Preserve JSON `null`
for unmeasured outcomes.

## 7. Evidence access and limits

| Review level | Material needed | Result to report |
|---|---|---|
| Published evidence | Git snapshot and Python environment from section 1 | Tested files, versions, counts and any failed assertion. A digest ties records together but cannot independently attest to an unseen original. |
| Fresh CPU reproduction | Additional tools in sections 2–3 | Rego decisions, Go tests, seven simulated paths and 17 additional checks. Report hardware as simulated. |
| Original hardware replay | Restricted indexed archive, original public trust anchors, signed enrollment, exact requests and receipts, hardware proof bytes, observer and table records, workload evidence and matching verifier | Verify signatures, freshness at acquisition, policy bindings, table transitions, execution coverage and attribution. Record any missing input as unavailable. |
| New H100 acquisition | A separately provisioned equivalent bench, approved enrollment, staged controller and deployment images, pinned model and corpus, independent monitoring and new test identities | Publish a separate ledger, identities by digest, stack differences, incidents, per-case outcomes, drop counts, cleanup and restoration. Preserve the original series. |

For a restricted audit, compare the preflight, session, enrollment and
per-attempt indexes before interpreting results. Use the
[attempt verifier](../../../protocol/E10-owner-P1/attempt_replay.py),
[lot verifier](../../../protocol/E10-owner-P1/lot_replay.py) and
[unit replay](../../../protocol/E10-owner-P1/replay_unit.py). P9 stored
the BPF table identity once per session. The [map replay adapter](../../../protocol/E10-owner-P1/replay_map_scope.py)
checks the controller snapshots, table set, agent, boot and observation
before exposing the same archived bytes in a temporary per-attempt view.
Keep originals read-only.

Git alone cannot reproduce a full confidential acquisition. The raw
corpus, original signed hardware records, unredacted runtime data, private
staging bundle, kernel build inputs and OCI seed archives are outside the
published tree. The later node inventory establishes the installed
runtime version on the inspection date. It cannot independently establish
the exact containerd build active during P9. Record each boot and any
substitutions separately. Original secrets and signing keys should stay private.

### Separate historical control

[N10](../E10-network-20261219-N10/README.md) addressed key delivery for
a fourth lot after an attributed network violation. Its ten formal trials
are independent of the P1 first-launch comparison. To check the N10
publication separately after section 1, run the following command and
expect ten exported trials and zero missing trials.

```bash
(cd "$N" && "$PYTHON" -IB verify.py)
```
