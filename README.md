# RuntimeGuard — Attestation-Bound Runtime Enforcement with eBPF for AI Workloads

RuntimeGuard binds a verified, signed placement decision for an AI workload to
runtime enforcement on the node that actually runs it. A Kubernetes operator
turns each verified `AIPlacementDecision` into a `RuntimeSecurityPolicy`; a
node-level eBPF agent enforces that policy on the pod's cgroup (execve, file
open, connect, device open) through BPF-LSM, and emits signed
`RuntimePlacementEvidence` describing what actually happened.

## Development branch after v2.0.0

See the [candidate changes and local measurements](release/validation/README.md)
and [build instructions](release/README.md). Local controller timings,
kernel table checks and archived observations have separate denominators.
The [published v2.0.0 release](https://github.com/ihsenalaya/article2/tree/v2.0.0)
and its pinned images remain available.

## RuntimeGuard v2.0.0

The [Helm chart](charts/runtimeguard/README.md) deploys one operator and
selects the CPU or H100 agent by OCI digest. The profiles are `cpu`,
`h100` and `h100-owner`. The latter requires a dedicated controller.
The [release manifest](release/v2.0.0.json) records the source revisions,
Linux amd64 images, eBPF hashes and chart digest.

With GHCR read access, inspect the chart before installation.

```sh
helm show readme oci://ghcr.io/ihsenalaya/charts/runtimeguard --version 2.0.0
```

The agent requires privileged access on prepared nodes. The signed decision
issuer, its CRD, the trust anchor and the GPU verification services are
external dependencies. Read the [installation prerequisites](charts/runtimeguard/README.md)
before deploying or upgrading the CRDs.

The [experiment catalogue](reproduction/README.md) brings the CPU and H100
campaigns together. It distinguishes checks on published data from guides for
repeating a measurement. These commands do not start a VM or access a cluster.

```sh
python3 -B reproduction/catalog.py list
python3 -B reproduction/catalog.py check
python3 -B reproduction/catalog.py check H0 Q7 Q8 D12 N10 P1
```

Use `check --git` for a sparse checkout with all Git objects available.
Preserve the original baselines for before/after comparisons. New measurements
with v2.0.0 require a new run ID and hardware qualification.
See the [build and validation notes](release/README.md).

## Repository layout

| Path | Contents |
|---|---|
| `operator/` | Kubebuilder operator (`aiops.imperium.io/v1alpha1` CRDs, controllers, token/evidence/crypto packages, evidence verifier) |
| `ebpf-agent/` | Node agent (Go + cilium/ebpf) and the BPF-LSM program (`bpf/agent.bpf.c`) |
| `deploy/kind/` | Reproducible local kind lab (create / validate / destroy) |
| `deploy/azure/` | Terraform and scripts for the Azure environments (CPU kubeadm cluster, confidential GPU VM) |
| `experiments/` | Workload manifests, attack scenarios and measurement scripts |
| `artifacts/` | Experiment results: raw data, processed CSVs, scripts, summaries and exclusions per experiment |
| `DESIGN.md` | CRD design decisions |
| `charts/runtimeguard/` | Helm chart, CRDs, RBAC and profile checks |
| `campaigns/r1-r2-cpu-v2-20261209/` | December protocols, public observations, exclusions and reports |
| `reproduction/` | Offline catalogue, arithmetic checks and their tests |
| `release/` | Rebuild instructions and versioned OCI manifest |

## Quick start (kind)

Requirements: Go, Docker, kind, kubectl, clang/llvm 14 (to regenerate the eBPF objects).

```sh
deploy/kind/gen-trust-anchor.sh
deploy/kind/create-lab.sh     # creates cluster "article2", builds and loads images, deploys everything
deploy/kind/validate-lab.sh
deploy/kind/destroy-lab.sh
```

On kernels where `bpf` is not in the active LSM list (`/sys/kernel/security/lsm`),
the agent runs in audit mode and reports `evidenceMode=simulated`.

## Tests

```sh
cd operator && make envtest && ./bin/setup-envtest-latest use 1.29.0 --bin-dir ./bin && go test ./...
cd ebpf-agent && go test ./...
```

## Results

Start with [`artifacts/EXPERIMENTS_MASTER_REPORT.md`](artifacts/EXPERIMENTS_MASTER_REPORT.md).
Each directory under `artifacts/experiments/` holds `README.md`, `summary.md`,
`exclusions.md`, `raw/`, `processed/` and `scripts/` for one experiment
(admission-to-release closure, observation completeness, revocation, pod
recreation, scale, performance, BPF-LSM enforcement, control-plane tampering).
`artifacts/bpf_lsm_enforcement_overhead/` contains the BPF-LSM enforcement
overhead benchmark.

Experiment scripts resolve the repository root with `git rev-parse` (override
with `REPO_ROOT=...`) and write new runs under `results/`.
