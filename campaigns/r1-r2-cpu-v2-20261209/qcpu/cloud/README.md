# QCPU on Azure • 15 December 2026

**Partial qualification, usable for the checks below.** Plan P00-R1-20261215, preparation for R1.3, R1.4 and R2. Zero formal repetitions. This report extends the [local checkpoint](../review.md). The [protocol](plan.md) was published at 7f17f071c3c0a7527860106aebdcd6735734a1f7 before power-on. The source of all eight Linux amd64 binaries is 1da5ef67c206fa003764fdded601aa2b0839d746. See [binary digests](../local/binaries.sha256), [probe build](tools.sh) and the [original image lock](../images.json). The only replacement image in this qualification is the [generator](generator.txt).

## Observations

The initial [run-01](records/run-01.json) failed during SSH setup before fixture creation. The original socket path plus the temporary OpenSSH suffix exceeded the Unix socket limit. We shortened the name within the private lab directory and started run-02 with fresh scopes. No outcome was replaced. The first attempt has zero data rows. The [collector](qualify.py) records time samples at both boundaries. The [closed exports](records/run-02/) include the raw watches, signed objects, public keys, policy snapshots and probe process results.

| Worker and scope | Before policy | Protected file | Allowed file | Signed revisions | Other worker key rejected |
| --- | ---: | ---: | ---: | ---: | ---: |
| [A · qcpu-d4547237ab59b3](records/run-02/runtimeguard-worker-a/) | 34 B | EPERM, 0 B | 34 B | 2/2 valid | 2/2 |
| [B · qcpu-eb23991e9bb340](records/run-02/runtimeguard-worker-b/) | 34 B | EPERM, 0 B | 34 B | 2/2 valid | 2/2 |

Each test used a signed synthetic decision and a generation 2 policy with real enforcement. An independent cat process confirmed the return-code probe against the same path. Both readers ran in the same fixture. The input did not attest a model or a confidential runtime. In particular, test digests and the synthetic runtime class in the decision do not describe the BusyBox Pod. The pilot ran the verifier as nobody in a separate network namespace with protected home directories. Keys were selected from the pre-provisioned public halves for the two workers. This exercises key selection, not the security of enrollment or of a compromised host.

Each scope contains 11 policy lines, 6 evidence lines and 5 verifier lines. Of 44 total lines, two are unsigned initial evidence objects. They are retained separately. The four signed revisions all verified, with zero missing policies, gaps or verifier errors. Both chains progressed from authorized and conforming to authorized with a reported violation. The combined authorization and compliance verdict therefore changed from true to false twice. The journal's accepted count refers to validity. All four live verdicts replayed identically at the original verification second. The unrelated key failed the signature check four times. No intervals for a population or performance estimates follow from these functional checks. There are no figures.

Both local SSH export readers were interrupted after the first positive receipt. The pilot service identifiers were unchanged, each saved prefix matched and all six journals grew. The [final SHA-256 values](records/export-sha256.json) were checked against the pilot before cleanup. The interruption did not exercise a collector crash, loss of the pilot or a Kubernetes watch reconnection. All hosts reported synchronized clocks at both boundaries. For each host and boundary the [analysis](analyze.py) selects the narrowest of 12 intervals from remote time minus local response time to remote time minus local request time. Widths ranged from 194.96 to 285.58 ms. These brackets do not establish one-way latency or fine cross-host ordering.

## Platform and release

- Two Standard_D4s_v7 machines served as pilot and control plane. Two Standard_D8s_v7 workers exercised distinct signing keys concurrently in eastus2. [Inventory](records/environment.json) and [cluster checks](records/cluster-verified.json) cover kubeadm Kubernetes v1.30.14, containerd 2.2.1, Ubuntu 22.04.5, cgroup v2, Calico and loaded images. The active and default Azure kernels matched G2 after deallocation and startup, 6.8.0-1064 on both workers, 6.8.0-1074 on the control plane and 6.8.0-1077 on the pilot.
- Both workers had linked BPF LSM programs for exec, file open and connect. The BPF lock program was loaded without a matching link. The fixture policy left that feature unset. Only the file effect was tested under enforcement. There is no lock or tamper resistance conclusion.
- The [start log](records/start.log) begins at 14:34:30 UTC. [Cleanup](records/finish.log) checked for leftover QCPU namespaces, Pods and evidence. All four identities were checked against the private replacement inventory and [confirmed deallocated](records/power.json) by 14:43:02 UTC. A session-specific Azure supervisor handled release. This does not qualify shared leases or the generic release CLI under contention. No GPU was used.
- [Offline checks](check_lab.py) sum each start request to release confirmation against [archived public rates](../../azure/preflight-20261209T110802Z/cost-scope.json). The illustrative USD 0.2255 covers this compute session only. It excludes earlier provisioning, storage, network and registry charges. No invoice or contractual rate was retrieved.

## Generator correction

The [scratch control](records/scratch-exec.json) failed its sole exec attempt. The original [generator](../../../../operator/cmd/perf-workload/main.go) requires /bin/true. The [replacement](Dockerfile.perf) adds BusyBox while retaining the same executable and numeric user. Both local and Azure smoke checks completed one exec and one file operation each with no error. The four observations and the failed control are under records. Ignore timing fields in these single-operation diagnostics. No network or mixed workload was qualified.

To rebuild the replacement locally, use the images directory from tools.sh as the build context with Docker build options --platform linux/amd64 --provenance=false -f "$Q/cloud/Dockerfile.perf". For a new authorized lab preflight, preload the pinned digest on worker A. The [standalone equivalent](generator_smoke.py) takes an explicit kubectl context and a fresh output directory. The original session used the same Pod and assertions through a private pilot transport.

## Reproduce the analysis without Azure

Use Linux amd64, Python 3.10, Go 1.27.5, bash, Git, sha256sum and a populated Go cache or module proxy access. Fetch enough history to include the frozen source commit. From the repository root run

```bash
bash campaigns/r1-r2-cpu-v2-20261209/qcpu/cloud/reproduce.sh
```

This checks the [manifest](../SHA256SUMS), rebuilds the tools, checks the local controls and replay, compares the archived G2 output hashes, checks inventory and deallocation records, and byte-compares the recomputed [Azure result](records/result.json). It does not rerun Azure or independently query billing. The recorded pilot hashes cover closed streams. The Git manifest covers additional local observations. Public records omit access details and private keys.

A new live execution requires an exclusive lab matching the inventory, the installed CRDs, operator and agents, matching signing keys, prior host authentication and the administrative pilot with systemd. The private QCPU_LAB directory supplies ssh_config and mode-0600 key records for the two nodes and scheduler. QCPU_BIN points to the built images directory. The argument to qualify.py is a new private attempt directory. A supervisor must reserve the lab, impose the power deadline, compare all final pilot hashes, remove only the matching fixtures and verify deallocation. The public collector does not provision infrastructure or release machines.

## Remaining scope

The published snapshot freezes these checks only. The short session exercised sealed Git checkpoints. The unattended 50-minute publication schedule and multi-session coordination remain unqualified. Formal controls for rule changes, status revocation, key rotation, startup and capacity require separate qualification before their respective experiments. No subsequent experiment is authorized by this report. External review is pending.
