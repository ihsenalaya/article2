# Azure provisioning preflight

The initial preflight found 10 Dsv7 vCPUs available. The follow-up Azure CLI query on the enabled default account verified **24 available Dsv7 vCPUs and 96 available regional vCPUs** in eastus2. The preflight records describe read-only checks and record zero campaign usage at the time of those checks.

The archived public retail catalog gives USD 0.265 per D4s_v7-hour and USD 0.529 per D8s_v7-hour for the applicable published Linux compute meters. The four VMs would cost USD 1.588 per running hour at those rates. The planned six-hour main comparison alone would therefore cost USD 9.528 for VM compute while all four run. Account-specific rates, disks, network, registry and ancillary cost remain unverified. This is a compute scenario and does not estimate total campaign spend. See the [Azure Retail Prices API](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices).

`python3 campaigns/r1-r2-cpu-v2-20261209/azure/preflight.py` reproduces the read-only account, quota and public retail checks and creates a new dated record. Exit 2 indicates the quota gate is closed. A successful quota check would still leave the pilot-ready infrastructure, permissions, network, full pricing and image checks to complete.


## Candidate infrastructure

The `infra/` Terraform root describes one D4s_v7 control plane, two D8s_v7 workers and one D4s_v7 pilot VM. It uses four 64 GiB Standard SSD disks. Azure Standard public IPv4 provides explicit outbound connectivity. The subnet NSG permits public SSH solely to the pilot from the configured workstation /32. Kubernetes API and listeners stay on private addresses. No fixed shutdown schedule can interrupt active measurements. The `deallocate.py` helper restricts operations to the named group, region, tag, VM names and SKUs. It checks `PowerState/deallocated` for every targeted VM.

The module passed `terraform fmt -check` and `terraform validate` with AzureRM 4.81.0. The `22.04.202612030` Ubuntu Gen2 Jammy image catalog lists x64 and NVMe support. The exact SKU memory and core counts were checked in the eastus2 regional catalog. A saved Terraform plan listed 17 creations, including exactly the four prescribed VM sizes, with zero changes or deletions. The plan checker rejected a modified copy with a D16s_v7 VM. Keep the raw plan, Terraform state and SSH configuration local.

The four 64 GiB disks each have a published E6 LRS rate of USD 4.80 per month. Each Standard static IPv4 meter is USD 0.005 per hour. This adds USD 0.020 per hour for IP addresses while allocated. Disk transactions, bandwidth and account-specific rates remain unverified. Consult the saved catalog responses for meter units and the effective date.

## Point 2 hardware qualification

`pilot_session.py` verifies the enabled default FHIR subscription, checks remaining quotas, validates the saved resource plan and applies it to the dedicated resource group. `bootstrap_pilot.py` reaches the private hosts through the pilot VM. It runs the node inventory, checks the active security modules, enables BPF-LSM on the two workers if required, checks that their boot IDs changed after reboot, installs the pinned Kubernetes and containerd versions, and joins both workers to the control plane. It checks the links for the three RuntimeGuard LSM programs by program ID. It uses the previously built local RuntimeGuard images, pinned Calico v3.28.2 content, Kubernetes v1.30.14 and containerd v2.2.1. Host commands print only selected capability checks to the candidate records. The private output also holds the bootstrap traces and SSH trust information.

To reproduce the session, keep the plan and keys in a restricted working directory outside the repository. Set the Terraform variables in `infra/variables.tf` using the selected subscription ID, the workstation IPv4 `/32`, a dedicated SSH public key, and the NVMe-compatible image version above. Build the two RuntimeGuard images with the tags used in the kind orchestration report. Build the signer and the two fixture helpers before enabling the direct file check.

```sh
camp=campaigns/r1-r2-cpu-v2-20261209
go -C operator build -o bin/r1r2-gen-keypair ./cmd/gen-keypair
go -C operator build -o bin/r1r2-lsm-probe ./cmd/lsm-probe
go -C operator build -o bin/r1r2-mint-test-decision ./cmd/mint-test-decision
terraform -chdir="$camp/azure/infra" init
terraform -chdir="$camp/azure/infra" plan -out="$private_dir/pilot.tfplan"
terraform -chdir="$camp/azure/infra" show -json "$private_dir/pilot.tfplan" \
  | python3 "$camp/azure/plan_summary.py"
python3 "$camp/azure/pilot_session.py" --plan "$private_dir/pilot.tfplan" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/session" --verify-file-policy
```

The session invokes the scoped deallocation helper on completion, failure or a handled interruption. The journal includes the power state of each campaign VM found. The executable covers hardware and RuntimeGuard hook qualification. The functional, timing, load, loss and comparator checks prescribed for the common pilot have their own acceptance criteria and remain tracked in the protocol.

When explicitly requested by the operator, `--submit-with-reported-quota-shortfall` submits the same validated plan even if the quota counters show fewer than 24 vCPUs available. Azure applies its own allocation checks. If Terraform reports a failed apply, the teardown accepts only resources from the exact declared campaign inventory and verifies deallocation before deletion.

An existing deallocated group with a recorded ready cluster can qualify the archived kernel separately. The one-boot selection uses the signed Ubuntu package and leaves the image kernel as the default. The `--image-kernel` option instead checks the ordinary Marketplace-image boot. Each run uses its own private output directory and performs a new final deallocation. Build the existing direct file probe and signed-decision helper before the check.

```sh
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/archive-check"
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/archive-workers-check" \
  --archive-workers-only
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/worker-check" \
  --image-kernel --worker-kernel 6.8.0-1077-azure
```

The worker-only option first verifies all three Kubernetes nodes on `6.8.0-1074-azure`. It selects the archival kernel for a single boot of each worker, checks the API after each worker restart, and checks that the control-plane boot ID stayed the same. Qualification requires the exact archived worker kernel, a ready cluster, the attached RuntimeGuard LSM hooks and a direct signed file rule on each worker.

The [Tetragon comparator qualification](qualification-20261209/tetragon-file-20261209T1557Z/) uses the worker-only startup with the archived 1.7.1 chart rendering. Verify its SHA-256 against the [input record](qualification-20261209/tetragon-file-20261209T1557Z/version-1.7.1/digests.json). The comparator option stops RuntimeGuard before restarting the workers, verifies isolation, exercises the direct file control in a disposable namespace, removes Tetragon and reapplies the existing RuntimeGuard manifests before deallocating the VMs.

Pass `--recreation` with `--archive-workers-only` for the [same-name Pod recreation qualification](qualification-20261209/recreation-20261209T1808Z/). Run the RuntimeGuard condition first and wait for its deallocation. Run the separate Tetragon condition with the verified `--tetragon-manifest` from the command below. Both sessions use their own restricted output directories.

```sh
q="$camp/azure/qualification-20261209/tetragon-file-20261209T1557Z/version-1.7.1"
gzip -dc "$q/tetragon-rendered.yaml.gz" > "$private_dir/tetragon-1.7.1.yaml"
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/tetragon-file" \
  --archive-workers-only --tetragon-manifest "$private_dir/tetragon-1.7.1.yaml"
```

Pass `--permission-transition` with `--archive-workers-only` for the [continuous file permission qualification](qualification-20261209/permission-transition-20261209T1830Z/). The check uses the RuntimeGuard condition, one disposable fixture and the original scheduler trust anchor. It creates a new restricted output directory.

```sh
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/permission-transition" \
  --archive-workers-only --permission-transition
```

For the per-generation proof check, build the collector and add `--transition-watch-proofs`. To test a corrected agent image, build the pinned source in a separate directory and prepare its archive alongside the manifest and config digests. The driver validates the archive checksum before starting Azure. It verifies the imported manifest and running image on both workers, restores the prior deployment after the pilot, and verifies deallocation.

```sh
source_commit=b123e68480289f555620349baa0ef6b84db7bafe
bundle=$(mktemp -d)
mkdir "$bundle/source"
git archive "$source_commit" .dockerignore ebpf-agent operator | tar -xf - -C "$bundle/source"
tag="runtimeguard-r1r2-agent:pilot-$(git rev-parse --short "$source_commit")"
docker buildx build --platform linux/amd64 --provenance=false --sbom=false --load \
  --tag "$tag" --metadata-file "$bundle/build.json" \
  --file "$bundle/source/ebpf-agent/Dockerfile" "$bundle/source"
docker image save --platform linux/amd64 "$tag" -o "$bundle/agent-image.tar"
archive_digest="sha256:$(sha256sum "$bundle/agent-image.tar" | cut -d' ' -f1)"
jq --arg image "docker.io/library/$tag" --arg archive "$archive_digest" --arg source "$source_commit" \
  '{image:$image, manifest:."containerimage.digest", config:."containerimage.config.digest",
    archive:$archive, source_commit:$source}' "$bundle/build.json" > "$bundle/agent-image-input.json"

go -C operator build -o bin/r1r2-collect-evidence ./cmd/collect-evidence
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$private_dir/corrected-permission-transition" \
  --archive-workers-only --permission-transition --transition-watch-proofs --transition-agent-bundle "$bundle"
```

Rebuilding a local image may produce a different manifest. Record the new digest and repeat the local validation before Azure. The recorded base image digests and kind proof are in the [corrected-agent validation report](../local/corrected-agent-kind-20261209T1914Z/README.md).

The reference workload uses a verified `perf-workload` bundle and the same archived-worker startup. The run isolates the reference condition, places ten Pods on worker A and runs a private TCP receiver on the pilot VM. At 9 offered operations/s per Pod, it records a 60 s stabilization and a 180 s measured window. It restores the prior RuntimeGuard setup and deallocates all four VMs.

```sh
bundle=$(mktemp -d)
source_commit=$(git rev-parse HEAD)
tag="runtimeguard-r1r2-perf:pilot-$(git rev-parse --short "$source_commit")"
docker buildx build --platform linux/amd64 --provenance=false --sbom=false --load \
  --metadata-file "$bundle/build.json" --tag "$tag" -f operator/Dockerfile.perf-workload operator
docker image save --platform linux/amd64 "$tag" -o "$bundle/workload-image.tar"
archive_digest="sha256:$(sha256sum "$bundle/workload-image.tar" | cut -d' ' -f1)"
jq --arg image "docker.io/library/$tag" --arg archive "$archive_digest" --arg source "$source_commit" \
  '{image:$image, manifest:."containerimage.digest", config:."containerimage.config.digest",
    archive:$archive, source_commit:$source}' "$bundle/build.json" > "$bundle/workload-image-input.json"
python3 "$camp/azure/verify_archived_kernel.py" --previous-session "$private_dir/session" \
  --ssh-key "$private_dir/id_ed25519" --private-out "$bundle/runtimeguard" \
  --archive-workers-only --reference-workload-bundle "$bundle"
```

Archive the run in a directory with `qualification/`, the signed-off image metadata, the Azure power states and the captured listener and workload journals. Run `replay_reference_load.py` against that directory to obtain the 10 s throughput series and verify per-operation accounting.

For the recorded `6.8.0-1077-azure` worker check, both workers had the Canonical `linux-image-6.8.0-1077-azure` and matching `linux-tools-6.8.0-1077-azure` packages at `6.8.0-1077.86~22.04.1`. On a fresh cluster, install those exact packages on the two dedicated workers and reboot them before running that check. The verifier checks the kernel the workers actually booted and records the control-plane kernel separately. The current bootstrap's ABI-specific tools installation preserves the booted image kernel unless a replacement is explicitly selected.

The [explicit deployment](qualification-20261209/deployment-submission-20261209T1445Z/) booted `6.8.0-1074-azure` and used `--image-kernel --worker-kernel 6.8.0-1074-azure` for the file-policy retry. Reuse the restricted initial session directory so the retry checks its original scheduler signer against the deployed trust anchor. The fixture deletion wait allows for Kubernetes' default Pod termination grace period.

After saving and replaying the outputs, remove the deallocated group with the scoped teardown. The command checks the group tag, exact resource inventory and VM power states, then waits for Azure to confirm deletion.

```sh
python3 "$camp/azure/remove_campaign.py" --archived-session "$private_dir/session" \
  --out "$private_dir/final-group-cleanup.jsonl"
```

## Aligned guest and component resource collection

The [kind validation](../local/resource-collection-20261210/) checks a common monotonic window and explicit component cgroup identifiers on the local kernel. In Azure, obtain the private clock summary from the same VM boots and inspect the component cgroups while the workload and tools are live. Keep the four node roles separate. Use the actual paced workload manifest to calculate the start and end of its measurement phase. Run capture before the scheduled start, and record a further clock exchange at the end to document drift. The plan retains the pre-window offset brackets and the replay reports observed sampling delays. The brackets describe the calibration snapshot.

```sh
python3 "$camp/azure/plan_resource_window.py" --workloads "$workload_manifest" \
  --clock-summary "$clock_summary" --components "$component_cgroups" --out "$private_dir/clock-plan.json"
python3 "$camp/scripts/capture_node_resources.py" --clock-plan "$private_dir/clock-plan.json" \
  --ssh-config "$private_dir/ssh_config" --out "$private_dir/node-journals" --timeout 360
python3 "$camp/scripts/replay_node_resources.py" --clock-plan "$private_dir/clock-plan.json" \
  --journals "$private_dir/node-journals" --out "$private_dir/node-resources.json"
```

The component map uses the keys `active-worker`, `second-worker`, `control-plane` and `pilot`, with component labels mapped to cgroup `path` and inode `id`. Archive all relevant agent, operator and Kubernetes service cgroups and record dedicated or process-level accounting for the pilot listener and verifier. Guest active CPU is user, nice, system, IRQ and softirq time in seconds. Guest counters include the component CPU. The system and component totals must therefore be reported without summing these overlapping scopes. Distinct scopes and missing reads are explicit in the raw journals and replay. The full four-VM collection remains pending.
