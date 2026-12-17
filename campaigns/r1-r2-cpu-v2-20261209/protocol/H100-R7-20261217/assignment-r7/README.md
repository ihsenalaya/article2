# Scope of these instructions

This note describes preparation. See the R7 review for later hardware observations. Run the offline suite from the parent directory. Build only in a scratch directory with the pinned object for the two probes.

# H0 R7 · Read-only Kubernetes and host GPU allocation observer

Scope is a single Linux amd64 K3s node, one full physical NVIDIA GPU and one application container. The required interfaces are an authenticated Kubernetes GET on 127.0.0.1 port 6443, the kubelet v1 PodResources service, a UID-scoped kubelet device checkpoint, containerd CRI v1 for running containers, unified cgroup v2 and the host NVIDIA driver's procfs information. No enrollment, agent, cloud operations, file writes, GPU opens, CUDA, policy changes, signing or key release are implemented by the collector.

SHA-256 of rgh0-collect is eda5e72878b361ff67183e8dbbff762f918fbbe62aec955380c70b2af875d720. Use only on an authorized trusted host. The location of this file does not grant authorization. Keep private records off the workload. Prefer an existing protected, minimally privileged mTLS identity with get access only to the named Pod. The API server certificate must be valid for the loopback IP and the CA must be pinned independently. Client and CA paths must be real, root-owned, protected paths, with no group or world access to the private key. The collector does not read kubeconfigs, print credential data or enroll a user.

## Commands for a future qualified host

Supply the expected namespace, Pod, UID, container name and node from the independently pinned request. The key arguments are paths to existing host files. No command in this document was used against a real Pod during preparation.

    set -eu
    args=(--namespace "$ns" --pod "$pod" --uid "$uid" --container "$ctr" --node "$node"
          --ca "$ca" --client-cert "$cert" --client-key "$key")
    ./rgh0-collect --phase running "${args[@]}"

For createRuntime, a trusted hook integration must supply the original OCI state directly over stdin. Illustrative invocation in that context only follows.

    ./rgh0-collect --phase creating "${args[@]}"

The default --kubelet-root is /var/lib/kubelet. A different protected absolute root may be needed on K3s. The K3s containerd socket and bundle roots are /run/k3s/containerd/containerd.sock and /run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io respectively. R5 runtime.py uses a different bundle prefix. The active runtime path and actual annotations require host confirmation. The collector needs the original state before consuming stdin in startup.py. It is not installed as a hook. The full command has a 12-second process cutoff and two-second individual HTTP timeouts. A lack of output, nonzero exit, timeout or source discrepancy is a failed observation.

## Evidentiary contract

* Both phases require two matching observations of a Pod pinned by UID and name, namespace, node, nvidia RuntimeClass, a single container, a digest-pinned image and one GPU request in limits. Both bind a host PID with stable process start ticks to the runtime container ID and the UID parent of its exact cgroup leaf. The cgroup inode, host boot ID, assigned GPU UUID and physical PCI locator are recorded.
* The [PodResources v1 interface](https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/kubelet/pkg/apis/podresources/v1/api.proto) supplies namespace, Pod, container and allocated device IDs. It omits the Pod UID. The collector therefore also checks the UID and container in [the kubelet's device checkpoint](https://github.com/kubernetes/kubernetes/blob/v1.35.0/pkg/kubelet/cm/devicemanager/checkpoint/checkpoint.go). RegisteredDevices and application environment variables cannot substitute for PodDeviceEntries. Missing allocations, ordinals, sharing, stale unrelated GPU entries, duplicate Pods, DRA on the application or multiple physical GPUs fail conservatively. Full hardware UUID and minor 0 are matched to the single host driver record and the host character device 195:0. The checkpoint's SHA-256 provides a continuity check only. Its internal kubelet checksum is not reimplemented and it is not a trusted signature.
* In creating, a protected K3s OCI bundle and its exact application annotations, the creating state, Pending Pod and the process leaf must agree. Running state, restarts or contradictory container IDs fail. There is no dependency on a running status, the CRI PID or an already-visible GPU inside the target mount namespace. PodResources, checkpoint and procfs UUID still have to be available. Missing or late evidence fails closed. The OCI state must arrive over an externally authenticated channel. The collector alone cannot authenticate its own caller or prove the hook ran before every GPU operation.
* In running, the [CRI v1 ContainerStatus response](https://github.com/kubernetes/kubernetes/blob/v1.35.0/staging/src/k8s.io/cri-api/pkg/apis/runtime/v1/api.proto) and [containerd verbose PID](https://github.com/containerd/containerd/blob/main/internal/cri/server/container_status.go) must corroborate the active container, image and Kubernetes labels. The container-visible character device is inspected through procfs without opening the GPU. Its presence does not establish access permission. The collector accepts the known R3 config digest only for the exact pinned vLLM manifest. A generic pinned image must report the pinned digest.
* Both gRPC calls use plaintext HTTP/2 over local protected Unix sockets with a root peer check. Host root and the kernel are trusted inputs here. The JSON is unsigned private evidence. An authenticated independent verifier must bind external hardware evidence to the exact host GPU, session, UID, PID, cgroup and image, and check freshness, kernel map readback, policy enforcement, protected model mounting, D/P/T and expiry. The two samples provide endpoint continuity only. There is no proof of uninterrupted identity between samples or after observation. A compromised host, stale checkpoint, stale UUID-to-UEID association or untrusted caller can invalidate attribution. This utility always emits false for release_ready, hardware_verified, attested_assignment and may_release on successful observation.
* Optional --vm and --ueid together produce an R5 Allocation candidate only for vllm with the pinned R3 image. The candidate uses Go struct field order from assignment.go and the R4 canonical model digest from R3 inputs.json. PodSpecHash is the SHA-256 of the entire admitted spec reencoded as sorted-key Go JSON with numbers preserved. That canonicalization must be aligned with the issuer before use. The candidate digest never authenticates the supplied platform pins, the actual weights or the device certificate. No active hardware client or receiver was supplied.

## Reproduction without live services

The cross-build used Go 1.25.0 with cached x/sys and protobuf, exact versions in go.mod. On Linux with populated caches run the following from this directory.

    export GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    export GOFLAGS='-buildvcs=false -mod=readonly -p=2 -trimpath'
    go build -ldflags '-s -w' -o rgh0-collect .
    go test -c -o offline.test .
    ./offline.test -test.v -test.timeout=15s

The nine tests in offline.log use synthetic records and an ephemeral HTTP/2 server on a local Unix socket. They exercise gRPC framing, trailer rejection, peer rejection, split lifecycle checks, UID reuse, multidevice rejection, CRI conflicts, PID changes, GPU major/minor, image and leaf mismatches. No live K3s API, driver, runtime, attestation or GPU was contacted. The synthetic server substitutes a peer check so that tests can run unprivileged. Its success is no evidence about live socket ownership.
