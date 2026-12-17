# K3s H0 runtime split, R7 offline review

This directory contains a proposal for the single, observed K3s v1.37.4+k3s1 configuration. No live change or hardware qualification is recorded. The host capture and the proposed changes are distinct. Raw identity records must stay in the protected evidence store.

## Inputs and result

The recorded native K3s render has SHA-256 de4a4afa4ca30e777da8331e8f26bad3616c4fce89cf0c38ea81bf4387c0ce36. Its only allowed import glob is /var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d/*.toml. The historical readiness log established one GPU and a ready plugin through the native nvidia handler. It provides no evidence for gated execution.

The proposed static config-v3.toml.tmpl.review is pinned to this one host layout. It preserves the exact CNI, state, registry, default runc, inert Windows runhcs-wcow-process handler and import glob. It redirects nvidia to the H0 wrapper, then adds a restricted rg-nvplugin handler. The frozen template avoids duplicate TOML keys from extending the base renderer with a second BinaryName. Its Go text/template output is 2,072 bytes with SHA-256 e159913f21ab30a5b3e482f2e540f30746238cc008894c2fbacf0e48105f1731. Any version, default render, registry, network change or unexpected imported TOML invalidates this host-specific proposal. Review the actual effective containerd configuration after rendering. Never replace the generated live config directly.

The plugin DaemonSet keeps its original name, selector, container name, pinned image, device socket, environment and security context. Only runtimeClassName changes. The image configuration shows the bare executable nvidia-device-plugin, working directory /app, user 0:0 and LD_LIBRARY_PATH=/lib/distroless/. The actual Pod overrides are required, including NVIDIA_DISABLE_REQUIRE=false and NVIDIA_DRIVER_CAPABILITIES=utility. The control rejects additional loader variables, altered execution, extra containers, image drift and an unbound UID. No model Pod can be treated as the authorized plugin by this gate.

## Reproduce from this directory

Use Python 3.11 or newer. Point R5_RUNTIME_PATH at the original H100-R5-20261217/runtime.py. The replay verifies its digest before exercising its hook insertion function. The Go check uses only the standard library.

    python3 -I -B prepare.py --verify
    python3 -B -m unittest -v test_r7
    GOPROXY=off GOWORK=off GOTOOLCHAIN=local go run check_template.go

The --review option emits only missing .review candidates and rejects existing drift. Test fixtures use the real template input, image metadata and DaemonSet. Kubernetes responses, bundled OCI data and delegation are synthetic. No installer is included.

## Migration constraints for a separate authorized operation

1. Enforce an isolated maintenance window with the independent stop mechanism, restrict administrative access, prevent new GPU workloads, retain native recovery configuration and verify zero model Pods or other GPU clients. Authenticate the live source render, boot, node, driver and Kubernetes ownership before any change. Verify the import directory is absent or root-protected and empty of TOML, and check the rendered template and effective runtime handlers. A single import file must block admission.
2. First stop the old plugin through a controlled DaemonSet transition under the maintenance lock. Ensure its old Pod and socket are gone. Do not retain simultaneous plugins, an unguarded nvidia alias, CDI access from an unrelated workload or an alternate default route. Verify node-level RBAC, admission policy and native driver restrictions separately. The wrappers alone do not control other tenants or administrative access.
3. Stage the reviewed version-specific template at the K3s config-v3.toml.tmpl location only after recovery has been rehearsed. Protect the original R5 runtime.py and startup.py, both R7 entry scripts and their pins under /opt/runtimeguard/h100. Observed K3s state binds the bundle root to /run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io. Pin the reviewed values from bundle-root.review, rendered.sha256.review and plugin-gate.sha256.review under their names without .review. No service is restarted by these scripts. Recheck the live render, merged runtime settings, CNI, DNS, API and both RuntimeClass bindings.
4. Only after the gated handlers are active, register the reviewed rg-nvplugin RuntimeClass and migrate the named DaemonSet. A missing plugin-pin.json blocks the new plugin by design. An authenticated external controller must observe the fresh pending Pod and owning DaemonSet. Review private snapshots with the following command. The import list is an authenticated JSON array and the effective dump must come from the applicable live containerd configuration.

       python3 -I -B check_binding.py --rendered "$RENDER" --import-list "$IMPORT_LIST" --effective "$DUMP" --daemon "$DS" --pending-pod "$POD" --node "$NODE" --boot "$BOOT" --nvidia-sha256 "$RUNTIME_HASH" --deadline "$UTC_EPOCH_SECONDS"

5. Verify the controller, deadline, boot, intended new UID and the generated binding independently before installing just the binding_candidate as a root-owned, protected plugin-pin.json. Never reuse an earlier Pod or extend a reservation. The external API watcher and atomic pin installer are outside this review. Disallow the model until the exact gated plugin is running without restart, one GPU is allocatable and actual assignment, NVIDIA injection, R5 signed proof gates, attestation, enforced policy and rollback are independently confirmed. Any failure requires a closed gate and recovery with workloads held.

## Open checks

Go template render only. K3s startup and effective imports have not been tested. The observed image environment was combined with Pod overrides offline. Actual CRI annotation names and values, process arguments, capabilities, mount layout, generated service environment, runtime flags, delegated GPU assignment and injection must still be compared against that prediction. The exact guards reject unknown shapes. No claim is made for live access, host privilege separation beyond these checks, or successful H0 execution.
