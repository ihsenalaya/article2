# RuntimeGuard candidate validation, 19 December 2026

The [candidate source](https://github.com/ihsenalaya/article2/commit/80995011040f3cd03bc2ac823645750993034784) derives from [v2.0.0](https://github.com/ihsenalaya/article2/tree/v2.0.0). These checks cover separate components. They do not replace the original E3, E6, V22, E9 or B1 experiments. No Azure cluster or physical GPU was used.

## Findings by reviewer question

| Question | Change | Evidence and scope |
|---|---|---|
| E3, R1.4 | Reconcile changed CPU policies between full scans. Reuse API write responses, reject stale status retries and avoid redundant writes. | [Run C](operator-c.jsonl) recorded 600 of 600 matching operator statuses at 10 Hz. The controller had no worker. [Kernel replay](kernel.txt) checked these file rules separately. Neither series measures live workload convergence. |
| E6, R1.4 | Apply destination rules to IPv4 and IPv6, including sends with an explicit destination. Keep the extra counters separate from connection attempts. | Kernel attachment and IPv4/IPv6 map readback passed. No new 65-case workload result is claimed. |
| V22, R2.4 | Use the resolved executable, add per-generation regular-file identity bindings for CPU policies and enforce the restricted workload profile. | The kernel accepted the programs. Rule replacement, conflict precedence and identity retirement passed in the guest. The historic 176 decisions remain the evidence for the earlier build. |
| E9, R1.4 and R2.12 | Avoid unchanged writes, service one changed key between scan entries, and place a shared budget on each client's API traffic. | [Table replay](kernel.txt) verified 600 successive replacements with 200 synthetic keys. It did not schedule Pods or measure end-to-end throughput. |
| B1, R2.10 | Require compatible snapshots and reconcile node events separately from Pod file opens and generator attempts. | [Offline tests](reproduction-suite.txt) cover all 45 retained observations, including the replacement for B1-029. The earlier four runs each lack the closing node counter. No historical loss fraction or attribution is inferred. |

## Publication timing

One local Kubernetes 1.29.0 API server and etcd instance per run, with an independent watch client. Run A changed signed version and nonce. Runs B and C alternated signed file rules. The controller verified the placement decision before publishing its derived policy. The client matched each decision digest and version to a verified status for the same generation. It checked the final ledger entry at each level. All times use one process-local monotonic origin. The first request warms up the system and is excluded.

| Run C target | Verified / issued | Measured frequency | Median | p95 | Maximum | Within scheduled slot |
|---|---:|---:|---:|---:|---:|---:|
| 0.1 Hz | 3 / 3 | 0.100000 Hz | 40.301 ms | 56.624 ms | 56.624 ms | 3 / 3 |
| 1 Hz | 5 / 5 | 0.999996 Hz | 38.631 ms | 45.692 ms | 45.692 ms | 5 / 5 |
| 10 Hz | 600 / 600 | 9.999936 Hz | 32.006 ms | 41.767 ms | 76.973 ms | 600 / 600 |

Delay is measured from the beginning of the API request to the first matching watch receipt. Frequency uses the first and last request starts. The 95th percentile uses the nearest rank. Each slot ends one nominal period after its scheduled start. The short lower-frequency samples are functional controls. These statistics should not be pooled with [the published E3 series](../../campaigns/r1-r2-cpu-v2-20261209/experiments/E3/E3-R2-20261217-B/report/levels.csv).

The [A](operator-a.jsonl), [B](operator-b.jsonl) and [C](operator-c.jsonl) records include all requests, status observations and ledger checks. The final [integration test](../../operator/internal/controller/local_sync_test.go) reproduces the alternating-rule series. Run it from the operator module with KUBEBUILDER_ASSETS pointing to the Kubernetes 1.29.0 envtest binaries. Use a fresh output filename for each repetition.

```sh
RG_LOCAL_OPERATOR_LONG=1 RG_LOCAL_OPERATOR_SYNC="$PWD/local-sync.jsonl" go test -count=1 -run '^TestLocalOperatorSync$' ./internal/controller
```

## Kernel checks and replay

An isolated QEMU guest used the Linux 6.8.0-1064-azure kernel, BPF-LSM, a static BusyBox initramfs and no network device. The [first load](kernel-initial.txt) predates the final event labels. The [pre-commit replay](kernel-precommit.txt) and [final replay](kernel.txt) retain independent logs. Each replay uses the same 600 run C inputs. Only the final run is counted. No policy was installed on the host.

The [guest test](../../ebpf-agent/internal/loader/replay_linux_test.go) translates the file rules again and reads the active configuration, the new value and absence of the old key after each change. The 200 keys belong to a synthetic range. Input is sequential and unpaced. The test does not combine controller time with kernel time. For a fresh isolated guest, compile the loader tests statically with `CGO_ENABLED=0 go test -c ./internal/loader` from the agent module. Include the binary and operator-c.jsonl in the guest. The guest needs procfs, sysfs, securityfs and cgroup v2. Run only these checks inside the disposable guest.

```sh
RG_LOCAL_TABLE_REPLAY=/operator-c.jsonl RG_DISPOSABLE_GUEST=1 RUNTIME_GUARD_KERNEL_TESTS=1 /loader.test -test.v -test.run '^(TestEmbeddedPolicyABI|TestGuestPolicyLoad|TestGuestFileIdentity|TestApplyPlanReplacesKernelRules|TestGuestTableReplay)$'
```

To verify the published observations without privileges or a cluster, run from the repository root.

```sh
python3 -B release/validation/replay.py
(cd release/validation && sha256sum -c SHA256SUMS)
```

## Deployment considerations

The candidate changes enforcement semantics. Managed workloads in enforce mode cannot create raw IP or packet sockets, establish bind mounts or run anonymous executables. CPU file-identity binding covers existing regular files at direct, canonical paths in the workload root. It uses metadata-only descriptors, retains the identity for the generation and releases it on replacement or revocation. An explicit denial has priority. The policy vocabulary still requires explicit CPU file paths. Denial remains in force during a changed enforcing table installation. A successful verification status alone never constitutes an agent receipt.

IPv4 and IPv6 egress rules use separate longest-prefix namespaces for denials and grants. An invalid enforcement rule fails translation. The signed counters distinguish explicit destination sends, socket creation denials and bind mount denials. Install the updated CRDs before using these images. The default Helm image pins continue to select the released version. The CPU update watch can be disabled for comparison. When enabled it uses an API budget of 120 requests/s with a burst of 180 per node. The operator uses 60 and 90. These limits are configurable. Pending changes for the same key can coalesce. A new performance study must count every issued version, including any without an agent receipt.

The [build log](images.txt) records both embedded objects and all three local image builds. Each image passed a local, network-disabled help invocation. The H100 build is a compilation check only. Additional logs cover [operator](operator-suite.txt), [agent](agent-suite.txt), [race detection](race.txt), [candidate builder](release-suite.txt) and the [offline catalogue](catalog.txt). The catalogue contains 16 quantitative checks and 36 documentation entries.

The implementation follows Linux 6.8 [LSM hook support](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/bpf_lsm.c#L237-L330), [path helper constraints](https://github.com/torvalds/linux/blob/v6.8/kernel/trace/bpf_trace.c#L892-L901) and [inode storage](https://github.com/torvalds/linux/blob/v6.8/kernel/bpf/bpf_inode_storage.c#L73-L103).
