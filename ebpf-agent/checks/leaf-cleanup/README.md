# Cleanup of retired container cgroups

Local regression check, 15 December 2026. This addresses the [teardown finding in P](../../../campaigns/r1-r2-cpu-v2-20261209/experiments/P/P00-R1-20261215/AMENDMENT.md). All 40 original trials, including the four flagged baselines, retain their original classification and agent image.

## Reproduction and correction

The resolver refreshes the set of leaf IDs even if the policy generation has not changed. The previous poll loop replaced the tracked IDs without invalidating the removed ones. During teardown this could leave explicit grants for both containers after the parent had become the only tracked ID. The local regression covers both immediate fallback and one-at-a-time removal.

The agent now compares the last tracked set with the newly resolved set under the lock shared with watch revocation. Each retired leaf gets a denial override and cleanup of its exec, file and network rules. An ID already mapped to a different Pod is skipped. When the Pod or policy is terminating the agent withholds fresh grants. An unsuccessful retirement remains pending for the next poll or watch withdrawal. The agent attempts denial on the remaining leaves, clears readiness and reports an unknown authorization state until cleanup succeeds. A failure to write the denial itself can leave access in place until retry.

## Kernel observations

The guest used Linux 6.8.0-1064-azure with BPF-LSM enabled, real cgroup v2 directories and a fake Kubernetes API client. A single loader instance remained attached throughout each run. The test read the IDs from the three kernel rule maps independently of the loader's index.

| Stage | Expected IDs | Earlier agent | Corrected agent |
| --- | --- | --- | --- |
| Two containers | 46, 64 | 46, 64 in all three tables | 46, 64 in all three tables |
| One remaining | 64 | 46, 64 in exec, test stopped | 64 in all three tables |
| Parent fallback | 28 | Not reached | 28 in all three tables |
| Policy withdrawn | Empty | Not reached | All three empty |

The IDs are specific to these runs. [Before](before.txt) used the source from [18ad128](https://github.com/ihsenalaya/article2/commit/18ad12862455d68f1536bdbd6ff2018f841bf36d) plus the kernel test, fixture and harness. [After](after.txt) used the corrected source. The fixture isolates reconciliation and map updates. The separate signed transition test covers a leaf disappearing in the same poll as a verified status revocation. [Loader checks](loader.txt) exercise denial under cleanup failure, partial regrant, map replacement and audit loading.

The denial override remains in the configuration map to protect potentially live cgroups. This check covers removal of explicit grants. It does not validate reclamation of those configuration entries, exhaustion of the 4,096-entry map, or kernel ID reuse under long-running workloads. The owner-change unit test models reassignment using a directory rename. A live Kubernetes teardown check on the new agent image is still needed before relying on this result in a formal deletion study.

## Repeat locally

Use Linux amd64, Go 1.27.5, QEMU, cpio, static BusyBox and the matching Azure kernel. Set KERNEL and BUSYBOX to absolute paths. The guest has no network interface, host mounts or persistent disk. From the repository root run

```sh
cd ebpf-agent
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./cmd/agent ./internal/cgroupmap ./internal/loader ./internal/trustverify
bash checks/leaf-cleanup.sh
bash ../campaigns/r1-r2-cpu-v2-20261209/protocol/P00-R1-20261215/check-kernel.sh
```

The host suite passed 73 top-level tests and skipped the four guest-only checks. All four passed in the isolated kernel tests. No Azure resource or deployed image was modified.
