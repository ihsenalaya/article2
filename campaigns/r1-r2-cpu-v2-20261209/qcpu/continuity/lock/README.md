# QCPU • optional BPF lock in a disposable guest

The [plan](../plan.md) calls for one bounded functional check of the optional lock. A second boot verified the packaged reproduction procedure. Neither contributes a formal repetition. No shared VM or host kernel was configured.

## Method and evidence

The guest was an unprivileged QEMU 6.2.0 process with two emulated x86-64 CPUs, 1,536 MiB RAM, no NIC and no persistent disk. Its initramfs contained an isolated [PID 1 driver](main.go) built with Go 1.27.5, the original loader and embedded BPF object from 1da5ef67c206fa003764fdded601aa2b0839d746. It booted Ubuntu's Azure kernel 6.8.0-1064.72~22.04.1. The [build](build.sh) checks both object and driver hashes. The [launcher](boot.sh) checks the kernel bytes. The disposable marker, PID and product checks constrain execution to this test guest.

The driver used the loader's enforce mode. It attempted the same two-instruction socket filter load before and after the explicit opt-in call and again after normal agent closure. Each successful control was immediately closed and never attached to a socket. A separate observation of the event ring required a denial for guest process 1. See the [event definitions](../../../../../ebpf-agent/bpf/common.h). Event type 5 indicates a blocked load, decision 1 a denial and mode 1 enforcement.

| Stage | Linked LSM programs | Control load |
| --- | ---: | --- |
| Before activation | 3 | Success |
| Lock active | 4 | EPERM with corresponding deny event |
| Following normal agent shutdown | 0 | Success |

The [first preparation attempt](attempt-01.log) failed before the guest started. The QEMU TCG module was missing from the private package directory. Extracting qemu-system-common and selecting its module directory resolved it. The [completed attempt](attempt-02.jsonl) and the [independent rebuild and boot](reproduction.jsonl) produced the same [summary](result.json). The library's EPERM message contains a generic memory-lock hint. The link inventory, event and positive controls support the lock interpretation independently of that hint.

The [offline checker](check.py) compares kernel releases and all four program tags with each [recorded Azure worker](../../cloud/records/environment.json). The workers had three active LSM links when inventoried. The additional lock link was exercised only in the isolated guest. The postcondition follows closure of the entire loader. This test does not establish a policy-driven activation path, cluster compatibility, persistence across agent failure, resistance to tampering or any performance result.

## Optional new guest execution

On an unprivileged Ubuntu 22.04 amd64 host with bash, Go 1.27.5, Python 3.10, cpio, dpkg-deb and the exact authenticated [packages](packages.json) in a private directory named by PACKAGES, use the commands below from the repository root. The unpacker reports the exact missing package versions. No package installation, root access, KVM, Azure credentials or Kubernetes context is required.

```bash
set -eu
L=campaigns/r1-r2-cpu-v2-20261209/qcpu/continuity/lock
T=$(mktemp -d)
mkdir "$T/test"
python3 -B "$L/unpack.py" "$PACKAGES" "$T/tools"
bash "$L/build.sh" "$T/test"
bash "$L/boot.sh" "$T/tools" "$T/test"
python3 -B "$L/check.py" "$T/test/events.jsonl" >"$T/result.json"
cmp "$T/result.json" "$L/result.json"
```

The live command is separate from the [combined offline replay](../reproduce.sh). Guest event timestamps and numeric link identifiers can change.
