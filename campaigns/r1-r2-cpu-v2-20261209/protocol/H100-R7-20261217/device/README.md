# Scope of these instructions

This note describes preparation. See the R7 review for later hardware observations. Run the offline suite from the parent directory. Build only in a scratch directory with the pinned object for the two probes.

# H0 NVIDIA device-open smoke check

The Linux/amd64 executable rgh0-device-smoke embeds the original RuntimeGuard BPF object, SHA-256 b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83. Running it with no arguments only checks the object and access scope. This private tool does not deploy the agent.

Only /dev/nvidia0 can be targeted. The utility checks that the original file is a character device with device number 195:0 and tracks its identity. It makes read-only opens with O_NOFOLLOW and O_CLOEXEC. Successful opens are closed immediately. No device creation, write, read, ioctl, CUDA, or inference is performed by this binary. Opening a device can invoke the vendor driver's normal open handler.

## Procedure for the authorized host owner

Copy the static executable through an authenticated channel to a new root-owned directory. Verify the SHA-256 there. Run as root under systemd on the authorized host, with bin set to the absolute path.

    set -eu
    printf '%s  %s\n' 21e714f09abffbfe6bd0cd1f05b49d24dd9e882b1b84ea098bed89f789929e00 "$bin" | sha256sum -c -
    "$bin"
    n=rgh0device$(openssl rand -hex 8)
    systemd-run --quiet --pipe --wait --collect --unit="$n" \
      -p RuntimeMaxSec=20s -p TimeoutStopSec=2s -p KillMode=control-group \
      -p LimitMEMLOCK=infinity "$bin" --device-dedicated "$n"

The command requires the matching fresh systemd cgroup v2 with a single PID and active BPF-LSM. A 15 second process timer complements the service timeout. Only lsm_file_open is attached. The LSM hook is global while active. Its new private maps have no policy for any other cgroup. The test leaf has default allow and one exact hash key. The only rule transition is allow, deny, allow. The link is unpinned and closes automatically on process exit. On success both map entries are deleted and checked, followed by link closure and a successful post-test open.

Require status zero and final pass true. Check the baseline and post-test opens, three exact DEVICE_OPEN events for the same path, cgroup, PID, TID and CLOCK_MONOTONIC windows, enforcement mode, errno sequence 0, EPERM, 0, and generated, emitted and dropped totals of 3, 3 and 0. Preserve all events and failures. This narrow host check cannot establish a workload's GPU allocation, device UUID, CUDA correctness, signed policy chain, attestation, key release, or absence of reuse of already open descriptors.

## Reproduction with local Go module cache

    export GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    export GOFLAGS='-buildvcs=false -mod=readonly -p=2 -trimpath'
    go build -ldflags '-s -w' -o rgh0-device-smoke .
    go test -c -o offline.test .
    ./rgh0-device-smoke
    ./offline.test -test.v

The recorded cross-build used Go 1.25.0, cilium/ebpf 0.22.0 and x/sys 0.43.0. The Ubuntu WSL tests in offline.log cover object dependencies, cgroup and path scope, event attribution, rejection of ordinary file records and wrong device IDs. The build and offline tests did not access a GPU or load a kernel program.
