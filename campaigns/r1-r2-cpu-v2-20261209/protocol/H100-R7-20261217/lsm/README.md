# Scope of these instructions

This note describes preparation. See the R7 review for later hardware observations. Run the offline suite from the parent directory. Build only in a scratch directory with the pinned object for the two probes.

# H0 file-open kernel smoke check

The Linux/amd64 executable rgh0-file-smoke embeds the original agent_x86_bpfel.o copied from ebpf-agent/internal/bpfobjs. The embedded object SHA-256 is b716a0baa253ad8af34108d7651acecd3a40b9ff106dd2c05a939a9c709ace83. Only the lsm_file_open program and its four maps are selected at load time. The unused type-export variable and its backing section are omitted together. The original bytecode is unchanged.

Run the binary without arguments to inspect the embedded object only. No kernel BPF object is loaded by the default command. The offline checks in offline.log cover ELF filtering, remaining map references, default allows, systemd unit naming and event attribution. No active kernel test was run during local preparation.

## Authorized active procedure

Transfer only the static binary over an authenticated channel to a new root-owned private directory on the authorized host. Verify its digest there. Use a host with BPF-LSM active, kernel BTF and unified cgroup v2 under systemd. The unit name must identify a fresh single-process service. The working directory and binary must not be writable by untrusted users. Use a normal executable filesystem. Run the following in a root shell, with bin set to the absolute path of the verified executable.

    set -eu
    printf '%s  %s\n' 5456032403df158e08d2681f47c11c59078a726c7d4b2c4cfbc2949992fcf8bc "$bin" | sha256sum -c -
    "$bin"
    n=rgh0smoke$(openssl rand -hex 8)
    systemd-run --quiet --pipe --wait --collect --unit="$n" \
      -p RuntimeMaxSec=20s -p TimeoutStopSec=2s -p KillMode=control-group \
      -p RuntimeDirectory="$n" -p RuntimeDirectoryMode=0700 -p LimitMEMLOCK=infinity \
      "$bin" --active-dedicated "$n"

No raw invocation of active mode from a shared shell cgroup is accepted. A default timeout of 15 seconds inside the process complements the systemd cutoff. A process exit releases all unpinned BPF file descriptors even on forced termination. systemd owns the temporary runtime directory. The sole policy is for the unique test leaf. The LSM hook itself is global while attached and checks the configuration map on all opens. No other leaf is configured. All defaults allow. One exact file hash is changed in sequence from allow to deny and back. No network, GPU, pinning, daemon or benchmark mode is used.

Expect a successful open before attachment and after detachment, three in-window file_open LSM events matching the thread, PID, cgroup, path and CLOCK_MONOTONIC bounds, errno sequence 0, EPERM, 0, and generated, emitted and dropped counters of 3, 3, 0. Require exit status zero and final pass=true. Preserve the complete stdout and stderr. This demonstrates only an attributed regular-file policy on this kernel. It cannot certify NVIDIA device assignment, device policy, signed D/P/T, the OCI gate, attestation or inference.

## Rebuild on Linux with populated Go module cache

    export GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
    export GOFLAGS='-buildvcs=false -mod=readonly -p=2 -trimpath'
    go build -ldflags '-s -w' -o rgh0-file-smoke .
    go test -c -o offline.test .
    ./rgh0-file-smoke
    ./offline.test -test.v

The recorded cross-build used Go 1.25.0 on Windows, cilium/ebpf 0.22.0 and x/sys 0.43.0. Linux checks ran in WSL Ubuntu 22.04.
