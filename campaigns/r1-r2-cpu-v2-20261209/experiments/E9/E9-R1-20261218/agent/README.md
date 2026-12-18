# E9 reconciliation instrumentation

The E9 agent uses the Linux amd64 tree from `5161f7c6979f37245fca8cea7813a7b158d8e0fa`. It applies the S startup gate, OCI hook and R timing instrumentation from the R campaign build, then the four-file REXT-B patch, the corresponding generated eBPF object and bindings from [REXT-B](https://github.com/ihsenalaya/article2/tree/1e3202b351daf5377fd03a89dc07ac765322ab26/campaigns/r1-r2-cpu-v2-20261209/protocol/REXT-R2-20261217-B/agent), the original B1 priority patch and test, then two instrumentation calls and their implementation. REXT-B requires the six active LSM links. Verify those links separately on each node. The image does not install a runtime class or change a node.

## Reproduction

The acquisition build used Go 1.27.5 for linux/amd64, running in the cached Debian Bookworm build container on WSL2. Git exported the two trees on Windows with CRLF conversion disabled. All compilation and tests ran offline with a read-only Go module cache.

Use an existing clone with both source commits and a Go module cache or module access. In this directory on Linux amd64, pass the path to the clone and a fresh output directory.

```bash
bash build.sh /path/to/article2 "$(mktemp -d)"
```

The script requires the pinned Go 1.27.5 toolchain. It rebuilds the intermediate REXT-B executable and the startup hook and compares their digests with those used in REXT-B and S. This checks the reconstructed combined S and R patch before enabling extra instrumentation. It verifies the REXT-B subtree and B1 patch, extracts private build inputs, tests the agent and produces a Linux amd64 binary, a single-layer OCI archive and `oci.json`. The latter describes the image manifest, configuration, executable and archive digests. The package check reads the archive back and validates the blob chain and unpacked layer. The archive has a single executable at `/agent` with UID 0 as in B1. Gzip output may differ with Python or zlib version.

## Observation semantics

Each returning call to `reconcileOnce` writes one stdout line beginning with `E9CYCLE ` followed by a JSON object. The three integer fields are

- `end_ns` from the worker's `CLOCK_MONOTONIC` just before the log write
- `duration_ns` from entry to the same reading, including API waits, kernel map operations and time descheduled, excluding that final log write
- `api_calls` counting client-go HTTP transport calls attached to this reconciliation context, including attempts that fail and client-go retries

A separate report writer, watch, initial client setup and unrelated requests are outside this count. An internal transport retry can take place inside one call. The loopback test exercises the real Kubernetes client and excludes an interleaved request with a different context.

For this series include cycles ending in the half-open measurement window on that same worker and boot. A cycle starting before the window can contribute. Retain the readings on either side of the window and report coverage. Reject malformed series, including negative durations. Include early returns in the recorded stream. Check the surrounding log for errors and verify continuity and agent identity. The log measures elapsed time and attempted requests, with no assertion that a cycle successfully processed all policies. The instrumentation adds one atomic increment per attributed HTTP call, two clock reads and one log line per cycle.
