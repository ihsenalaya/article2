# A4 · H100 commissioning repairs

This is an offline build and validation package. A3 remains the most recent physical device pair in these records. A4 changes the agent, so a new hardware qualification is necessary. A4 has no Azure reservation, deployment, model result or E10 count.

## Retirement of revoked GPU cgroups

A3 cleared path and network rules, retained deny entries, then forgot the Pod. A successful GPU grant had already narrowed the tracked set to the application, which could also hide a previously denied sandbox. The H100 build now remembers each observed ID **before** narrowing. A denial remains in force while the Pod or the cgroup exists.

After untracking, the agent checks the Pod UID, active and pending owners and the full host cgroup v2 mount. It requires two distinct reconciliation passes with absence and a fresh inventory under the map writer lock. The loader accepts only the exact enforce denial sentinel, empty rule indexes and no matching keys in the actual file, execution or network maps. It reads back deletion. A live or reused ID, unreadable subtree, unconfirmed API state, conflicting rule or lookup error prevents deletion. Transient errors retain the work for retry. The process owns the maps. A kernel allocator or a writer outside that trust boundary cannot be serialized by the userspace lock. The hardware check must retain before and after inventories.

The control requires identical agent container, Pod UID, boot and four map IDs, no restarts and two consecutive empty reads. This is scoped to an otherwise idle dedicated node. The four A3 denials were not manually modified. The new tests cover active owners, delayed removal, changed ownership, rejection of ordinary directory mounts, transient failures and independent readback failure. They do not measure live cgroup or BPF behavior.

## Report retention

The agent writes every bound report into a Pod-specific directory under the agent state mount. Each sequence uses an exclusive, synced prepared file before the Kubernetes status update and a separate synced published file after acknowledgement. The signed status must survive the round trip. Conflicts, gaps, uncertain publication or restart with a reused sequence hold further progress. A new status cannot silently replace a missing predecessor. Preserve these files and investigate an incomplete pair before trying a new UID.

The external collector exports archived bytes through the pinned transport. It checks every sequence through the live API tip, including updates between remote polls, verifies signatures with the externally certified point and binding, compares the API status and rejects a missing tail. The collector stores valid negative reports. An adverse verdict cannot authorize a launch. Delayed or missing reports do not become fresh after recovery. These files are private. The public A3 replay inventory identifies the unchanged four report files by digest. It does not supply their signed bytes.

## Protected launch

The transport listens on loopback with pinned mutual TLS. The external authority checks two OCI requests, then three Pod liveness queries, retaining the nonce reservations in SQLite with synchronous writes. It requires the separately pinned decision, allocation, release and verifier keys, verifies D to P, signed assignment continuity and fresh T and rechecks the mount, maps, deadlines and agent on every stage. An issuer with missing evidence must refuse the request. The renderer requires a pinned dispatch file and an explicitly resolved interpreter path. It mounts the dispatch program and control directory read-only alongside the model and verified inputs. No template is submitted.

A fresh trusted collector must supply Authority.inspect on the external machine. The test substitutes synthetic observations, a mock package inventory and an intercept at the final engine call. It exercises the existing hook client, relay forwarding, mTLS endpoint, Unix authority socket and R5 dispatch checks. The three live queries are a protocol client in the fixture. The real K3s hook, root peer checks, Pod mount and three post-OCI queries still need on-node verification. No fixture is a trust source on a live machine. The real full application file and execution allowlist and device presentation must be checked before approval. The production environment must expose the full cgroup v2 hierarchy and writable protected agent state.

## Reproduction

From an immutable checkout on Linux amd64 with Go 1.25.0, preloaded modules, Python 3.12 and cryptography 48, set a new private output path outside the repository and run

    c=campaigns/r1-r2-cpu-v2-20261209
    p="$c/protocol/H100-activation-20261218-A4"
    e="$c/experiments/HCPU/H100-install-20261218-A4"
    (cd "$p" && sha256sum --quiet -c SHA256SUMS)
    (cd "$e" && sha256sum --quiet -c SHA256SUMS)
    bash "$p/run_offline.sh" "$OUT" "$A3_BPF_OBJECT"

The second argument is the A3 four-argument object with digest ae0223cca798f5af6591debda22375dedcc6c350622002fdb53e4b63276f6b73. To rebuild it, omit that argument and set HEADERS, LIBBPF and PATH for the header and clang 14 toolchain documented in A3. Python tests alone run with `python3 -IB "$p/test_offline.py"`. The full build uses the unchanged 7101769f agent and operator source, H100-only overlay sources and the corrected kernel object. It does not replace the repository's shared CPU agent. Go tests execute against that generated source. The build compares the OCI archive, executable and manifest to the recorded digests. The generated controller requires a private commissioning adapter with a fresh session and pins. No cloud code is invoked by the build.

Only a holder of the private A3 ledger and verifier can run `python3 -B "$p/replay_private.py" "$A3_LEDGER" "$VERIFY_EVIDENCE"`. The explicit historical clock checks signatures at issuance. It makes no current authorization claim. The issuer binding comes from the original independent assignment verification. This replay does not repeat the hardware attestations.
