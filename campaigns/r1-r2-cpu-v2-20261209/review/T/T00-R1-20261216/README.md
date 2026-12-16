# Independent review of T00-R1-20261216

Scope covers R2.5 and the existing C3 records for R2.6. Author acceptance of P was reported on 16 December. No independent review of T is claimed. Use the final publication SHA delivered with this directory. The [protocol and roster](../../../protocol/T00-R1-20261216/README.md) and [acquisition digests](../../../protocol/T00-R1-20261216/acquisition.sha256) precede qualification. The [report](../../../experiments/T/T00-R1-20261216/README.md) links to the series. No other trial family is included.

## Reproduction on a fresh Linux amd64 checkout

Use Bash, GNU coreutils, Go 1.27.5, Python 3.10, cryptography and Matplotlib 3.10.9. Cached modules or network access for the Go dependencies are needed. Keep LF line endings and the original source tree. Run from the repository root or the article2 directory of the review bundle.

~~~sh
bash campaigns/r1-r2-cpu-v2-20261209/experiments/T/T00-R1-20261216/verify_all.sh
~~~

This command verifies manifests, rebuilds binaries, replays both verifier outputs with the recorded key, options and time, audits the three pilots and regenerates tables and figures. It uses no Azure credentials. Hardware acquisition is a separate operation. Recheck P only at its [own revision](https://github.com/ihsenalaya/article2/tree/e4707c819b503d6bcfa98a29df1daa8eff617e82), since later source changes alter the agent binary.

## Audit checklist

1. Compare production commit [4757a41](https://github.com/ihsenalaya/article2/commit/4757a41731fb4dee5547c69a8db8c9287ca26aa5), the [final enrollment freeze](https://github.com/ihsenalaya/article2/commit/04aec31ace39e39586280ecd96adabf74eb48e16) and [qualification](https://github.com/ihsenalaya/article2/commit/86ffa758a56806aa519e23f66cb53e9bb127c262). Check actual image IDs, kernel, boots, agent identities, zero restarts and the separate B observation. Inspect the old secret source and the opt-in local source in ebpf-agent/cmd/agent/nodekey.go.
2. Check both pins in pins.json and the historical fingerprint derived from retired.hex. The external pilot selects its trusted public key from the declared node. The legacy key is used only for the negative fixture and offline diagnostics. Verify the three historical signed objects with history.py. The abbreviated objects keep the signed spec and status. Original source hashes, paths and zero-based indexes refer to tag v1.0.0. In this older schema revokedAt was outside the signed payload. The current schema includes it when present.
3. Reconcile slots.csv, ledger.jsonl, each slot.json, Pod UID, decision hash, policy generation, declared node, cgroup, actual receipt markers and both map snapshots. Inspect the four controls per pair in receiver.jsonl. Confirm that calibration directories are excluded. Compare the signed report in the API watch against T-before.json. Keep API receipt, verifier input receipt, evaluation time and completion separate.
4. For other and retired, compare canonical payloads, require different signature bytes and verify the alternative signature using the actual public key. For counter, match patch.json, the original revision, response.json, retrieved.json and T-after.json. Only the signed connectAllowed counter changes. Distinguish Kubernetes metadata and the revision number from the signed fields. Account for the intentional watch entry with an invalid signature separately from original reports and from any teardown sample.
5. Inspect verdicts.jsonl including stdout, stderr, options and exit status. Recompute the exact failed check, diagnostic, report and heartbeat ages and authorization currency. Check whether each cross-host interval supports any claimed order. Report all missing, contrary or indeterminate results. Read the C3 JSON outputs directly in artifacts/experiments/revocation/verifier-output. Do not count them as new measurements.
6. Verify all denominators, descriptive Wilson intervals and the figure against the raw trials. Check release.json against power.json and start.txt. Disclose the scope of any unverified statement.

## Restricted replay of D

Public data support direct Ed25519 verification of T, reconstruction of policy and decision hashes and consistency checks on receipt digests. The original signed placement tokens remain encrypted outside Git. Only authorized readers with the private archive can repeat this additional D check. Set ARCHIVE to the protected directory containing archive.key and vault. Do not send either to a reviewer.

~~~sh
set -o pipefail
x=campaigns/r1-r2-cpu-v2-20261209/experiments/T/T00-R1-20261216
python3 -B "$x/verify_private.py" "$ARCHIVE" | cmp - "$x/decision-checks.csv"
~~~
