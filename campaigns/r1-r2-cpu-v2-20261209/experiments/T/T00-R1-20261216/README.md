# T00-R1-20261216 · Node attribution and signed counters

The pilot accepted **30/30 fresh controls**. **30/30 challenges** were rejected for the prespecified cause. The experimental unit is one fresh Pod and its paired reports. Three calibration pairs precede the formal ledger. Independent review is pending.

[Protocol](../../../protocol/T00-R1-20261216/README.md) · [Manifest](../../../protocol/T00-R1-20261216/manifest.json) · [Raw pairs](records) · [Trials](analysis/trials.csv) · [Verifier checks](analysis/checks.csv) · [Review guide](../../../review/T/T00-R1-20261216/README.md)

| Challenge | Planned | Valid controls | Expected rejections | Other rejections | Unexpected accepts | Unevaluated | Wilson 95% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| B signs for A | 10 | 10 | 10 | 0 | 0 | 0 | 72.2%–100.0% |
| Retired shared key | 10 | 10 | 10 | 0 | 0 | 0 | 72.2%–100.0% |
| API counter change | 10 | 10 | 10 | 0 | 0 | 0 | 72.2%–100.0% |

The intervals describe rejections for the assigned reason over ten scheduled pairs per case. The agents, keys, API and pilot are shared. Repetitions on this installation do not establish population-wide assurance.

![Attribution results and observed report ages](analysis/attribution.png)

[PDF](analysis/attribution.pdf) · [SVG](analysis/attribution.svg) · [Counts](analysis/counts.csv) · [Completeness](analysis/coverage.csv) · [Clock intervals](analysis/events.csv)

## Evidence and time

The [ledger](ledger.jsonl) records one start and one seal per fresh Pod. Across the 30 trials, the [watch index](analysis/watch.csv) contains 46 authentic in-window reports and 10 intentionally modified API revisions. The key substitutions went directly to the verifier. Their Kubernetes originals stayed unchanged. The archive retains 60 live appraisals with arguments, evaluation time, return codes, checks and output streams. Teardown samples are separate from the continuous collection window.

Challenge ages in whole seconds were 1–4 for the report, 1–4 for the heartbeat and 2–5 for authorization sync. The limits were 45, 45 and 15 seconds respectively. The pilot recorded 28,130 of 28,130 requested clock exchanges. Among 180 projected worker operations, 180 were within the TQ1 width budget of 50 ms. The widest measured interval was 25.175502 ms. No propagation delay is inferred.

The [60 idle snapshots](analysis/controls.csv) had zero explicit rules and zero agent restarts. The final snapshot contained 83 intentional deny-only configuration entries. The P capacity limitation remains applicable. See [agent annotations](analysis/annotations.json).

The controller [restored QCPU](restored.json) and released the dedicated pilot, control plane and both workers. At 2026-12-16T06:11:14 UTC [Azure instance views](release.json) returned PowerState/deallocated for all four. The compute-only estimate is USD 0.4866 based on elapsed reservation and archived reference prices. Storage, network traffic and discounts are excluded. [Publication history](publications.txt) lists acknowledged pushes before this final report.

## R2.5 findings

- **Other worker.** The declared worker A still matched the policy. A restricted helper on worker B signed the same payload. Only the signature bytes changed. Independent verification succeeded with B's registered public key and failed with A's. This tests the key binding while keeping the declared identity fixed.
- **Retired shared key.** The August key verified the three archived specimens indexed in [history.json](../../../protocol/T00-R1-20261216/checks/history.json). Both trusted registrations excluded it. Each challenge authenticated under the historical key and failed under A's pin. The diagnostic in both substitution cases was “signature invalid”.
- **Post-publication counter.** For the API interventions the pilot incremented connectAllowed by one under a resource-version precondition. A separate GET returned the saved revision. The original signature was retained. The independent watcher captured the modified revisions. The verifier reported “payload digest mismatch” before the Ed25519 comparison.
- Across all challenges the sole failed check was signature. The verifier returned valid=false and authorized_and_compliant=true. Both flags must be true for acceptance. The independent receiver, direct client results and map snapshots confirmed continuing local TCP connectivity.

### Scope and enrollment

The production source is [4757a41](https://github.com/ihsenalaya/article2/commit/4757a41731fb4dee5547c69a8db8c9287ca26aa5). A local identity option creates a persistent root-only Ed25519 seed on the worker at first revised startup. No worker private key is exported to the verifier or placed in a Kubernetes Secret for T. Public pins were enrolled through the existing authenticated management channel. See [running images](enrolled.json), [registry identities](images.json), [active keys](pins.json) and [supplemental B observation](worker-b-check.json). The enrollment check tested B's kernel and synchronization before storing its container identity under the same field. The independent observation during collection retains the system details for B. Worker boots were checked against restoration. The initial read-only tool ordering error is documented in the protocol. All [three pilots](qualified.json) completed before the first formal pair.

The [decision receipts](decision-checks.csv) cover 30 trials and three pilots. Public readers can verify all T signature outcomes and reconstruct the decision and policy hashes. Independent verification of original D signatures additionally needs the encrypted local archive. This test assumes honest execution by the node and monitor, authentic enrollment and secret keys. It does not show that an agent recorded all real operations, nor does it test physical key protection, TPM attestation or GPU workloads.

## R2.6 · Interpretation for the manuscript

Preserve Definition 1. In §5.3 describe third-party acceptance as valid AND authorized_and_compliant. The [verifier](../../../../../operator/cmd/verify-evidence/main.go) computes valid from all enabled checks. These include signature and references, generation and identity, timestamps and expiration, sequence and previous digest format, image identity, monitor indicators, conformance completeness, heartbeat and authorization currency. A successful process exit reflects valid. The second Boolean requires an authorized state, conformant classification and, when enabled, recent authorization synchronization. Neither Boolean independently observes the execution. Even a joint positive verdict does not establish C_EM or full authorization continuity over an interval.

For §8.4, [C3 without the currency check](../../../../../artifacts/experiments/revocation/verifier-output/c3-stale-authcurrency-disabled.json) has both outputs true. [C3 with the check](../../../../../artifacts/experiments/revocation/verifier-output/c3-stale-authcurrency-enabled.json) has both false. The signature passed in both. The only failing check was authorization-currency, reporting 101 seconds against 15. These are historical outputs in simulated audit mode. No new C3 measurement, kernel revocation latency claim or additional T trial is implied.

For §§3.2, 4.3, 5.4, 6, 8.3 and 11 distinguish signed-field integrity and conditional node attribution from the accuracy of pre-signature counters and heartbeat. The submitted deployment used a shared key. This series tests per-node selection by the external wrapper using an authenticated pin set. The bare verifier still accepts a public key supplied by its caller.

## Reproduce

From the repository root at this publication, run on Linux amd64

~~~sh
bash campaigns/r1-r2-cpu-v2-20261209/experiments/T/T00-R1-20261216/verify_all.sh
~~~

## Observations outside the selected pairs

In T-007 two cgroups were initially denied. A generation 1 startup report had state unknown and omitted the authorization sync. Its signature was verified separately, preserving the original object. The secondary watch audit follows the Go zero-time encoding for this absent field solely to verify signed bytes. It assigns no measured synchronization time. The selected positive control was sequence 2, generation 2 after authorization. In T-025 a readiness update met a Kubernetes resource-version conflict. The measured pair used sequence 2 of generation 2 with a valid control and 1-second report and heartbeat ages at challenge verification. Neither event required replacing a Pod, changing a criterion or repeating an intervention.

The supplemental watch audit uses the recorded reception time and matching policy generation. Each intentional API patch shares the sequence of its original. It is an observed modification of an existing report and does not advance the count of agent publications.
