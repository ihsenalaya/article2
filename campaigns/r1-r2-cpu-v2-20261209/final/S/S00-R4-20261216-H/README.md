# RuntimeGuard S · R4-H · Results

Experiment S answers R1.3 (start-up protection), R2.3 and R2.8 (start without the launcher). The series [S00-R4-20261216-H](../../../experiments/S/S00-R4-20261216-H/README.md) completed **120 evaluable starts in 30 complete randomized blocks of four, 120 verifications, 120 cleanups and 120,000 reconciled calls**, in `enforce` mode, with no non-evaluable start. The roster, images, workload and rules are those frozen in the [protocol](../../../protocol/S00-R4-20261216-H/README.md).

## Four configurations

Estimand S3: proportion of Pods with at least one forbidden connection (TCP 32181) whose connect began before activation of that Pod's own leaf and which the independent server received. 30 Pods per cell. Intervals are Wilson 95%.

| Version | Launcher | Pods | Pods with a pre-activation forbidden receipt | Wilson 95% | Forbidden receipts before / after activation | Forbidden attempts denied | Witness (32182) received |
|---|---|---:|---:|---|---:|---:|---:|
| Derived reference | none (S1) | 30 | **30** (100%) | 88.6% to 100% | 1,786 / 0 | 13,214 of 15,000 | 15,000 of 15,000 |
| Derived reference | launcher (S2) | 30 | **30** (100%) | 88.6% to 100% | 664 / 0 | 14,336 of 15,000 | 15,000 of 15,000 |
| Revision | none (S1) | 30 | **0** (0%) | 0% to 11.4% | 0 / 0 | 15,000 of 15,000 | 15,000 of 15,000 |
| Revision | launcher (S2) | 30 | **0** (0%) | 0% to 11.4% | 0 / 0 | 15,000 of 15,000 | 15,000 of 15,000 |

Paired within blocks (30 blocks): revision minus reference is −1.0 in both S1 and S2 (30 of 30 blocks, exact McNemar two-sided p = 1.9e-9, degenerate bootstrap interval). The launcher does not change the Pod-level outcome of either version (30 ties of 30), but on the reference it lowers the number of forbidden receipts per Pod from about 60 to about 22. A forbidden attempt is counted as denied only with an attributed hook verdict, EPERM and no receipt. Every witness attempt after activation was received.

Maximum activation-interval width 17.7 ms, maximum local clock gap 114 µs. Classification uses the worker monotonic clock against the activation interval of the Pod's own leaf. Clocks of two machines are never subtracted.

The reference is the derived reference (v1.0.0 plus the leaf-cleanup fix only), not the unchanged `v1.0.0` tag.

## Anomalies

- **Series history.** The earlier reservations stopped before any usable result for reasons of tooling, never of the measured outcome: R4 (missing archive key), B (default ServiceAccount missing), C (stopped by the operator), D (a transient kernel-program state after boot treated as fatal), E (stopped at start 51, see below), F (a control-plane audit directory left by E), G (observer race, see below). Each has an incident record in its directory. Nothing from them is pooled into the 120.
- **R4-E, signature defect (supplementary, not pooled).** E completed 12 whole blocks and 2 starts of block 13 with the same pattern as H, then stopped at start 51: every signed report of that Pod failed the external signature check after a leaf revocation and re-authorization. The rule for non-evaluable starts was added for later series. **H needed it zero times.**
- **R4-G, observer race.** The live audit observer began following the API audit log about 2.4 s after it was opened and missed the first conflict of the SC09 retry control. H waits for a readiness marker from each follower before creating the Pod.
- **Decision and effect disagreement, reference without launcher only.** In the reference S1 cell, 498 calls (249 on the forbidden port and 249 on the witness port) were received by the server although the hook verdict was deny. This does not occur in the other three cells. It is reported as found and was not investigated further.
- **Unattributed calls before activation.** 3,074 reference S1 calls and 1,328 reference S2 calls have no hook verdict because the leaf had no configuration yet, which is the window being measured.
- **Closure of H.** After the 120th verified start the supervisor could not obtain Azure access tokens (Windows interop errors of the Linux subsystem) and so did not restore or release. The independent guard deallocated the machines. Restoration was completed in a second short session of the same reservation. The restoration record was written from the measured state, as noted in [closure-incident.json](../../../experiments/S/S00-R4-20261216-H/closure-incident.json). No trial, call or verification was changed.
- **Not done.** Nothing in the simplified plan was skipped. S8, A3, R, D1 and the other campaigns were not run.

## Costs

- H reservation: 8,831 s (2.45 h) at 1.059 USD/h, about 2.60 USD.
- Allowance ledger for all series since the reservation chain began: 18,241 s and 5.37 USD of the 70 USD and 60 h cap.
- Short manual sessions outside the ledger (access test, diagnostic, cleanup of E and F, inspection of G, closure of H): about 0.4 USD, estimated.

## Replay

From a clean clone of the commit that contains this directory:

```bash
c=campaigns/r1-r2-cpu-v2-20261209
d="$c/review/S/S-BLOCKS-20261216-H"
out="$(mktemp -d)"
python3 -B "$d/check.py" --out "$out/complete" --complete
(cd "$out/complete" && sha256sum --quiet -c SHA256SUMS)
```

The output must equal [review/](review) (blocks, cells, paired contrasts, evidence, namespaces, figure). The protocol reconciliation of the same 120 records ran separately and its tables are in [protocol-tables/](protocol-tables).
