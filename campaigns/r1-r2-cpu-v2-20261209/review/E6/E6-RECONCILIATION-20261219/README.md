# E6 coverage accounting for R1.4

**Complete for the registered five-application series.** All 65 planned observations were evaluable. The result is 55 refusals before effect (84.6%) and 10 observed effects (15.4%). The latter are measured outcomes and remain in the denominator. This reconciliation on 19 December 2026 adds no experimental observations.

| Check | Published outcome |
| --- | ---: |
| Evaluable application positions on first attempt | 5/5 |
| Evaluable cases across those positions | 65/65 |
| Inapplicable cases or failed witnesses | 0 |
| Positive controls completed successfully | 26/26 |
| Discrepancies with the aggregate counters | 0 |
| Predictions matching the observed outcome | 65/65 |
| Problems in the independent review | 0 |

Each application contributed 13 cases in one Pod. These percentages summarize that particular case inventory. The cases share application and policy context, so 65 cases do not represent 65 independent deployments. The prediction count includes both observed outcomes. It cannot be used as the refusal count.

The [campaign record](../../../STATUS.md) assigns E6 to R1.4. V22 addresses R2.4 separately. This audit finds no empty E6 position to replace. It does not evaluate later builds or attribute any result to the D1 and E4-ID ledger incident.

## Reproduction

The [accounting script](reconcile.py) joins the five application totals, the published study summary and the independent review by position. In a checkout containing the pinned revision, run `python -B reconcile.py --verify` to compare them with [the saved counts](counts.json). No cluster is needed.

[Study totals](../../../experiments/E6/E6-R2-20261217-A/report/results.json) · [Application totals](../../../experiments/E6/E6-R2-20261217-A/report/apps.csv) · [Independent review](../E6-REVIEW-20261217-A/results/summary.json)
