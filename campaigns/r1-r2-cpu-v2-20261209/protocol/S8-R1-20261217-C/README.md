# S8-R1-20261217-C — complement of the R2.8 extension (50 Pods created together)

This is the frozen protocol of the third segment of the S8 extension. It is written after the acquisition of
[S8-R1-20261217-B](../S8-R1-20261217-B/README.md) ended and before any start of this segment. Everything not stated here is the protocol of
[S8-R1-20261217-A](../S8-R1-20261217-A/README.md) and of B, unchanged: the question, the measurement chain, the classification of every start
(`s8class.py`), the tolerances, the reused starts and the series rule.

## Why this series exists

The protocol plans 250 evaluable starts at concurrency 50 (five series of 50 Pods) and requires the planned numbers of evaluable starts to be
complete. B ran its five series of 50 Pods. 228 of the 250 Pods were evaluable and 22 were `non_evaluable` with the reason `no_live_binding`
(per series: 42, 49, 46, 44, 47 evaluable of 50): the application ended before a live observation of it could be bound to the agent's
policy and the kernel maps while 50 Pods started together. Every series stayed `usable` (at most 20 % non evaluable), so none was repeated by
the series rule, and the stratum is 22 evaluable starts short. All other strata are complete in A and B (delays 50, 250 and 1000 ms: 20 each;
concurrency 10: 50).

## Design

One more series of 50 Pods created together (`topup.json`, unit T-01, slots S8-361..S8-410), same design and same collector as B. The rule that
fixed this size was set before this series started and does not depend on its outcome: add as many whole series of 50 Pods as needed so that the
shortfall of 22 cannot remain, given that no series of B had fewer than 42 evaluable Pods. Evaluable starts above the planned 250 are kept and
counted. If this series still leaves the stratum short, another complement is run.

## Counting rule for the whole extension

The analysis reads A (units D-01..D-17), B (D-18..C-10) and C, plus the 25 reused starts. Non evaluable starts of every series are kept in the
archive and in the counts as non evaluable; they are never replaced silently. A's held unit D-18 is re-run in B and its starts are reported apart.
The proportion of starts with a forbidden receipt before activation is computed over evaluable starts with a Wilson 95 % interval, per stratum
and pooled, and a sensitivity bound adds every non evaluable start as if it had had an effect.

## Differences from B (code)

Only the roster and segment modules change (`roster.py` reads its units from `topup.json`, slots continue the numbering from S8-361;
`segment.py` names this series and starts at its first unit). The collector, the audit and the classification are those of B.
