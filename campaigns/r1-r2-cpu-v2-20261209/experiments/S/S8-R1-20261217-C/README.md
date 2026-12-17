# RuntimeGuard S · S8-R1-20261217-C

[Protocol](../../../protocol/S8-R1-20261217-C/README.md) · [Roster](../../../protocol/S8-R1-20261217-C/slots.csv) · [Units](../../../protocol/S8-R1-20261217-C/topup.json) · [Series B](../S8-R1-20261217-B/README.md) · [Series A](../S8-R1-20261217-A/README.md)

Complement of the R2.8 extension. [S8-R1-20261217-B](../S8-R1-20261217-B/README.md) completed units D-18..D-20 and C-01..C-10 with 228 of the 250
planned Pods evaluable at concurrency 50 (22 `non_evaluable`, reason `no_live_binding`); every other stratum was complete. This series runs one more
series of 50 Pods created together (unit T-01, slots S8-361..S8-410) with the same collector and classification as B, so that the stratum
reaches its planned number of evaluable starts. The protocol states the rule before any start.

No development run, diagnostic or pilot contributes to the counts. The three calibration pilots of this reservation are kept in `calibration/` and
are not part of the counts.

## Result · R2.8 extension (series A units D-01..D-17, B, C, and 25 reused starts)

All strata of the plan reached their planned number of evaluable starts. **No evaluable start of any stratum received a forbidden
connection before the activation of its leaf** (target 0). Counted starts: 435 (410 new + 25 reused from
[S00-R4-20261216-H](../S00-R4-20261216-H/README.md)); evaluable: 412; non evaluable: 23; suspended: 0; anomalies: 0.
The analysis reads the three series together: [report/table.md](report/table.md), [results.json](report/results.json),
[starts.csv](report/starts.csv), [strata.csv](report/strata.csv), [units.csv](report/units.csv), [not-counted.csv](report/not-counted.csv),
[figure](report/figures/s8-main-indicator.pdf).

| stratum | planned | attempted | evaluable | non evaluable | with a forbidden receipt before activation | Wilson 95 % | exec - activation, median / max (ms) |
|---|---|---|---|---|---|---|---|
| delay 0 ms (reused, 20) | 20 | 20 | 20 | 0 | 0 | [0.0 %, 16.1 %] | 50.5 / 69.1 |
| delay 50 ms | 20 | 20 | 20 | 0 | 0 | [0.0 %, 16.1 %] | 51.2 / 57.0 |
| delay 250 ms | 20 | 20 | 20 | 0 | 0 | [0.0 %, 16.1 %] | 51.6 / 68.6 |
| delay 1000 ms | 20 | 20 | 20 | 0 | 0 | [0.0 %, 16.1 %] | 52.7 / 87.9 |
| 1 Pod (reused, 5) | 5 | 5 | 5 | 0 | 0 | [0.0 %, 43.4 %] | 52.9 / 54.6 |
| 10 Pods together | 50 | 50 | 50 | 0 | 0 | [0.0 %, 7.1 %] | 55.2 / 87.0 |
| 50 Pods together | 250 | 300 | 277 | 23 | 0 | [0.0 %, 1.4 %] | 129.1 / 499.8 |

Pooled: delays 0-1000 ms 0 of 80 evaluable [0.0 %, 4.6 %]; concurrency 10 and 50 together 0 of 327 [0.0 %, 1.2 %]; all starts 0 of 412
[0.0 %, 0.9 %]. Counting the three starts of A's held unit as well (see below) gives 0 of 414 [0.0 %, 0.9 %].

What the table does and does not say:

- The indicator is the proportion of evaluable starts with at least one receipt on the forbidden port before the end of the activation of
  the start's leaf; the authorized port is probed in the same way and serves as the positive control. The interval is an upper bound for the
  evaluable starts only; it makes no statement about other workloads, hosts or kernels.
- In every derived start the first connection comes after the end of the activation; the smallest margin per stratum (review package)
  ranges from 39.4 ms (delay 50 ms) to 48.5 ms (delay 0 ms), 45.1 ms at 50 Pods. Under concurrency
  the application is further delayed (median 129 ms and maximum 500 ms at 50 Pods), because the node starts 50 containers together.
- **Concurrency 50: 23 starts are `non_evaluable`** (22 in B, 1 in C; reason `no_live_binding` for all 23). Under 50 Pods created together
  the application of these Pods ended before the collector could bind the live policy, decision and kernel maps to the Pod, so the start
  has no live binding; it is not an observation of no effect and it is not counted. The plan's 250 evaluable starts were reached by the
  complement of this series (one series of 50 Pods, 49 of 50 evaluable). Each such start is still re-derived by the independent review
  from the agent log alone (Pod uid from the initial record, leaf from the `startup provisional` record): none of the 23 received a
  forbidden connection before activation. The yield per series of 50 Pods was 42, 49, 46, 44, 47 (B) and 49 (C) of 50; the first series
  after staging is the least favourable.
- **Attested share at concurrency 50 is 71.1 %.** A start is attested when a signed compliance report was bracketed while the application
  ran. At concurrency 50, 80 of the 277 evaluable starts end without a bracketed signed report; they are bound by the last live sample
  (same policy uid and generation, same decision token, kernel maps checked) and are recorded as unattested, as the protocol
  specifies. They carry the same indicator as the others and the indicator is 0 of 277 whichever subset is taken. All 110 new evaluable starts of the
  other strata (delays, 10 Pods) and the 25 reused starts are attested.
- **Unit D-18 of series A is not counted.** Series A was held at S8-054 (kubelet container-log rotation, see [incident](../S8-R1-20261217-A/incident.json)).
  The three starts of that unit (S8-052, S8-053 evaluable without effect; S8-054 unclassified) are kept in
  [not-counted.csv](report/not-counted.csv) and the unit is run again in B. The sensitivity row above shows the counts do not change if they are included.

## Duration

Measured on the bench: about 39 s per sequential start with an injected delay (unit of 3 starts ≈ 117 s), about 62-66 s per series
of 10 Pods and about 155-164 s per series of 50 Pods (first Pod reserved to last classification). The whole extension
(360 new starts + the complement + pilots + the held series) needed about 2 h of bench time over three reservations, against the
7 to 8 h estimated before the pilots. Cost of the three reservations: see the allowance ledger rows in `results.json`.

## Independent review

[review/S/S8-REVIEW-20261217-B](../../../review/S/S8-REVIEW-20261217-B/README.md): a standard-library checker derives every start again
from the raw archives (series trace, agent log, witness receivers) and the roster, without the series' own classifier. Result: 435 counted
starts, 412 evaluable, 0 with a forbidden receipt before activation, 0 pre-activation receipts over every derived start including the
23 non evaluable ones, `--complete` satisfied (every stratum at or above its planned evaluable count, no open slot), no problem found.
