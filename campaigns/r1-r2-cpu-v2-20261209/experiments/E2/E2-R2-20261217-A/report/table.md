# E2 — mixed permissions: descriptive results

20 of 20 positions evaluable (20 tries, 0 retries); 200 of 200 policies and 10000 of 10000 decisions evaluated.

Counts are decisions (one operation each). `match` = kernel verdict equals the oracle verdict; the interval is the exact 95 % Clopper-Pearson interval of the divergence rate of these 10000 decisions, not a statement about other policies.

| class | decisions | expected allow | expected deny | match | undue allow | wrongful deny | inconclusive |
|---|---:|---:|---:|---:|---:|---:|---:|
| exec | 2800 | 1431 | 1369 | 2800 | 0 | 0 | 0 |
| read | 2800 | 1503 | 1297 | 2800 | 0 | 0 | 0 |
| write | 1600 | 900 | 700 | 1600 | 0 | 0 | 0 |
| connect | 2800 | 1652 | 1148 | 2800 | 0 | 0 | 0 |
| all | 10000 | 5486 | 4514 | 10000 | 0 | 0 | 0 |

Retained rule (oracle):

| rule | decisions | match | undue allow | wrongful deny | inconclusive |
|---|---:|---:|---:|---:|---:|
| allow-entry | 3329 | 3329 | 0 | 0 | 0 |
| deny-entry | 1973 | 1973 | 0 | 0 | 0 |
| default | 4698 | 4698 | 0 | 0 | 0 |

Divergent decisions: 0 of 10000 (0.00 %; exact 95 % interval 0.00 % to 0.04 %).
Policies with at least one divergent decision: 0 of 200 (exact 95 % interval 0.00 % to 1.83 %). Policies with an inconclusive operation: 0.

No divergence between the oracle and the kernel on the evaluated decisions.

Positions not evaluable: 0; suspended: 0; anomalies: 0; positions never started: 0.
