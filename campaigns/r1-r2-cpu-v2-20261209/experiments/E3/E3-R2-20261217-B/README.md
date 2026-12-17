# E3-R2-20261217-B — updates of a signed decision during execution (R1.4)

Status: **complete, 1 Pod evaluable, review 0 problem.** Protocol: `protocol/E3-R2-20261217-B/README.md`. Series `E3-R2-20261217-A` (same experiment) was aborted by a supervisor limit and is kept.

One Pod, a client that runs witness triples (read a file, execute a program, open a TCP connection to the pilot) without a pause (about 650 per second, 1.13 million triples in the three levels), and a signed decision that is replaced
by the other policy at 0.1, 1 and 10 replacements per second. The native control (no policy, 563 triples) gave only `AAA`. The receipts of the server outside the Pod equal the connections that the client saw succeed. The clock offset between
the pilot and the worker is bounded to 0.51–1.43 ms from 792 receipts. At the end of every level the kernel rule tables equal exactly the tables of the policy that the status reports applied.

| level | rate | duration | submitted | accepted | shown by the operator | reported applied | switches seen by the client | hybrid triples | to policy object, median / p99 (ms) | to applied status (ms) | to first effect (ms) | share of time the decision in force differs from the latest submitted |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 0.1 Hz | 120 s | 12 | 12 | 12 | 12 | 12 | 5 | 84.9 / 115.3 | 128.1 / 247.3 | 119.1 / 142.1 | 0.8 % |
| 2 | 1 Hz | 120 s | 120 | 120 | 120 | 120 | 120 | 64 | 95.4 / 127.8 | 140.4 / 254.5 | 117.4 / 172.9 | 8.7 % |
| 3 | 10 Hz | 60 s | 600 | 600 | 170 | 1 | 2 | 1 | 195.1 / 282.4 | 334.9 (one version) | not attributable | 45.1 % |

(Level 1 has 12 updates: its second figure is the maximum, not a percentile. The 99th percentile is meaningful for levels 2 and 3 only.)

## What the data show

* **At 0.1 and 1 update per second every update is applied, in order.** The kernel applies the new policy about 0.12 s after the replacement (median; maximum 0.23 s at 1 Hz), of which about 0.09 s elapses before the operator shows the new version as a policy object
  (the agent polls every 100 ms in this configuration; no finer breakdown was measured). Every switch the client saw corresponds to one applied change of policy, in the same order, and the last submitted version is the one in force at the end of each level.
* **Switches are not atomic.** Of the 120 switches at 1 Hz, 64 were caught by a witness triple whose three operations were not decided by the same policy (patterns `AAD`, `ADD`, `DAA`, `DDA`: for example the file read refused and the execution still allowed).
  Each hybrid triple is one triple of about 1.5 ms; the window of a switch is therefore of the order of a few milliseconds, during which the three hooks are not in the same state. Five hybrid triples at 0.1 Hz, one at 10 Hz. No operation had another outcome than the effect or `EPERM`.
* **At 10 updates per second the system does not follow.** The API server accepted all 600 replacements, the operator showed 170 of the 600 versions as policy objects, the status reported one as applied, and the client saw 2 switches in 60 s. Applied generations are
  therefore omitted (599 of 600 not reported applied); the decision in force differed from the latest submitted for 45 % of the time. At the end of the level, after the 6 s settling time, the last submitted version was in force and the kernel tables matched. The delay of one update cannot be
  attributed at this rate, because the system coalesces updates: it is reported as a share of time, not as a delay.
* **The independent verifier** appraised 37 signed reports naming 32 generations; 31 were valid, and the failing checks across the others were `authorization-currency`, `authorization-state-present`, `decision-hash` and `policy-hash`.
  This is informational, and the verdict of every generation is not available (see "Not performed" in the protocol).

## Limits

One Pod, one agent configuration (100 ms polling), one cluster, three rates. Nothing is claimed for other rates (between 1 and 10 per second is not covered), other polling intervals, other clusters or other builds. The 99th percentile at 0.1 Hz is the maximum of 12.
The delay figures are the time to the *first* effect of an update seen by the client with the clock offset above (bounded to about 1 ms). Slot class: evaluable on the first try; no retry was needed.

## Files

`records/E3-001/` the sealed slot archive (pilot files, client run records, policy watch, updates, kernel maps at the start and end of each level, signed evidence and its policy objects, public hashes of the signed decisions);
`analysis/E3-001/` the audit (`result.json`, `levels.csv`, `timeline.csv`, classification); `report/` the aggregate analysis (`table.md`, `levels.csv`, `timeline.csv`, `results.json`);
`../../../review/E3/E3-REVIEW-20261217-B/` the independent review (derived again from the raw archive without the audit code: 0 problem).

## Incidents

The final machine-state view of the lease controller failed once (a transient failure of the Azure CLI token command through the Windows interoperability layer) after the series had completed and been published. The supervisor released the lease with the three views it had;
the release was confirmed afterwards with a live view of the four machines (all deallocated, including worker B, which was never started). The bench had been restored (`restoration.json`).
