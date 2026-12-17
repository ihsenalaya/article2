# E2-R2-20261217-A — mixed permissions (R1.4 E2)

**Status: complete.** 20 of 20 positions evaluable (20 tries, no retry, no hold, no anomaly); 200 of 200 policies and 10 000 of 10 000 decisions evaluated.
**Result: 10 000 matches. 0 undue allow, 0 wrongful deny, 0 inconclusive.** Independent review: [0 problems](../../../review/E2/E2-REVIEW-20261217-A/README.md).

* [Protocol](../../../protocol/E2-R2-20261217-A/README.md) · [slot order](../../../protocol/E2-R2-20261217-A/slots.csv) · [policies with the expected verdicts](../../../protocol/E2-R2-20261217-A/policies.json)
* [Analysis](report/table.md) · [every decision](report/operations.csv) · [divergences](report/divergences.csv) (empty) · [per policy](report/by_policy.csv) · [ledger](ledger.jsonl) · [tests](tests.log)

## Question and answer

When a signed decision carries a mix of allowed and denied programs, files and IPv4 destinations, does the kernel verdict of every operation equal the verdict of an evaluator that never reads
the BPF code? On the 200 policies drawn for this series, yes, without exception: the kernel allowed exactly the 5 486 operations the evaluator allows and denied exactly the 4 514 it denies. The
observable effect (program marker, file content, marker written to the node, receiver log) agreed with the kernel verdict for every decision; that is what the witness of each operation checks.

| class | decisions | expected allow | expected deny | match | undue allow | wrongful deny | inconclusive |
|---|---:|---:|---:|---:|---:|---:|---:|
| program execution | 2 800 | 1 431 | 1 369 | 2 800 | 0 | 0 | 0 |
| file read | 2 800 | 1 503 | 1 297 | 2 800 | 0 | 0 | 0 |
| file write | 1 600 | 900 | 700 | 1 600 | 0 | 0 | 0 |
| IPv4 connect | 2 800 | 1 652 | 1 148 | 2 800 | 0 | 0 | 0 |
| **all** | **10 000** | **5 486** | **4 514** | **10 000** | **0** | **0** | **0** |

| retained rule | decisions | match |
|---|---:|---:|
| allow entry | 3 329 | 3 329 |
| deny entry | 1 973 | 1 973 |
| default action | 4 698 | 4 698 |

Every (class, rule, verdict) cell is populated; the smallest has 274 decisions (write, deny entry). The ten generations of a Pod carry 1 000 decisions each and all agree (`report/by_generation.csv`).

Cases that stress the precedence rules, counted from the archived policies: 105 of the 200 policies carry an entry that is both allowed and denied. For a path, deny wins on the same key: 167 program, 144 read
and 57 write decisions are in that situation. For an address, the entry with the exact port is consulted before the address-wide one: 221 connect decisions concern an address that is both allowed and denied
(117 with every port allowed, where the address-wide deny wins; 104 with a port list, where an exact allowed port wins and the other ports are denied). 93 policies list allowed ports: 442 connects went to an allowed address on an allowed port and 183 to an allowed
address on a port outside the list (default action applies). All of these agree with the evaluator.

Descriptive intervals (exact Clopper–Pearson, 95 %): 0 of 10 000 decisions diverge (0.00 % to 0.04 %); 0 of 200 policies have a divergent decision (0.00 % to 1.83 %). They describe these decisions
and these policies. The series does not extend to other policies, other builds or hooks that the build does not implement.

## Setup and duration

Revision build (commit `5161f7c6`), one configuration (`watch-10000`), S gate required. Pilot VM, control plane and one worker (D4s_v7, D4s_v7, D8s_v7), the same bench as P, T, S and R. One reservation of 7 200 s and 3.00 USD.
The author's condition for 200 policies was a whole series of at most 2 hours: the series took **3 327 s (55 min 27 s)** from reservation (13:40:33 UTC) to confirmed deallocation (14:35:55 UTC). The three
calibration Pods ended at 13:50 UTC and the formal Pods ran from 13:50 to 14:32 UTC. The 20 formal Pods took 119.7 to 130.2 s each (median 121.8 s). Cost 0.98 USD. The campaign total
is now 39 158 s and 11.52 USD of the 60 h / 70 USD cap; the four CPU VMs are deallocated (`restored.json`, `restore-check.json`, `power.json`). No GPU.

Calibration: three Pods (EP-01 to EP-03, policies 1001–1030), all evaluable, kept in `calibration/` and not counted; compared afterwards with the evaluator by return code, their 1 500 decisions agree (500 per Pod, same targets). Freeze: protocol and tooling published (commit `cba0d12b`) before the first slot; the order of `slots.csv`
was followed (E2-001 to E2-020, blocks B-01 to B-04 of five). Results were published on the branch after every block (commits `E2: B-01` to `E2: B-04`).

## Anomalies, limits and disclosures

* **No incident, no divergence.** A series with zero divergences does not prove the absence of one: it bounds the divergence rate of these 10 000 decisions (upper limit 0.04 %) and these 200 policies (1.83 %).
* **Semantics covered:** exact program path, exact file path, IPv4 address and port. The CRD fields are named *prefixes* but the loader writes exact keys, and the series confirms that no prefix is matched (the
  evaluator encodes the exact semantics; a policy relying on a prefix would be outside E2). **Not covered, not performed ("non réalisé"):** prefix and glob matching, address ranges wider than /32, IPv6, UDP,
  already-open descriptors, and hooks the build does not attach (`file_permission`, `socket_sendmsg`, `socket_recvmsg`). The kernel code has no such rules to test, so this is a limit of the build, not of the series.
* **Operations:** 16 candidate programs, 16 readable files, 8 writable files, 2 hosts, 6 ports. Targets are drawn from the allowed, denied and unlisted entries so that every rule type and the default are reached;
  they are not an exhaustive enumeration of paths.
* **Signed evidence:** the agent's end-of-Pod appraisal of its signed reports is informational here (collected and kept in each record, not part of any verdict). Some appraisals fail a freshness check because the
  decision was replaced a few seconds later; they are not findings of E2.
* **Development session** (13:14–13:33 UTC, 0.35 USD, not in the allowance ledger): three full Pods (policies 1011–1040) and shorter tries (1001–1010), on the same bench with the same build. It found and fixed four defects in the
  experiment tooling (see the protocol); its 1 500 decisions agreed too. It is not counted and not published as a result.
* **Operational notes:** the Windows outer guard was started with a script that returned only when the guard ended, so the command that was meant to start the WSL sentinel afterwards ran at 14:36:49 UTC, after the
  release. That late second sentinel stopped at once with `foreign owner` (the reservation was over), changed nothing and replaced the log of the first sentinel (empty when last read, at 13:40 UTC) with its own error. The first sentinel started at
  13:40 UTC and ran for the whole series. All four VMs were checked again as deallocated afterwards.

## Files

`analysis/E2-001 … E2-020` classification, result and operation table of each slot · `records/E2-001 …` sealed archives (policies, results, node files, maps, receipts, agent log) · `calibration/` the three pilots ·
`report/` analysis code, tests and tables · `ledger.jsonl` · `tooling/` launch, lifecycle and archive checks with their tests · `*.py` experiment modules (hashes in `protocol/…/checks/generated.json`) ·
`restored.json`, `restore-check.json`, `power.json`, `status.json`, `pre-enrollment/` close-out and enrollment evidence.

## Reproduce

`python3 -B report/eanalyze.py` (about a second) rewrites the tables; `python3 -B ../../../review/E2/E2-REVIEW-20261217-A/check.py --complete` re-derives everything from the raw archives with an independent evaluator.
Tests before the freeze: 21 experiment tests and 25 tooling tests (`tests.log`, `tooling/tests.log`).
