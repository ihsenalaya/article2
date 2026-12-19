# D1 • What 23 of 40 signed identifiers establish

**The tested report identifies the Pod and policy in all 40 states. Its single signed cgroup field identifies the measured workload container directly in 23 states (57.5%).** This limits the precision of the signed evidence in this configuration. All 17 remaining reports carry valid signatures and name a different cgroup from the same applied list. There are no missing observations.

[All 40 states](states.csv) · [17 reports naming the other ID](other-listed.csv) · [Verified counts](summary.json) · [Original follow-up](../../../experiments/ConfigMap-20261219/D1/README.md)

## Two examples on worker A

The node observer recorded the populated workload cgroup from the Pod UID and container ID. The policy status lists the cgroups to which the policy was applied. The signed worker report has a single cgroup field. The latter two data sources answer different questions.

| Same-worker repetition, first Pod | Workload cgroup observed locally | Applied list, in order | Signed ID | Exact match |
| --- | ---: | --- | ---: | --- |
| 1 | 9377 | 8587, 9377 | 8587 | No |
| 3 | 9614 | 9614, 8745 | 9614 | Yes |

For repetition 1 the local observation and the policy list both identify 9377. The signature authenticates a report naming 8587. That value is neither the measured workload cgroup nor the Pod parent. The records do not establish which process owned the other ID. Both examples are in the [same raw snapshot](../../../experiments/ConfigMap-20261219/D1/sessions/20261219T113247Z-split/attempts/ddb62a263160/first.json.gz).

## Results by pair

Each of the 20 replacements has two observations. The first is for the original Pod and the second for its replacement. All observed Pod identities changed as planned. Both policies were active and verified in 20/20 pairs. Each pair had two linked reports. All 40 authorized reads succeeded, all 40 report signatures verified, and no policy snapshot showed a ledger size error.

| Group | Direct matches by state | Both states direct | Exactly one direct | Neither direct |
| --- | ---: | ---: | ---: | ---: |
| Same worker | 9/20 | 3 | 3 | 4 |
| Different workers | 14/20 | 5 | 4 | 1 |
| Total | 23/40 | 8 | 7 | 5 |

In all 40 states the locally measured cgroup appeared in the two-entry applied list. The report always named the first entry. In the 17 nonmatching states the workload was second. None of those other IDs matched a measured workload or Pod parent elsewhere on the same worker and boot in this cohort.

## Interpretation for R2.7

The [reference agent](https://github.com/ihsenalaya/article2/blob/bece8f831d6d1ba5d2bcbbfbb994f2bba108787e/ebpf-agent/cmd/agent/main.go#L1176-L1184) can aggregate counters across the tracked cgroups of a Pod. The [report writer](https://github.com/ihsenalaya/article2/blob/bece8f831d6d1ba5d2bcbbfbb994f2bba108787e/ebpf-agent/cmd/agent/main.go#L1233-L1241) writes [the first ID](https://github.com/ihsenalaya/article2/blob/bece8f831d6d1ba5d2bcbbfbb994f2bba108787e/ebpf-agent/cmd/agent/main.go#L1480-L1485). The [signed payload](https://github.com/ihsenalaya/article2/blob/bece8f831d6d1ba5d2bcbbfbb994f2bba108787e/operator/pkg/evidence/evidence.go#L138-L151) contains the Pod UID and one cgroup ID. The separately collected applied list is outside that field. This source behavior is consistent with the observations. The code also distinguishes a signer bound to one specific cgroup. D1 does not establish results for that separate configuration.

**Suggested wording for the paper**

> After ledger maintenance, the worker reports linked to the active policy for both Pods in all 20 replacement pairs. The locally observed workload cgroup appeared in every policy's applied list (40/40). The signed cgroup identifier matched the measured workload in 23/40 states and in both states of 8/20 pairs. The other 17 reports named a different listed cgroup. The aggregate reporting configuration therefore supports Pod-level linkage with limited direct attribution to a specific container.

Even a matching identifier alone cannot assign aggregate counters to one container. The selected report predates the authorized read. D1 does not measure whether the report captured the read itself, whether prohibited operations were blocked or whether protection was active at startup. The discrepancy does not establish an enforcement failure. No retrospective signature can be substituted for an original observation.

## Reproduction and completeness

Run `python -B audit.py` from this folder using the [follow-up environment](../../../experiments/ConfigMap-20261219/REPRODUCE.md). The script replays the archived D1 series and checks its file manifest before comparing the three review files byte for byte. Use `--out` with an unused directory for a separate export. All inputs are public. No VM or private signing material is needed.

The review also verifies the worker signatures in every archived status poll and retirement read. The 180 status sightings and 40 retirement sightings represent 50 distinct signed payloads across the 40 states. The 17 nonmatching states account for 98 sightings and 23 distinct payloads, none with a direct match. Repeated sightings do not increase the sample size. The [registered observation rule](../../../experiments/ConfigMap-20261219/PLAN.md) is unchanged. No state was replaced, reclassified as missing or rerun.
