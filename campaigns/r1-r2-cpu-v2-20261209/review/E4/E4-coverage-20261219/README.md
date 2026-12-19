# E4 · Inventory of published results, 19 December 2026

**The historical E4 capacity experiment has five complete repetitions. The R1.4 E4 identity experiment has no complete repetitions established by this inventory.** Zero credited observations means the required study is undocumented in the reviewed material. It says nothing about whether a particular policy would pass or fail. No new cluster measurements are reported here.

The [pinned repository](https://github.com/ihsenalaya/article2/tree/55758368e57390195d57a56d3f069047076edfae) includes the submission, Legacy, S, S8, E3 and REXT. A separate [campaign head](https://github.com/ihsenalaya/article2/tree/b5ab0acdf92b61102dcd4921d7a8540a7de559c5/campaigns/r1-r2-cpu-v2-20261209/experiments) contains the same Git trees for S, REXT and E3. Neither head contains a dedicated R1.4 E4 or revised D1 result folder.

## Historical E4, R2.12

[Reconciled counts](verified/legacy.csv) · [Archived UID rows](../../../experiments/LEGACY/LEGACY-R1-20261218/results/uids.csv) · [Report index](../../../experiments/LEGACY/LEGACY-R1-20261218/results/e4_reports.csv)

Each of the five 100-Pod deployments has 100 distinct UIDs simultaneously running and covered in its own 40 s observation window. Across the five, 500 unique UIDs and 500 distinct container IDs are recorded. The index contains 923 signed reports with matching UIDs, recorded valid signature checks and simulated evidence. The inventory reads those recorded verdicts. It performs no new signature verification. The inside-window activity indicator was positive for 481 UIDs. It is distinct from coverage and execution. All five recorded hold-drop counts are zero.

## Identity changes, R1.4

The four populations concern same-name replacement, container restart, ephemeral containers and replacement on another worker. Each requires 20 observations. No complete observation for any of the four populations was identified in the candidate records. The following distinctions prevent counting superficially similar trials.

| Source | Evidence checked | Why it remains separate |
| --- | --- | --- |
| [Historical D1](../../../../../artifacts/experiments/pod-recreation/processed/d1-pod-recreation-per-rep.csv) | Ten raw UID pairs agree with the processed file. All 20 UIDs differ. | Submission-era observations on the earlier build. |
| [Qualification on 9 December](../../../azure/qualification-20261209/recreation-20261209T1808Z/README.md) | Three successive UIDs with separate runtime containers, placed on A, A and B. Each recorded policy binding matches its Pod. | Two pilot transitions, with a different measurement contract. |
| [REXT A](../../../experiments/REXT/REXT-R2-20261217-A/README.md) and [REXT B](../../../experiments/REXT/REXT-R2-20261217-B/README.md) | Ten restarts per version. The UID and node remain constant while the container ID changes and the restart counter advances by one. | Revocation experiments with two builds. Each has a recorded revoked decision. The series cannot be pooled as 20 observations of the E4 target state. |
| [S](../../../protocol/S00-R4-20261216-H/slots.csv) and [S8](../../../experiments/S/S8-R1-20261217-C/report/starts.csv) | 120 S roster positions, 435 S8 table rows including 25 reused S slots. | Startup conditions. Their published populations do not document paired E4 replacements. |
| [E3](../../../experiments/E3/E3-R2-20261217-B/README.md) | One evaluable position. | A decision update within one Pod. |

The [pair inventory](verified/identity-inventory.csv) contains 32 adjacent or before/after records, with a source label for each pair. The two pilot transitions share the middle Pod. Identical slot names in the two REXT builds remain separate. The [counts](verified/counts.json) are archive checks, with no synthetic observations.

## Offline verification

Use Python 3.12 and Git from a checkout containing this review and its parent commit. A full checkout is unnecessary if the 71 [indexed input files](verified/inputs.csv) are available as Git objects. From this directory run `python -B verify.py`. The [reader](verify.py) checks identities against the original published objects at commit `55758368e57390195d57a56d3f069047076edfae`, regenerates all four files in memory and compares their bytes to the supplied copies. Use `python -B verify.py --write path-to-new-directory` to save a fresh copy. No cloud access is needed.
