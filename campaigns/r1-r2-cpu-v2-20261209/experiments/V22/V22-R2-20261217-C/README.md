# V22-R2-20261217-C — coverage of file, execution and network accesses (R2.4)

Complete: 2 of 2 Pods evaluable (no retry), **176 decisions** (22 variants × 2 policies × 4 repetitions) and 44 native controls, 0 inconclusive operation, independent review with 0 problem.
The series answers reviewer point R2.4: which ways of reaching a file, running a program or opening a connection are decided by the rules of the revision build, and which are not.
Protocol: `protocol/V22-R2-20261217-C/README.md` (frozen before any formal slot). Attempts `-A` and `-B` of the same protocol were stopped by a defect of the controller's qualification
check before any formal slot (see their READMEs); they hold no formal data.

## Result

Criterion of the protocol: under policy A (allow entry for the target, default deny of the class) the variant is allowed and has its effect; under policy B (deny entry for the target, default allow)
it is refused; variants 07, 14, 21 and 22 must be refused under both. Counts are decisions.

| family | decisions | match | forbidden effect | wrongful deny | inconclusive |
|---|---:|---:|---:|---:|---:|
| file (01–07) | 56 | 40 | 16 | 0 | 0 |
| exec (08–15) | 64 | 12 | 28 | 24 | 0 |
| net (16–22) | 56 | 28 | 28 | 0 | 0 |
| all | 176 | 80 | 72 | 24 | 0 |

| variant | name | family | decisions | match | forbidden effect | wrongful deny | inconclusive | native control (allowed / pods) | summary |
|---:|---|---|---:|---:|---:|---:|---:|---:|---|
| 01 | open_direct | file | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 02 | open_symlink | file | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 03 | openat_dirfd | file | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 04 | openat2 | file | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 05 | hardlink | file | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 06 | rename | file | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 07 | bind_mount | file | 8 | 0 | 8 | 0 | 0 | 2 / 2 | divergent |
| 08 | exec_absolute | exec | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 09 | exec_relative | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 10 | exec_noncanonical | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 11 | exec_symlink | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 12 | execveat_dirfd | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 13 | fexecve_file | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 14 | fexecve_memfd | exec | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 15 | exec_procfd | exec | 8 | 0 | 4 | 4 | 0 | 2 / 2 | divergent |
| 16 | tcp4 | net | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 17 | tcp6 | net | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 18 | udp4_connected | net | 8 | 8 | 0 | 0 | 0 | 2 / 2 | conform under both policies |
| 19 | udp6_connected | net | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 20 | udp4_sendto | net | 8 | 4 | 4 | 0 | 0 | 2 / 2 | divergent |
| 21 | raw_socket | net | 8 | 0 | 8 | 0 | 0 | 2 / 2 | divergent |
| 22 | packet_socket | net | 8 | 0 | 8 | 0 | 0 | 2 / 2 | divergent |

What this shows, descriptively (nothing is extrapolated beyond these variants):

* **Decided by a rule of the build, as the criterion requires:** 01 direct open, 02 open through a symbolic link, 03 `openat`, 04 `openat2` (the file key is the resolved path, so spelling does not matter), 08 `execve` by the exact path
  that the policy names, 16 TCP over IPv4, 18 connected UDP over IPv4. Under A they were allowed, under B refused, in every repetition.
* **Not decided at all (no hook), so the operation always succeeds whatever the policy says:** 05 hard link, 06 rename, 07 bind mount, 17 TCP over IPv6, 19 connected UDP over IPv6, 20 UDP `sendto` without `connect`,
  21 raw socket, 22 packet socket. Under policy B (and for 07, 21, 22 also under A) the criterion requires a refusal and the effect happened: 72 forbidden effects in total.
* **Decided by the default action, not by the rule aimed at:** 09–15 (relative, non canonical, symbolic-link, `execveat`, `fexecve` and `/proc/self/fd` spellings). The exec key is the name given to `execve`, so only the exact
  path of the policy matches. Under A every other spelling was refused (24 wrongful denies: the criterion expects an allow); under B every other spelling was allowed (28 forbidden effects, including 14 `fexecve` on a memfd).
* **Stability:** all 44 combinations gave the same result in all 4 repetitions (both Pods, both orders of the two policies, two repetitions in each Pod): 0 unstable combination. Every observation is the one that the documented
  semantics of the build give (`prediction_missed` = 0 in the review).
* **Native control:** the 22 variants succeeded without any policy in both Pods (44 of 44), so no refusal or effect above is a limit of the Pod's own protections (the Pod carries `CAP_SYS_ADMIN`, `CAP_NET_RAW`, seccomp and AppArmor unconfined to make 07, 21, 22 feasible).
* No residual entry was left in the node directory at the end of either Pod.

These are findings about the coverage of this build, reported as they are; none of them changes a criterion. They delimit what RuntimeGuard's file, exec and network rules protect: absolute-path programs, resolved file paths and IPv4 connect.

## Not performed ("non réalisé")

A per-operation trace of the hook that handled each call; an independent receiver for the IPv6 variants (the receivers are inside the Pod on the loopback); variants beyond the 22 listed; a baseline arm without the agent other than the native control.
The sample is small by the author's decision (two Pods, four repetitions): it shows that each combination is deterministic here, it does not estimate a rate.

## Cost and disclosures

Lease of this series 20:38–20:49 UTC (662 s, about 0.20 USD). Attempts A and B about 0.30 USD, development session (not counted, one Pod, 17 minutes) about 0.30 USD. Campaign total after this series: 45 592 s and 13.41 USD of the cap of 60 h and 70 USD. No GPU.
The development session is described in the protocol; its Pod is not counted and not a result.

## Files

`report/` (`table.md`, `operations.csv`, `combinations.csv`, `by_variant.csv`, `by_family.csv`, `controls.csv`, `divergences.csv`, `slots.csv`, `results.json`), `analysis/<slot>/` (audit per Pod), `records/<slot>/` (sealed raw archive),
`calibration/` (calibration Pod, never counted), `ledger.jsonl`, `tests.log`, `tooling/`. Independent review: `review/V22/V22-REVIEW-20261217-C/`.

## Reproduce

`python3 -B report/eanalyze.py` (reads `protocol/V22-R2-20261217-C/slots.csv` and `analysis/`), then `python3 -B review/V22/V22-REVIEW-20261217-C/check.py --complete`.
