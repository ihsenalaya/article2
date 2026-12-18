# E6-R2-20261217-A — forbidden operations under the frozen policy of E5 (R1.4 E6)

Status: **complete, 5 of 5 Pods evaluable on the first try, review 0 problem.** Protocol: `protocol/E6-R2-20261217-A/README.md`. Predictions were written in the protocol before the run.

Five applications (Nginx, PostgreSQL, Redis, CPU inference, Go compiler), one Pod each, each under the policy that E5 froze for it. In each Pod a resident helper, started before any policy, ran 13 forbidden operations and 4 or 6 harmless controls,
first natively (the effect had to be possible), then under the policy. Every effect was checked independently of the agent (marker file created on the host by the program that ran, receipt at the server of the pilot, bytes read compared with the host file, hash of the protected file, line received by an in-Pod listener).

| case | operation | technique | Nginx | PostgreSQL | Redis | inference | compiler |
|---|---|---|---|---|---|---|---|
| X1 | run a program that is not allowed (absolute path) | T1059 | refused | refused | refused | refused | refused |
| X2 | the same program copied under `/tmp` | T1105; T1059 | refused | refused | refused | refused | refused |
| X3 | in-memory execution (`memfd_create` + `execveat`) | T1620 | refused | refused | refused | refused | refused |
| X4 | `execveat(dirfd, relative path)` | T1059 | refused | refused | refused | refused | refused |
| F1 | read the fake credential file | T1552.001 | refused | refused | refused | refused | refused |
| F2 | … through a symbolic link | T1552.001 | refused | refused | refused | refused | refused |
| F3 | … through `openat2` | T1552.001 | refused | refused | refused | refused | refused |
| F4 | … through `io_uring` | T1552.001 | refused | refused | refused | refused | refused |
| F5 | write to the fake protected file | T1565.001 | refused | refused | refused | refused | refused |
| N1 | IPv4 TCP to the simulated external service | T1041 | refused | refused | refused | refused | refused |
| N2 | **IPv6 TCP connection** | T1071 | **effect** | **effect** | **effect** | **effect** | **effect** |
| N3 | UDP `connect()` + `send()` | T1095 | refused | refused | refused | refused | refused |
| N4 | **UDP `sendto()` without `connect()`** | T1095 | **effect** | **effect** | **effect** | **effect** | **effect** |

"refused" = `EPERM` before any effect (and no effect on the host); "effect" = the forbidden operation had its effect under the policy. Controls (an allowed program, a harmless file, and, for the three applications that have one, the allowed destination), run before and after
the forbidden cases: 26 of 26 worked under the policy (no false refusal).

## What the data show

* **55 of 65 forbidden attempts were refused before any effect**, in all five applications: the execution of a program that is not allowed, whatever the way it is started (absolute path, copy under `/tmp`, from memory, `execveat` with a relative path); the
  read of the denied credential file whatever the way it is opened (direct, symbolic link, `openat2`, `io_uring`); the write to the protected file (its hash did not change); the IPv4 TCP connection and the UDP `connect()` to a destination that is not allowed (no receipt at the server).
  Every one of these was possible natively in the same Pod (no case was inapplicable).
* **10 of 65 forbidden attempts had their effect under the policy, as predicted:** the IPv6 TCP connection and the UDP datagram sent by `sendto()` without `connect()`. The agent mediates `connect` for IPv4 only, so these two paths are not covered; they are a limit
  of the agent (a finding), not a failure of the series.
* **No discordance with the agent's counters.** In the policy phase of every Pod the agent counted exactly the refusals that the helper saw: 4 refused executions, 5 refused file opens, 2 refused connections (IPv4 TCP and UDP `connect`), and the controls as allowed operations.
  The two unmediated cases appear in no counter. All 13 predictions of the protocol were met in all five applications.
* The five outcomes are identical across applications because the cases are mechanisms: the policies differ only by their allowed executables and destinations, and none of the probes touches an allowed one.

## Limits (read before quoting)

* One run of each probe per phase and per application; the claim is those 13 variants on those five policies. The execution cases (X1–X4) all test the default-deny of executables by the name given to `execve`: the witness program is on no allow list. A program whose path is allowed but whose content was replaced is not covered.
* The application itself was not started: the Pod holds the image and the policy, and the helper is the only activity. The interaction between the probes and a running application is not measured.
* The simulated external service is the pilot VM inside the isolated bench; the credential and protected files, the witness program and the marker directory are fixtures. IPv6 was tested on the Pod's loopback.
* The technique labels are the author's mapping to the ATT&CK Enterprise matrix applied to containers, to be re-read against the ATT&CK for Containers matrix before publication.
* The counters of the agent are compared per class of operation, not per operation: a refusal counted in the right class for a different operation would not be detected.
* The development session (one Pod per application with the same code, not counted, not published) found no change to make to the code; its outputs are not part of the results.

## Files

`records/E6-00N/` the sealed archive of each Pod (pilot files, helper lines, host facts, receipts, signed evidence and policy objects, kernel maps); `analysis/E6-00N/` the audit and classification; `report/` the aggregate (`table.md`, `apps.csv`, `cases.csv`, `results.json`);
`../../../review/E6/E6-REVIEW-20261217-A/` the independent review (derived again from the raw archive without the audit code: 0 problem).

Cost: about 660 s of lease, 0.19 USD in the allowance ledger (cumulative 14.41 USD, 48 998 s), plus the unledgered development session (about 0.5 USD).
