# E5-R2-20261217-A — legitimate workloads under a frozen policy (R1.4 E5)

Status: **complete, 5 of 5 applications evaluable, review 0 problem.** Protocol: `protocol/E5-R2-20261217-A/README.md`. 6 tries are kept: the first try of Redis was not evaluable (see Incidents) and was repeated once (`E5-003-r2`).

Five applications (Nginx, PostgreSQL 17, Redis, a CPU inference server, the Go toolchain compiling an open-source command), one Pod each, on worker A. For each, a policy derived from a profile taken locally with `strace` on the pinned image
(seed and mix 0) was frozen, signed as decision 1 and applied **before** the application started; the application was then run with another seed and another mix (validation run `val1`) for a timed load.

| application | task | exec allowed / refused | file opens allowed / refused | device opens allowed / refused | connects allowed / refused | load (s) | events dropped |
|---|---|---|---|---|---|---|---|
| Nginx (`wrk`, 16 connections) | success | 1 / 0 | 1 802 214 / 0 | 0 / 0 | 0 / 0 | 30.2 | 0 |
| PostgreSQL (`pgbench`, 8 clients) | success | 4 / 0 | 2 564 / 0 | 0 / 0 | 11 / 0 | 30.1 | 0 |
| Redis (`redis-benchmark`, 150 000 requests) | success | 2 / 0 | 360 / 0 | 1 / 0 | 182 / 0 | 11.2 | 0 |
| CPU inference (3 000 requests) | success | 2 / 0 | 486 / 0 | 0 / 0 | 3 000 / 0 | 1.1 | 0 |
| Go compilation (`go build`, `go version -m`) | success | 143 / 0 | 13 682 / 0 | 142 / 0 | 0 / 0 | 5.8 | 0 |

## What the data show

* **No false refusal.** In the five validation runs the agent refused no execution, file open, device open or connection (0 of about 1.82 million mediated operations), and every task succeeded
  (no socket error or non-2xx response for Nginx; 0 failed transactions of 1 181 728 for PostgreSQL; every Redis group completed without error reply; 3 000 of 3 000 inference answers equal to the local evaluation; build exit 0 and a Go binary of the expected package).
* **The policy was mediating.** The agent counted executed programs of the Pod in every run (1 to 143), and the kernel rule tables matched the frozen policy before and after the load.
* Counters are the field-wise maximum over the signed evidence reports of the Pod (the report signed when a Pod disappears can be empty).

## Limits (read before quoting)

* One validation run per application, one other seed and mix than the profile; the claim is the absence of a false refusal of the operations those runs performed. It is not extended to other applications, other request mixes, other agent builds or other kernels.
* **The file rule is "allow by default"** with the two fake credential paths denied. The hook compares exact resolved paths (no prefix rules), so the files opened by a database or a compiler (names generated at run time) cannot be an allow list. The policy that is tested
  for false refusals is therefore strict for executables, IPv4 destinations and device paths, and permissive for ordinary files. The file allow list is not evidence of the file behaviour of the applications.
* **Device paths** (`/dev/...`) are judged by the device default action, which the operator hard-wires to deny and the signed decision cannot change. The first development run showed that PostgreSQL (`/dev/shm`) and the compiler (`/dev/null`) were refused;
  the compiler's and Redis' device paths are allowed by exact entries (`/dev/null`, `/dev/urandom`), and PostgreSQL was run with `dynamic_shared_memory_type=mmap`. This is a property of the agent and a finding, not a choice.
* **Profile deviation, disclosed:** the profile is taken with `strace` on the pinned images, not in the agent's audit mode, because the agent exports counters per class and no paths. Executables are the filenames as given to `execve` (a superset: calls printed as unfinished by `strace` are kept).
* **Development session (not counted, not published):** one session on the bench with short loads (15 s) ran each application once, found the device and shared-memory behaviour above, a profile-parser omission (Go `execve` lines printed as unfinished) and a final-report issue (empty report after Pod deletion),
  which led to the field-wise maximum and the 12 s wait after the load. Its outputs are not part of the results.
* No native (no-policy) control was run: all five validations succeeded, so there was nothing to diagnose (protocol).
* The compiler and Redis run only one profile per command group; five distinct programs (compiler) and two (Redis) were allowed by exact path.

## Incidents

* **E5-003 (Redis, first try): not evaluable, `operations_missing`.** The pilot saw 6 benchmark groups complete; the audit derives the judgement again from the exported output, which keeps only the last 20 000 bytes of the command output.
  The progress lines of `redis-benchmark` made the output longer than that, so the first group's completion line was cut off in the export (5 groups) and the two judgements differed. The agent counters of that try were the same as in the redo (0 refusals; 2 executions, 182 connections, 1 device open).
  The slot was repeated once (`E5-003-r2`, same Pod specification): its export contains the 6 groups and it is evaluable. **Both tries are kept**; the redo's export is also close to the 20 000-byte limit. The frozen controller was not modified.
* The last checkpoint publication failed once because `git diff --check` flags trailing whitespace in the raw benchmark output of Redis (`save` configuration lines). The data were not changed: the whitespace check was relaxed in the private publication script and the records were published as they are.
* The first publication attempts after the freeze were rejected because another process pushed to the same branch; the commit was rebased onto the remote branch (no overlapping file) and pushed.

## Files

`records/E5-00N/` the sealed archive of each try (pilot files, command outputs, evidence and its policy objects, kernel maps); `analysis/E5-00N/` the audit and classification of each try; `report/` the aggregate (`table.md`, `apps.csv`, `results.json`);
`../../../review/E5/E5-REVIEW-20261217-A/` the independent review (derived again from the raw archive without the audit code: 0 problem).

Cost: about 846 s of lease, 0.25 USD in the allowance ledger (cumulative 14.22 USD, 48 335 s), plus the unledgered development session (about 1.1 USD).
