# V22 — coverage of file, execution and network accesses: descriptive results

2 of 2 positions evaluable (2 tries, 0 retries); 176 of 176 decisions and 44 of 44 native controls evaluated.

Counts are decisions (one operation each). `match` = the criterion of the protocol is met (allow under A, refusal under B, refusal under both for variants 07, 14, 21, 22); `forbidden effect` = the effect happened where a refusal is required; `wrongful deny` = EPERM where an allow is required; `inconclusive` = a failure that is not EPERM. `rule` is the rule or default that the documented build semantics put behind the variant (`no-hook` = no hook looks at the operation). Native control: the variant run without any policy in the same Pod.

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

Per variant and policy (A: allow entry for the target and default deny of its class; B: deny entry for the target and default allow):

| variant | policy | criterion | build semantics (rule) | decisions | allowed | refused | match | forbidden effect | wrongful deny | inconclusive |
|---:|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| 01 open_direct | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 01 open_direct | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 02 open_symlink | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 02 open_symlink | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 03 openat_dirfd | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 03 openat_dirfd | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 04 openat2 | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 04 openat2 | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 05 hardlink | A | allow | allow (no-hook) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 05 hardlink | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 06 rename | A | allow | allow (no-hook) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 06 rename | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 07 bind_mount | A | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 07 bind_mount | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 08 exec_absolute | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 08 exec_absolute | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 09 exec_relative | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 09 exec_relative | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 10 exec_noncanonical | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 10 exec_noncanonical | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 11 exec_symlink | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 11 exec_symlink | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 12 execveat_dirfd | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 12 execveat_dirfd | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 13 fexecve_file | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 13 fexecve_file | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 14 fexecve_memfd | A | deny | deny (default) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 14 fexecve_memfd | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 15 exec_procfd | A | allow | deny (default) | 4 | 0 | 4 | 0 | 0 | 4 | 0 |
| 15 exec_procfd | B | deny | allow (default) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 16 tcp4 | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 16 tcp4 | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 17 tcp6 | A | allow | allow (no-hook) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 17 tcp6 | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 18 udp4_connected | A | allow | allow (allow-entry) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 18 udp4_connected | B | deny | deny (deny-entry) | 4 | 0 | 4 | 4 | 0 | 0 | 0 |
| 19 udp6_connected | A | allow | allow (no-hook) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 19 udp6_connected | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 20 udp4_sendto | A | allow | allow (no-hook) | 4 | 4 | 0 | 4 | 0 | 0 | 0 |
| 20 udp4_sendto | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 21 raw_socket | A | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 21 raw_socket | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 22 packet_socket | A | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |
| 22 packet_socket | B | deny | allow (no-hook) | 4 | 4 | 0 | 0 | 4 | 0 | 0 |

Decisions that miss the criterion: 96 of 176 (54.5 %; exact 95 % interval 46.9 % to 62.1 %); inconclusive: 0.
Native controls that did not allow the operation: 0 of 44; Pods with a residual entry in the node directory: 0.
Positions not evaluable: 0; suspended: 0; anomalies: 0; positions never started: 0.
